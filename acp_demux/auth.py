"""Authentication during the HTTP handshake, and the principal it yields.

A WebSocket starts as an ordinary HTTP request, and the server can look at
all of it before deciding to upgrade. This module is the injection point for
anything that knows who is calling: the :class:`Authenticator` protocol sees
the whole :class:`HandshakeRequest` (headers, cookies, TLS peer certificate)
and returns a :class:`Principal` or raises :class:`AuthenticationError`. It
may do I/O, so it is async. The optional :class:`HttpEndpoints` protocol
serves plain HTTP under the server's path (a login, an OAuth callback), which
is how browser-only credential flows reach the server.

The server's job ends at "who may connect"; sessions are not partitioned by
principal (see `docs/decisions/one-agent-many-sockets.md`). The built-in
implementations are :class:`NoAuth` (loopback default) and
:class:`SharedKeyAuth` (HTTP Basic, one shared key).
"""

from __future__ import annotations

import base64
import hmac
from dataclasses import dataclass, field
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

__all__ = [
    "AuthenticationError",
    "Authenticator",
    "HandshakeRequest",
    "Headers",
    "HttpEndpoints",
    "HttpResponse",
    "NoAuth",
    "Principal",
    "SharedKeyAuth",
]

_WWW_AUTHENTICATE_BASIC = [
    ("WWW-Authenticate", 'Basic realm="acp-demux", charset="UTF-8"')
]


@dataclass(frozen=True, slots=True)
class Headers:
    """A read-only, case-insensitive view of HTTP headers.

    `get` returns the first value; `get_all` returns every value, which is
    how repeated headers (`Sec-WebSocket-Protocol`, `Set-Cookie`) are read.
    """

    entries: tuple[tuple[str, str], ...] = ()

    def get(self, name: str, default: str | None = None) -> str | None:
        """The first value for `name`, or `default`."""
        lower = name.lower()
        for key, value in self.entries:
            if key.lower() == lower:
                return value
        return default

    def get_all(self, name: str) -> list[str]:
        """Every value for `name`, in order."""
        lower = name.lower()
        return [value for key, value in self.entries if key.lower() == lower]


@dataclass(frozen=True, slots=True)
class HandshakeRequest:
    """One HTTP request as the authenticator sees it.

    `body` is always empty in the first version: the WebSocket handshake
    carries none, and the websockets server hands the request over before a
    plain request's body has been read. Authenticators that need a request
    body (a password login form, say) do not fit yet.
    """

    method: str
    path: str
    query: Mapping[str, Sequence[str]] = field(default_factory=dict[str, Sequence[str]])
    headers: Headers = field(default_factory=Headers)
    body: bytes = b""
    remote_addr: tuple[str, int] | None = None
    peer_cert: Mapping[str, Any] | None = None
    secure: bool = False  # True on wss


@dataclass(frozen=True, slots=True)
class Principal:
    """Who is connecting; the answer of an authenticator.

    `subject` names the user in logs and on the connection. `expires_at`
    (epoch seconds) closes the socket when the credential expires (close code
    4401). `subprotocol` is echoed in the handshake when the client asked for
    it, which is how a subprotocol-carried credential completes the
    handshake; the ticket flow sets it itself.
    """

    subject: str
    claims: Mapping[str, Any] = field(default_factory=dict[str, Any])
    expires_at: float | None = None
    subprotocol: str | None = None


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """A plain HTTP response for :class:`HttpEndpoints`."""

    status: int
    headers: Sequence[tuple[str, str]] = ()
    body: bytes = b""


class AuthenticationError(Exception):
    """Rejected; the handshake answers with `status`, `message` and `headers`.

    `headers` carry what the credential scheme needs, typically
    `WWW-Authenticate`, or a `Location` for a redirect.
    """

    def __init__(
        self,
        status: int = 401,
        message: str = "Unauthorized",
        headers: Sequence[tuple[str, str]] = (),
    ) -> None:
        super().__init__(f"{status} {message}")
        self.status = status
        self.message = message
        self.headers = headers


@runtime_checkable
class Authenticator(Protocol):
    """The injection point: decide who is calling, from the whole request."""

    async def authenticate(self, request: HandshakeRequest) -> Principal:
        """Return the principal, or raise :class:`AuthenticationError`."""
        ...  # pylint: disable=unnecessary-ellipsis


@runtime_checkable
class HttpEndpoints(Protocol):
    """Optional second interface of an authenticator: plain HTTP endpoints.

    Return None for "not mine"; the server answers 404 (after its own
    endpoints, which are served first).
    """

    async def handle_http(self, request: HandshakeRequest) -> HttpResponse | None:
        """Answer a plain HTTP request, or None when it is not one of ours."""
        ...  # pylint: disable=unnecessary-ellipsis


class NoAuth:
    """The loopback default: everyone is the one user this tool has."""

    async def authenticate(self, request: HandshakeRequest) -> Principal:
        """Accept; the origin check and the bind address are the protection."""
        del request
        return Principal(subject="anonymous")


class SharedKeyAuth:
    """One shared key, HTTP Basic: the password is the key, the username is
    ignored unless `user` is given.

    Non-browser clients put the credential on the WebSocket handshake itself;
    a browser cannot, and exchanges it for a one-time ticket at `POST /ticket`
    (see :mod:`acp_demux.tickets`) — which is wss-only, so the server
    refuses this authenticator without TLS. There is no `?key=` form: the
    long-lived secret never goes in a URL, and comparisons are
    constant-time.
    """

    def __init__(self, key: str, user: str | None = None) -> None:
        self._key = key
        self._user = user

    async def authenticate(self, request: HandshakeRequest) -> Principal:
        """Check the Basic credential; any mismatch rejects with 401."""
        header = request.headers.get("Authorization")
        if header is None or not header.startswith("Basic "):
            raise AuthenticationError(401, "Unauthorized", _WWW_AUTHENTICATE_BASIC)
        try:
            decoded = base64.b64decode(header[6:].strip(), validate=True).decode(
                "utf-8"
            )
        except (ValueError, UnicodeDecodeError) as exc:
            raise AuthenticationError(
                401, "Unauthorized", _WWW_AUTHENTICATE_BASIC
            ) from exc
        user, sep, password = decoded.partition(":")
        if not sep:
            raise AuthenticationError(401, "Unauthorized", _WWW_AUTHENTICATE_BASIC)
        if not hmac.compare_digest(password, self._key):
            raise AuthenticationError(401, "Unauthorized", _WWW_AUTHENTICATE_BASIC)
        if self._user is not None and not hmac.compare_digest(user, self._user):
            raise AuthenticationError(401, "Unauthorized", _WWW_AUTHENTICATE_BASIC)
        return Principal(subject=user or "user")
