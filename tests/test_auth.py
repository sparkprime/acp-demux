"""Authentication and network exposure (DESIGN 8.2-8.5).

Authentication runs during the HTTP handshake: a failure is a plain HTTP
answer and never becomes a WebSocket. On loopback the server runs with no
auth and the default origin list; a non-loopback bind without both TLS and
an authenticator is refused outright — and so is an authenticator without
TLS, which no browser could use (the ticket exchange is wss-only).
"""

from __future__ import annotations

import base64
import time
from typing import Any

import pytest
import websockets.exceptions
from harness import (
    Files,
    connect,
    http_request,
    initialize,
    make_config,
    make_self_signed_cert,
    server_ssl,
    started,
    unverified_ssl,
)

from acp_demux.auth import (
    AuthenticationError,
    HandshakeRequest,
    HttpResponse,
    Principal,
    SharedKeyAuth,
)
from acp_demux.config import ServerConfig
from acp_demux.errors import StartupError
from acp_demux.server import AcpDemuxServer

pytestmark = pytest.mark.asyncio


def basic(user: str, key: str) -> str:
    """The Authorization header value for HTTP Basic credentials."""
    return "Basic " + base64.b64encode(f"{user}:{key}".encode()).decode()


def secure_config(files: Files, **overrides: Any) -> ServerConfig:
    """A loopback config with TLS: what every authenticator requires."""
    cert, key = make_self_signed_cert(files.dir)
    kwargs: dict[str, Any] = {"ssl": server_ssl(cert, key), "protocol_version": 1}
    kwargs.update(overrides)
    return make_config(files, **kwargs)


def secure_connect(handle: Any, **kwargs: Any) -> Any:
    """A wss connection, as every authenticated client connects."""
    return connect(handle.wss_url, ssl=unverified_ssl(), **kwargs)


async def test_no_auth_accepts_on_loopback() -> None:
    """Loopback with no flags: no auth, and the default origin list applies
    only to browser origins."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            result = await initialize(ws)
            assert result["protocolVersion"] == 1


async def test_shared_key_checks_basic_credentials() -> None:
    """No header and a wrong key are 401; the right key connects. A
    configured username is enforced as well."""
    files = Files()
    config = secure_config(files, authenticator=SharedKeyAuth("sekrit"))
    async with started(config, files) as handle:
        with pytest.raises(websockets.exceptions.InvalidStatus) as no_header:
            async with secure_connect(handle):
                pass
        assert no_header.value.response.status_code == 401
        assert no_header.value.response.headers.get("WWW-Authenticate") is not None
        with pytest.raises(websockets.exceptions.InvalidStatus) as wrong:
            async with secure_connect(
                handle, additional_headers={"Authorization": basic("u", "nope")}
            ):
                pass
        assert wrong.value.response.status_code == 401
        async with secure_connect(
            handle, additional_headers={"Authorization": basic("anybody", "sekrit")}
        ) as ws:
            result = await initialize(ws)
            assert result["protocolVersion"] == 1

    files = Files()
    config = secure_config(files, authenticator=SharedKeyAuth("sekrit", user="alice"))
    async with started(config, files) as handle:
        with pytest.raises(websockets.exceptions.InvalidStatus):
            async with secure_connect(
                handle, additional_headers={"Authorization": basic("bob", "sekrit")}
            ):
                pass
        async with secure_connect(
            handle, additional_headers={"Authorization": basic("alice", "sekrit")}
        ) as ws:
            await initialize(ws)


class HeaderAuth:
    """A custom injected authenticator: the token is a made-up header, and
    the principal expires."""

    def __init__(self, token: str, expires_in: float | None = None) -> None:
        self._token = token
        self._expires_in = expires_in

    async def authenticate(self, request: HandshakeRequest) -> Principal:
        """A made-up scheme showing any header works, plus the subprotocol
        echo and expiry paths."""
        if request.headers.get("X-Token") != self._token:
            raise AuthenticationError(401, "bad token")
        expires_at = time.time() + self._expires_in if self._expires_in else None
        return Principal(
            "token-user", expires_at=expires_at, subprotocol="bearer." + self._token
        )


async def test_custom_async_authenticator() -> None:
    """An injected authenticator sees the whole handshake; the principal's
    subprotocol is echoed when the client asked for it."""
    files = Files()
    config = secure_config(files, authenticator=HeaderAuth("tok123"))
    async with started(config, files) as handle:
        with pytest.raises(websockets.exceptions.InvalidStatus) as rejected:
            async with secure_connect(handle, additional_headers={"X-Token": "wrong"}):
                pass
        assert rejected.value.response.status_code == 401
        async with secure_connect(
            handle,
            additional_headers={"X-Token": "tok123"},
            subprotocols=["bearer.tok123", "other"],
        ) as ws:
            assert ws.subprotocol == "bearer.tok123"
            await initialize(ws)


async def test_authenticator_error_becomes_its_http_status() -> None:
    """AuthenticationError's status and headers shape the HTTP answer."""

    class CustomStatus:
        """Refuses everything with a custom status and header."""

        async def authenticate(self, request: HandshakeRequest) -> Principal:
            """Refuse with the custom status and header."""
            del request
            raise AuthenticationError(
                403, "needs registration", headers=[("X-Auth-Flow", "register")]
            )

    files = Files()
    config = secure_config(files, authenticator=CustomStatus())
    async with started(config, files) as handle:
        with pytest.raises(websockets.exceptions.InvalidStatus) as info:
            async with secure_connect(handle):
                pass
        assert info.value.response.status_code == 403
        assert info.value.response.headers.get("X-Auth-Flow") == "register"


async def test_unexpected_authenticator_failure_fails_closed() -> None:
    """Any other exception answers 500 and never upgrades."""

    class Broken:
        """Explodes for any request; the server must fail closed."""

        async def authenticate(self, request: HandshakeRequest) -> Principal:
            """Explode; the server answers 500 and never upgrades."""
            del request
            raise RuntimeError("database unreachable")

    files = Files()
    config = secure_config(files, authenticator=Broken())
    async with started(config, files) as handle:
        with pytest.raises(websockets.exceptions.InvalidStatus) as info:
            async with secure_connect(handle):
                pass
        assert info.value.response.status_code == 500


async def test_credential_expiry_closes_the_socket() -> None:
    """Principal.expires_at ends a long-lived socket with 4401; the client
    reconnects with a fresh credential."""
    files = Files()
    config = secure_config(files, authenticator=HeaderAuth("tok", expires_in=0.3))
    async with started(config, files) as handle:
        async with secure_connect(handle, additional_headers={"X-Token": "tok"}) as ws:
            await initialize(ws)
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await ws.recv()
            assert ws.close_code == 4401


async def test_browser_origins_are_checked_on_loopback() -> None:
    """Pages from an origin outside the default list are refused with 403;
    the localhost default list matches any port, and a non-browser client
    (no Origin) is accepted."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        with pytest.raises(websockets.exceptions.InvalidStatus) as evil:
            async with connect(handle.ws_url, origin="https://evil.example"):
                pass
        assert evil.value.response.status_code == 403
        async with connect(handle.ws_url, origin="http://localhost:4200") as ws:
            await initialize(ws)  # any port on the default list
        async with connect(handle.ws_url, origin="https://sparkprime.github.io") as ws:
            await initialize(ws)  # the hosted mission control
        async with connect(handle.ws_url) as ws:
            await initialize(ws)  # no Origin: a non-browser client


async def test_explicit_allow_list_replaces_the_defaults() -> None:
    """--allow-origin replaces the default list: the given origin works and
    a default-allowed one no longer does."""
    files = Files()
    config = make_config(
        files, allowed_origins=("https://app.example",), protocol_version=1
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url, origin="https://app.example") as ws:
            await initialize(ws)
        with pytest.raises(websockets.exceptions.InvalidStatus):
            async with connect(handle.ws_url, origin="http://localhost:4200"):
                pass


async def test_non_loopback_bind_is_refused_without_protection() -> None:
    """A reachable bind needs both TLS and an authenticator, unless the
    operator passes --insecure."""
    files = Files()
    config = make_config(files, host="0.0.0.0", protocol_version=1)
    server = AcpDemuxServer(config)
    with pytest.raises(StartupError, match="TLS"):
        await server.start()

    files = Files()
    cert, key = make_self_signed_cert(files.dir)
    config = make_config(
        files,
        host="0.0.0.0",
        ssl=server_ssl(str(cert), str(key)),
        protocol_version=1,
    )
    server = AcpDemuxServer(config)
    with pytest.raises(StartupError, match="authenticator"):
        await server.start()

    files = Files()
    config = make_config(files, host="0.0.0.0", insecure=True, protocol_version=1)
    async with started(config, files) as handle:
        async with connect(f"ws://0.0.0.0:{handle.port}") as ws:
            await initialize(ws)


async def test_authenticator_without_tls_is_refused() -> None:
    """An authenticator needs TLS (a browser's only path past it is the
    wss-only ticket exchange), so the configuration is refused at
    start-up — on loopback, and with --insecure."""
    files = Files()
    config = make_config(
        files, authenticator=SharedKeyAuth("sekrit"), protocol_version=1
    )
    server = AcpDemuxServer(config)
    with pytest.raises(StartupError, match="authenticator without TLS"):
        await server.start()

    files = Files()
    config = make_config(
        files,
        host="0.0.0.0",
        insecure=True,
        authenticator=SharedKeyAuth("sekrit"),
        protocol_version=1,
    )
    server = AcpDemuxServer(config)
    with pytest.raises(StartupError, match="authenticator without TLS"):
        await server.start()


class WithHttpEndpoints:
    """An authenticator that also serves its own login page."""

    def __init__(self) -> None:
        self.seen: HandshakeRequest | None = None

    async def authenticate(self, request: HandshakeRequest) -> Principal:
        """Everyone passes; this test only exercises the HTTP endpoint."""
        self.seen = request
        return Principal("anon")

    async def handle_http(self, request: HandshakeRequest) -> HttpResponse | None:
        """A login page under the server's path; None means not mine."""
        if request.path == "/login":
            return HttpResponse(200, [("X-Auth", "page")], b"login here")
        return None


async def test_authenticator_can_serve_http_endpoints() -> None:
    """The second interface: plain HTTP under the server's path, with the
    server answering 404 when the module says 'not mine'."""
    files = Files()
    module = WithHttpEndpoints()
    config = secure_config(files, authenticator=module)
    async with started(config, files) as handle:
        status, headers, body = await http_request(
            "GET", f"https://127.0.0.1:{handle.port}/login"
        )
        assert status == 200
        assert body == b"login here"
        assert headers["x-auth"] == "page"
        status, _, _ = await http_request(
            "GET", f"https://127.0.0.1:{handle.port}/not-mine"
        )
        assert status == 404
        # The authenticator saw headers and query on the handshake, not
        # just the path.
        async with secure_connect(handle, additional_headers={"X-Probe": "1"}) as ws:
            await initialize(ws)
        assert module.seen is not None
        assert module.seen.headers.get("X-Probe") == "1"
