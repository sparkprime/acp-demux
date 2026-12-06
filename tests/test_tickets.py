"""The ticket exchange (DESIGN 8.3a): a credential a browser can carry.

Tickets are the browser's only way past an authenticator: ``POST /ticket``
with the real secret in a header returns a random single-use token, and the
page presents it as the ``acp-ticket.<value>`` subprotocol, which travels in
a header and not in a URL. All of it is wss-only, bound to the issuing
Origin, single use, and remembered after spending so a replay is detected.
Every redemption here carries an Origin header, because a browser always
sends one and the binding is checked against it.
"""

from __future__ import annotations

import asyncio
import base64
import json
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
    small_limits,
    started,
    unverified_ssl,
)

from acp_demux.auth import (
    AuthenticationError,
    HandshakeRequest,
    Principal,
    SharedKeyAuth,
)
from acp_demux.config import ServerConfig

pytestmark = pytest.mark.asyncio

ORIGIN = "https://app.example"


def basic(user: str, key: str) -> str:
    """The Authorization header value for HTTP Basic credentials."""
    return "Basic " + base64.b64encode(f"{user}:{key}".encode()).decode()


def tls_key_config(files: Files, **overrides: Any) -> ServerConfig:
    """The standard secured setup: wss plus a shared key."""
    cert, key = make_self_signed_cert(files.dir)
    kwargs: dict[str, Any] = {
        "authenticator": SharedKeyAuth("sekrit"),
        "ssl": server_ssl(str(cert), str(key)),
        "allowed_origins": (ORIGIN,),
        "protocol_version": 1,
    }
    kwargs.update(overrides)
    return make_config(files, **kwargs)


async def get_ticket(url: str, key: str, origin: str = ORIGIN) -> dict[str, Any]:
    """The browser's first step: fetch with the real secret in a header."""
    status, _, body = await http_request(
        "POST", url, headers={"Authorization": basic("user", key), "Origin": origin}
    )
    assert status == 200, body
    return json.loads(body)


async def redeem(handle: Any, ticket: str, origin: str = ORIGIN) -> Any:
    """The browser's second step: the socket with the ticket subprotocol."""
    return await connect(
        handle.wss_url,
        ssl=unverified_ssl(),
        subprotocols=[f"acp-ticket.{ticket}"],
        origin=origin,
    )


async def test_ticket_round_trip_over_wss() -> None:
    """POST /ticket, redeem as the subprotocol, get the echo back and a
    working connection; the plain Authorization path still works too."""
    files = Files()
    config = tls_key_config(files)
    async with started(config, files) as handle:
        url = f"https://127.0.0.1:{handle.port}/ticket"
        ticket = (await get_ticket(url, "sekrit"))["ticket"]
        assert ticket
        async with await redeem(handle, ticket) as ws:
            assert ws.subprotocol == f"acp-ticket.{ticket}"
            await initialize(ws)
        # Non-browser clients skip the ticket and send the header directly.
        async with connect(
            handle.wss_url,
            ssl=unverified_ssl(),
            additional_headers={"Authorization": basic("user", "sekrit")},
        ) as ws:
            await initialize(ws)


async def test_ticket_is_single_use() -> None:
    """A ticket works exactly once."""
    files = Files()
    config = tls_key_config(files)
    async with started(config, files) as handle:
        url = f"https://127.0.0.1:{handle.port}/ticket"
        ticket = (await get_ticket(url, "sekrit"))["ticket"]
        async with await redeem(handle, ticket):
            pass
        with pytest.raises(websockets.exceptions.InvalidStatus) as spent:
            async with await redeem(handle, ticket):
                pass
        assert spent.value.response.status_code == 401


async def test_replayed_ticket_closes_the_first_connection() -> None:
    """A spent ticket presented again is refused, and the connection the
    first redemption created is closed with 4401: someone who found the
    ticket in a log cannot use it quietly."""
    files = Files()
    config = tls_key_config(files)
    async with started(config, files) as handle:
        url = f"https://127.0.0.1:{handle.port}/ticket"
        ticket = (await get_ticket(url, "sekrit"))["ticket"]
        first = await redeem(handle, ticket)
        await initialize(first)
        with pytest.raises(websockets.exceptions.InvalidStatus) as replayed:
            async with await redeem(handle, ticket):
                pass
        assert replayed.value.response.status_code == 401
        with pytest.raises(websockets.exceptions.ConnectionClosed):
            await first.recv()
        assert first.close_code == 4401
        await first.close()


async def test_ticket_expires() -> None:
    """A ticket lives `ticket_ttl` seconds (the suite's is 0.2s)."""
    files = Files()
    config = tls_key_config(files, limits=small_limits(ticket_ttl=0.2))
    async with started(config, files) as handle:
        url = f"https://127.0.0.1:{handle.port}/ticket"
        body = await get_ticket(url, "sekrit")
        assert body["expiresIn"] == 0.2
        await asyncio.sleep(0.3)
        with pytest.raises(websockets.exceptions.InvalidStatus) as stale:
            async with await redeem(handle, body["ticket"]):
                pass
        assert stale.value.response.status_code == 401


async def test_ticket_is_bound_to_the_issuing_origin() -> None:
    """The redemption handshake must carry the same Origin the issuing
    request had (the browser sets it; script cannot forge it)."""
    files = Files()
    config = tls_key_config(files)
    async with started(config, files) as handle:
        url = f"https://127.0.0.1:{handle.port}/ticket"
        ticket = (await get_ticket(url, "sekrit"))["ticket"]
        with pytest.raises(websockets.exceptions.InvalidStatus) as other:
            async with await redeem(handle, ticket, origin="https://app.example:8443"):
                pass
        assert other.value.response.status_code == 401


async def test_tickets_are_wss_only_and_can_be_disabled() -> None:
    """The ticket machinery is wss-only even on a plain-ws server (an
    authenticator without TLS never starts, so this one has none), and
    --no-tickets removes the endpoint entirely."""
    files = Files()
    plain = make_config(files, allowed_origins=(ORIGIN,), protocol_version=1)
    async with started(plain, files) as handle:
        status, _, _ = await http_request(
            "POST",
            f"http://127.0.0.1:{handle.port}/ticket",
            headers={"Origin": ORIGIN},
        )
        assert status == 403
        with pytest.raises(websockets.exceptions.InvalidStatus) as subprotocol:
            async with connect(
                handle.ws_url,
                origin=ORIGIN,
                subprotocols=["acp-ticket.whatever"],
            ):
                pass
        assert subprotocol.value.response.status_code == 403

    files = Files()
    config = tls_key_config(files, tickets=False)
    async with started(config, files) as handle:
        status, _, _ = await http_request(
            "POST",
            f"https://127.0.0.1:{handle.port}/ticket",
            headers={"Authorization": basic("user", "sekrit"), "Origin": ORIGIN},
        )
        assert status == 404


async def test_ticket_endpoint_cors_for_allowed_origins() -> None:
    """A page on another origin can call the endpoint: pre-flights are
    answered and responses carry CORS headers — for allowed origins only."""
    files = Files()
    config = tls_key_config(files)
    async with started(config, files) as handle:
        status, headers, _ = await http_request(
            "OPTIONS",
            f"https://127.0.0.1:{handle.port}/ticket",
            headers={"Origin": ORIGIN, "Access-Control-Request-Method": "POST"},
        )
        assert status == 204
        assert headers["access-control-allow-origin"] == ORIGIN
        assert headers["access-control-allow-credentials"] == "true"
        status, headers, _ = await http_request(
            "POST",
            f"https://127.0.0.1:{handle.port}/ticket",
            headers={"Authorization": basic("user", "sekrit"), "Origin": ORIGIN},
        )
        assert status == 200
        assert headers["access-control-allow-origin"] == ORIGIN
        status, headers, _ = await http_request(
            "POST",
            f"https://127.0.0.1:{handle.port}/ticket",
            headers={
                "Authorization": basic("user", "sekrit"),
                "Origin": "https://evil.example",
            },
        )
        assert status == 403
        assert "access-control-allow-origin" not in headers


async def test_custom_authenticator_backs_the_ticket_flow() -> None:
    """The endpoint runs the installed authenticator, so any credential
    scheme can mint tickets (a bearer token here)."""

    class BearerOnly:
        """Any credential scheme can back the exchange; this one is a token."""

        async def authenticate(self, request: HandshakeRequest) -> Principal:
            """Only the exact bearer token passes."""
            header = request.headers.get("Authorization") or ""
            if not header.startswith("Bearer tok42"):
                raise AuthenticationError(401, "bad token")
            return Principal("token-user")

    files = Files()
    cert, key = make_self_signed_cert(files.dir)
    config = make_config(
        files,
        authenticator=BearerOnly(),
        ssl=server_ssl(str(cert), str(key)),
        allowed_origins=(ORIGIN,),
        protocol_version=1,
    )
    async with started(config, files) as handle:
        status, _, body = await http_request(
            "POST",
            f"https://127.0.0.1:{handle.port}/ticket",
            headers={"Authorization": "Bearer tok42", "Origin": ORIGIN},
        )
        assert status == 200
        ticket = json.loads(body)["ticket"]
        async with await redeem(handle, ticket) as ws:
            await initialize(ws)
        status, _, _ = await http_request(
            "POST",
            f"https://127.0.0.1:{handle.port}/ticket",
            headers={"Authorization": "Bearer wrong", "Origin": ORIGIN},
        )
        assert status == 401
