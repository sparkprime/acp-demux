"""Backpressure and limits (DESIGN 7).

Each bound exists to keep a failure local: a slow client is disconnected
with 1013 (reconnect and resume is exactly the recovery ACP specifies), an
oversized frame closes with 1009, and a full server refuses with 1013.
A big prompt round-trips because the limits are set for base64 images.
"""

from __future__ import annotations

import json
from typing import Any

import pytest
import websockets.exceptions
from harness import (
    Files,
    connect,
    initialize,
    make_config,
    request,
    send,
    small_limits,
    started,
)

pytestmark = pytest.mark.asyncio


async def new_session(ws: Any) -> str:
    """Attach with session/new and return the session id."""
    response = await request(ws, "new", "session/new")
    return response["result"]["sessionId"]


async def test_slow_consumer_is_closed_with_1013() -> None:
    """A client that stops reading fills its outbox and is closed with
    1013; the server and the agent carry on for other connections."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_UPDATES": "200", "FAKE_AGENT_INTERVAL": "0"},
        limits=small_limits(outbox_messages=4, outbox_bytes=1 << 20),
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as slow:
            await initialize(slow)
            session_id = await new_session(slow)
            await send(
                slow,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            # Read nothing: the outbox fills and the server closes us out.
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                while True:
                    await slow.recv()
            assert slow.close_code == 1013
        # Another connection is unaffected and can still use the server.
        async with connect(handle.ws_url) as other:
            await initialize(other)
            response = await request(other, 2, "session/list")
            assert response["result"] == {"sessions": []}


async def test_oversize_frame_closes_with_1009() -> None:
    """A frame over max_message_size closes that connection with 1009."""
    files = Files()
    config = make_config(
        files, limits=small_limits(max_message_size=2048), protocol_version=1
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url, max_size=None) as ws:
            await initialize(ws)
            big = "x" * 4096
            await ws.send(
                json.dumps(
                    {"jsonrpc": "2.0", "id": 1, "method": "x", "params": {"blob": big}}
                )
            )
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                while True:
                    await ws.recv()
            assert ws.close_code == 1009


async def test_large_prompt_round_trips() -> None:
    """A multi-megabyte prompt (a base64 image, say) goes through both
    sides, in and out of the agent."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_UPDATES": "1", "FAKE_AGENT_INTERVAL": "0"},
        limits=small_limits(
            max_message_size=8 << 20, outbox_messages=64, outbox_bytes=32 << 20
        ),
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url, max_size=8 << 20) as ws:
            await initialize(ws)
            session_id = await new_session(ws)
            payload = "x" * (2 << 20)
            response = await request(
                ws,
                1,
                "session/prompt",
                {
                    "sessionId": session_id,
                    "prompt": [{"role": "user", "content": payload}],
                },
            )
            assert "result" in response
            forwarded = [
                line for line in handle.agent_log() if '"session/prompt"' in line
            ]
            assert len(forwarded) == 1
            assert len(
                json.loads(forwarded[0])["params"]["prompt"][0]["content"]
            ) == len(payload)


async def test_max_connections_is_enforced() -> None:
    """The third connection to a two-connection server is refused with
    1013."""
    files = Files()
    config = make_config(
        files, limits=small_limits(max_connections=2), protocol_version=1
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as first:
            await initialize(first)
            async with connect(handle.ws_url) as second:
                await initialize(second)
                async with connect(handle.ws_url) as third:
                    with pytest.raises(websockets.exceptions.ConnectionClosed):
                        await third.recv()
                    assert third.close_code == 1013
