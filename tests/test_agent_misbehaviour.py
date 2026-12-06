"""Agent misbehaviour and start-up failure paths.

These exercise the server's own answers to an agent that steps outside
what the server set up: traffic for sessions nothing created, a request
for a session nothing attached to, a line too big to resynchronize, and an
agent that never comes up at all.
"""

from __future__ import annotations

import asyncio
import logging

import pytest
import websockets.exceptions
from harness import (
    Files,
    connect,
    initialize,
    make_config,
    request,
    small_limits,
    started,
)

from acp_demux.errors import AgentExited, StartupError
from acp_demux.server import AcpDemuxServer

pytestmark = pytest.mark.asyncio


async def test_stray_update_is_dropped_with_a_warning(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An update for a session nothing attached to and nothing is creating
    is dropped with a warning, and the server carries on."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_STRAY": "1"}, protocol_version=1)
    with caplog.at_level(logging.WARNING, logger="acp_demux.multiplexer"):
        async with started(config, files) as handle:
            async with connect(handle.ws_url) as ws:
                result = await initialize(ws)
                assert result["protocolVersion"] == 1
    assert any("unknown session" in record.message for record in caplog.records)


async def test_stray_request_is_answered_not_broadcast() -> None:
    """A request naming a session nothing attached to is answered -32602 by
    the server itself and never broadcast to the clients."""
    files = Files()
    config = make_config(
        files, env={"FAKE_AGENT_STRAY_REQUEST": "1"}, protocol_version=1
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            # Nothing arrives: the request was refused server-side.
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(ws.recv(), 0.5)


async def test_oversize_agent_line_is_a_crash() -> None:
    """A line from the agent over max_message_size cannot be resynced, so
    the server treats it as an agent crash: sockets close 1011 and the
    server dies."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_HUGE": "1"},
        limits=small_limits(max_message_size=4096),
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            # The server answers session/list, then the stream breaks.
            response = await request(ws, 1, "session/list")
            assert response["result"] == {"sessions": []}
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await ws.recv()
            assert ws.close_code == 1011
        with pytest.raises(AgentExited):
            await handle.server.wait_closed()


async def test_agent_that_never_comes_up_is_a_start_error() -> None:
    """An agent dying before answering initialize fails both probe attempts
    and the start-up as a whole."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_STARTUP_DEATH": "1"})
    with pytest.raises(StartupError, match="exited before answering"):
        await AcpDemuxServer(config).start()


async def test_agent_with_unknown_version_fails_start_up() -> None:
    """An agent naming a version the server does not speak (99, say)
    fails the v2 probe and the v1 retry, so start-up fails."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_VERSION": 99})
    with pytest.raises(StartupError, match="failed to initialize with v1 and v2"):
        await AcpDemuxServer(config).start()


async def test_pinned_v2_against_a_v1_agent_fails_start_up() -> None:
    """Pinning version 2 against an agent that answers 1 is a start-up
    error, telling the operator to pin 1."""
    files = Files()
    config = make_config(files, protocol_version=2)
    with pytest.raises(StartupError, match="version 2"):
        await AcpDemuxServer(config).start()
