"""Start-up, initialization, and the both-die rule (DESIGN 5.1, 5.2, 13).

The server comes up initialized before it listens, answers every client's
``initialize`` from the one cached exchange, and dies with the agent — while
a requested shutdown stays exit 0 and takes the agent down gently.
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal

import pytest
import websockets.exceptions
from harness import (
    Files,
    connect,
    http_request,
    initialize,
    make_config,
    request,
    small_limits,
    started,
)

from acp_demux.errors import AgentExited
from acp_demux.server import run

pytestmark = pytest.mark.asyncio


async def test_probes_v2_then_spawns_fresh_for_v1() -> None:
    """A v1 agent answers the v2 probe with version 1; that process is
    replaced and the fresh one gets the v1 handshake."""
    files = Files()
    async with started(make_config(files), files) as handle:
        async with connect(handle.ws_url) as ws:
            result = await initialize(ws, 1)
            assert result["protocolVersion"] == 1
        assert len(handle.agent_pids()) == 2


async def test_v2_agent_negotiates_in_one_spawn() -> None:
    """A v2 agent answers the probe, so one process serves everything."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_VERSION": 2})
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            result = await initialize(ws, 2)
            assert result["protocolVersion"] == 2
        assert len(handle.agent_pids()) == 1


async def test_pinned_version_skips_the_probe() -> None:
    """A pinned version takes the one handshake; the agent runs once."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            result = await initialize(ws, 1)
            assert result["protocolVersion"] == 1
        assert len(handle.agent_pids()) == 1


async def test_client_initialize_version_rules() -> None:
    """Missing version: -32602. A version below the negotiated one:
    -32022 with the versions as data. At or above: the cached result, whose
    version the client then judges."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_VERSION": 2}, protocol_version=2)
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            missing = await request(ws, 1, "initialize", {})
            assert missing["error"]["code"] == -32602
            future = await request(ws, 2, "initialize", {"protocolVersion": 99})
            assert future["result"]["protocolVersion"] == 2
            same = await request(ws, 3, "initialize", {"protocolVersion": 2})
            assert same["result"]["protocolVersion"] == 2
            older = await request(ws, 4, "initialize", {"protocolVersion": 1})
            assert older["error"]["code"] == -32022
            assert older["error"]["data"] == {"requested": 1, "supported": [2]}


async def test_request_before_initialize_is_refused() -> None:
    """Any request before initialize is answered -32600 and never reaches
    the agent."""
    files = Files()
    async with started(make_config(files), files) as handle:
        async with connect(handle.ws_url) as ws:
            refused = await request(ws, 1, "session/list")
            assert refused["error"]["code"] == -32600
            assert not any("session/list" in line for line in handle.agent_log())
            await initialize(ws)
            ok = await request(ws, 2, "session/list")
            assert ok["result"] == {"sessions": []}
            assert any("session/list" in line for line in handle.agent_log())


async def test_agent_death_closes_sockets_with_1011() -> None:
    """SIGKILL the agent's group: every socket closes with 1011 and
    wait_closed raises AgentExited."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            await handle.kill_agent()
            with pytest.raises(websockets.exceptions.ConnectionClosed):
                await ws.recv()
            assert ws.close_code == 1011
        with pytest.raises(AgentExited) as exc_info:
            await handle.server.wait_closed()
        assert exc_info.value.returncode == -9  # killed by SIGKILL


async def test_agent_exiting_zero_is_still_a_failure() -> None:
    """An agent that exits 0 on its own has still killed every session, so
    the whole run exits non-zero."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_EXIT_AFTER": 0}, protocol_version=1)
    async with started(config, files) as handle:
        with pytest.raises(AgentExited) as exc_info:
            await handle.server.wait_closed()
        assert exc_info.value.returncode == 0
    assert await run(config) == 1


async def test_run_returns_agent_status_on_death() -> None:
    """run() exits with the agent's status when the agent dies first."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_EXIT_AFTER": 3}, protocol_version=1)
    assert await run(config) == 3


async def test_graceful_shutdown_ends_the_agent() -> None:
    """close() is the graceful path: the agent sees stdin EOF and exits 0,
    and no further process was spawned."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            await handle.stop()
        await asyncio.wait_for(handle.server.wait_closed(), 10)
        assert len(handle.agent_pids()) == 1


async def test_stubborn_agent_is_sigkilled_after_grace() -> None:
    """An agent that ignores EOF and SIGTERM is still ended by the group
    SIGKILL, and close() returns."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_STUBBORN": "1"}, limits=small_limits())
    async with started(config, files) as handle:
        await asyncio.wait_for(handle.stop(), 30)
        pids = handle.agent_pids()
        assert pids and _pid_alive(pids[-1]) is False


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


async def test_healthz_and_status_page() -> None:
    """Plain HTTP: /healthz answers 200 and the WebSocket path serves the
    status page; both are unauthenticated."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        status, _, body = await http_request(
            "GET", f"http://127.0.0.1:{handle.port}/healthz"
        )
        assert status == 200
        assert body == b"ok\n"
        status, _, body = await http_request("GET", f"http://127.0.0.1:{handle.port}/")
        assert status == 200
        assert body == b"acp-demux is running\n"
        status, _, _ = await http_request("GET", f"http://127.0.0.1:{handle.port}/nope")
        assert status == 404


async def test_non_json_agent_line_is_dropped(caplog: pytest.LogCaptureFixture) -> None:
    """A non-JSON line on the agent's stdout is logged and dropped; the
    server carries on serving."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_BADLINE": "1"}, protocol_version=1)
    with caplog.at_level(logging.WARNING, logger="acp_demux.multiplexer"):
        async with started(config, files) as handle:
            async with connect(handle.ws_url) as ws:
                result = await initialize(ws, 1)
                assert result["protocolVersion"] == 1
    assert any("non-JSON" in record.message for record in caplog.records)


async def test_agent_stderr_is_forwarded_to_the_log(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The agent's stderr lines are forwarded to the `acp_demux.agent`
    logger."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_STDERR": "1"}, protocol_version=1)
    with caplog.at_level(logging.INFO, logger="acp_demux.agent"):
        async with started(config, files) as handle:
            async with connect(handle.ws_url) as ws:
                await initialize(ws, 1)
    assert any("fake agent starting up" in record.message for record in caplog.records)


async def test_run_stops_on_sigterm() -> None:
    """run() exits 0 on SIGTERM, after a graceful shutdown."""
    files = Files()
    config = make_config(files, protocol_version=1)
    task = asyncio.ensure_future(run(config))
    try:
        await asyncio.sleep(1.0)  # let it come up
        os.kill(os.getpid(), signal.SIGTERM)
        assert await asyncio.wait_for(task, 15) == 0
    finally:
        if not task.done():
            task.cancel()
        asyncio.get_running_loop().remove_signal_handler(signal.SIGTERM)
