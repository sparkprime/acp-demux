"""Id rewriting and blind forwarding.

Two clients choosing the same ids must not collide on the one stdio stream:
every client request gets a fresh server id and the response gets its
original id back. Notifications pass through untouched, and methods the
server knows nothing about are simply forwarded. Every forwarded command is
visible in the info log, its request answers with the measured round trip.
"""

from __future__ import annotations

import json
import logging
import re

import pytest
from harness import (
    Files,
    connect,
    expect_response,
    initialize,
    make_config,
    request,
    send,
    started,
)

pytestmark = pytest.mark.asyncio


async def test_identical_client_ids_do_not_collide() -> None:
    """Both clients use ids 1 and 2; each response goes to the right one,
    with its own id back."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with (
            connect(handle.ws_url) as ws_a,
            connect(handle.ws_url) as ws_b,
        ):
            await initialize(ws_a)
            await initialize(ws_b)
            await send(ws_a, {"jsonrpc": "2.0", "id": 1, "method": "session/new"})
            await send(ws_b, {"jsonrpc": "2.0", "id": 1, "method": "session/new"})
            new_a = await expect_response(ws_a, 1)
            new_b = await expect_response(ws_b, 1)
            assert new_a["result"]["sessionId"] == "s1"
            assert new_b["result"]["sessionId"] == "s2"
            # The agent saw two distinct server ids for the two requests.
            agent_ids = [
                json.loads(line)["id"]
                for line in handle.agent_log()
                if '"session/new"' in line
            ]
            assert agent_ids == sorted(set(agent_ids))


async def test_agent_sees_rewritten_ids_not_client_ids() -> None:
    """The agent log never contains the client's own request ids."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            await request(ws, 7, "session/list")
        for line in handle.agent_log():
            if "session/list" in line:
                assert json.loads(line)["id"] != 7


async def test_unknown_methods_are_forwarded_verbatim() -> None:
    """Anything the server has no reason to route specially just goes
    through, with only the id changed."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            response = await request(ws, "ext-1", "some/extension_method", {"x": 1})
            assert response["result"] == {}
            forwarded = [
                line for line in handle.agent_log() if "extension_method" in line
            ]
            assert len(forwarded) == 1
            sent = json.loads(forwarded[0])
            assert sent["params"] == {"x": 1}


async def test_client_cancel_is_translated_to_server_ids() -> None:
    """A client cancels its own id; the agent receives the rewritten id."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_UPDATES": 50, "FAKE_AGENT_INTERVAL": 0.05},
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            new = await request(ws, 1, "session/new")
            session_id = new["result"]["sessionId"]
            await send(
                ws,
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            await send(
                ws,
                {
                    "jsonrpc": "2.0",
                    "method": "$/cancel_request",
                    "params": {"requestId": 2},
                },
            )
            # The prompt response (or its cancellation) still comes back.
            response = await expect_response(ws, 2)
            assert "result" in response or "error" in response
            cancels = [
                json.loads(line)
                for line in handle.agent_log()
                if '"$/cancel_request"' in line
            ]
            assert len(cancels) == 1
            server_prompt_ids = [
                json.loads(line)["id"]
                for line in handle.agent_log()
                if '"session/prompt"' in line
            ]
            assert cancels[0]["params"]["requestId"] == server_prompt_ids[0]


async def test_client_response_with_unknown_id_is_dropped() -> None:
    """A response naming a request the agent never made is ignored."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            await send(ws, {"jsonrpc": "2.0", "id": 999, "result": {}})
            # The server must not crash; it still answers a later request.
            response = await request(ws, 5, "session/list")
            assert response["result"] == {"sessions": []}


async def test_every_routed_command_is_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Each command that goes through is one info line — method, session,
    connection — and a request's answer is logged with the round trip
    measured between routing out and routing back."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            with caplog.at_level(logging.INFO, logger="acp_demux.multiplexer"):
                await initialize(ws)
                new = await request(ws, 1, "session/new")
                session_id = new["result"]["sessionId"]
                await request(
                    ws,
                    2,
                    "session/prompt",
                    {"sessionId": session_id, "prompt": []},
                )
            texts = [record.getMessage() for record in caplog.records]
            assert any("answered from the cache" in text for text in texts)
            assert any(
                "client request session/new from <connection" in text for text in texts
            )
            assert any(
                f"client request session/prompt session={session_id} from" in text
                for text in texts
            )
            assert any(
                f"agent notification session/update session={session_id}" in text
                for text in texts
            )
            answered = [
                text for text in texts if re.search(r"answered in \d+\.\d{3}s$", text)
            ]
            assert len(answered) == 2  # session/new and session/prompt
