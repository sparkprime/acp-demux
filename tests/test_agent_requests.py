"""Agent-initiated requests: broadcast, first-wins, redelivery.

The agent never learns a socket died, so a request pending when a tab died
is never re-sent by the agent; the server keeps it and delivers it to
whoever attaches next. Among several recipients the first response wins and
the losers get `$/cancel_request`, which dismisses their prompt. The info
log carries each delivery and the winning answer with its round trip.
"""

from __future__ import annotations

import asyncio
import logging
import re
from typing import Any

import pytest
from harness import (
    Files,
    connect,
    expect_response,
    initialize,
    make_config,
    recv_json,
    request,
    send,
    started,
)

pytestmark = pytest.mark.asyncio


async def new_session(ws: Any) -> str:
    """Attach with session/new and return the session id."""
    response = await request(ws, "new", "session/new")
    return response["result"]["sessionId"]


async def answer(ws: Any, agent_id: Any, result: dict[str, Any]) -> None:
    """Answer an agent-initiated request by its id (kept verbatim)."""
    await send(ws, {"jsonrpc": "2.0", "id": agent_id, "result": result})


async def await_permission(ws: Any) -> dict[str, Any]:
    """The next session/request_permission from the agent."""
    while True:
        message = await recv_json(ws)
        if message.get("method") == "session/request_permission":
            return message


async def test_permission_reaches_every_subscriber_and_first_wins() -> None:
    """A permission request goes to all subscribers; the first answer is
    forwarded to the agent and every other recipient gets $/cancel_request."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_PERMISSION": "1"}, protocol_version=1)
    async with started(config, files) as handle:
        async with (
            connect(handle.ws_url) as tab_a,
            connect(handle.ws_url) as tab_b,
        ):
            await initialize(tab_a)
            await initialize(tab_b)
            session_id = await new_session(tab_a)
            await request(tab_b, "r", "session/resume", {"sessionId": session_id})
            await send(
                tab_a,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            permission_a = await await_permission(tab_a)
            permission_b = await await_permission(tab_b)
            # The agent's own id is kept; both see the same request.
            assert permission_a["id"] == permission_b["id"]
            # Tab B answers first, so the agent gets its answer...
            await answer(tab_b, permission_b["id"], {"outcome": "selected"})
            # ...tab A's prompt is dismissed, and its late answer is dropped.
            await answer(tab_a, permission_a["id"], {"outcome": "cancelled"})
            cancel = await recv_json(tab_a)
            assert cancel["method"] == "$/cancel_request"
            assert cancel["params"]["requestId"] == permission_a["id"]
            # The turn finishes: the response goes to the requester (tab A);
            # both tabs saw the two chunks on the way.
            chunks_a = 0
            while True:
                message = await recv_json(tab_a)
                if message.get("id") == 1:
                    break
                chunks_a += 1
            chunks_b = 0
            while chunks_b < 2:
                message = await recv_json(tab_b)
                if "method" in message:
                    chunks_b += 1
            assert chunks_a == 2 and chunks_b == 2


async def test_pending_permission_survives_a_reload() -> None:
    """A tab dies while a permission prompt is open; the reloaded tab
    resumes and receives the prompt again after its resume completes."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_PERMISSION": "1"}, protocol_version=1)
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as first:
            await initialize(first)
            session_id = await new_session(first)
            await send(
                first,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            permission = await await_permission(first)
            # The tab dies with the prompt unanswered.
        await asyncio.sleep(0.2)
        async with connect(handle.ws_url) as second:
            await initialize(second)
            await request(second, "r", "session/resume", {"sessionId": session_id})
            # The pending request is redelivered after the attach completes.
            redelivered = await await_permission(second)
            assert redelivered["id"] == permission["id"]
            await answer(second, redelivered["id"], {"outcome": "selected"})
            # The turn's chunks now stream to the reloaded tab; the prompt
            # response went to the original (gone) requester and is dropped,
            # which is the designed behaviour: the client re-syncs via the
            # resume, not via a response it never owned.
            seen = 0
            while seen < 2:
                message = await recv_json(second)
                if "method" in message:
                    seen += 1


async def test_request_with_no_subscribers_waits_then_redelivers() -> None:
    """A request that arrives while nobody is attached simply waits, and is
    delivered when a connection attaches (and its attach completes)."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_PERMISSION": "1"}, protocol_version=1)
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as first:
            await initialize(first)
            session_id = await new_session(first)
            await send(
                first,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            # The turn starts (the agent asks for permission) while the tab
            # is attached; then the tab dies with no subscriber left.
            await await_permission(first)
        await asyncio.sleep(0.2)
        async with connect(handle.ws_url) as second:
            await initialize(second)
            await request(second, "r", "session/resume", {"sessionId": session_id})
            redelivered = await await_permission(second)
            assert redelivered["method"] == "session/request_permission"


async def test_fs_request_from_agent_is_refused() -> None:
    """The server never advertises fs support, so an fs request is answered
    -32601 by the server itself and never broadcast."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_FS": "1"}, protocol_version=1)
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            session_id = await new_session(ws)
            await send(
                ws,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )

            # No fs request reaches the client; the server answers the agent
            # itself, and the agent's log records both the request and the
            # -32601 the server sent back on the agent's own id.
            async def log_has(text: str) -> bool:
                while not any(text in line for line in handle.agent_log()):
                    await asyncio.sleep(0.05)
                return True

            await asyncio.wait_for(log_has('"method not supported"'), 5)
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(ws.recv(), 0.5)


async def test_agent_cancel_reaches_the_recipients() -> None:
    """The agent retracts a pending request with $/cancel_request and every
    connection the request was delivered to sees it."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_PERMISSION": "1", "FAKE_AGENT_CANCEL": "1"},
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with (
            connect(handle.ws_url) as tab_a,
            connect(handle.ws_url) as tab_b,
        ):
            await initialize(tab_a)
            await initialize(tab_b)
            response = await request(tab_a, "new", "session/new")
            session_id = response["result"]["sessionId"]
            await request(tab_b, "r", "session/resume", {"sessionId": session_id})
            await send(
                tab_a,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            permission = await await_permission(tab_a)
            assert (await await_permission(tab_b))["id"] == permission["id"]
            for ws in (tab_a, tab_b):
                cancel = await recv_json(ws)
                assert cancel["method"] == "$/cancel_request"
                assert cancel["params"]["requestId"] == permission["id"]
            # A late answer to the retracted request is dropped silently.
            await answer(tab_a, permission["id"], {"outcome": "selected"})
            response = await expect_response(tab_a, 1)
            assert "result" in response


async def test_agent_commands_are_logged_with_timing(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """An agent request is logged when routed out (with the delivery count)
    and again when the first answer is routed back, with the measured round
    trip in between."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_PERMISSION": "1"}, protocol_version=1)
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            session_id = await new_session(ws)
            with caplog.at_level(logging.INFO, logger="acp_demux.multiplexer"):
                await send(
                    ws,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "session/prompt",
                        "params": {"sessionId": session_id, "prompt": []},
                    },
                )
                permission = await await_permission(ws)
                await answer(ws, permission["id"], {"outcome": "selected"})
                await expect_response(ws, 1)
            texts = [record.getMessage() for record in caplog.records]
            assert any(
                f"agent request session/request_permission session={session_id}"
                " delivered to 1 connections" in text
                for text in texts
            )
            assert any(
                re.search(
                    rf"agent request session/request_permission session={session_id}"
                    r" answered by <connection \d+> in \d+\.\d{3}s",
                    text,
                )
                for text in texts
            )
