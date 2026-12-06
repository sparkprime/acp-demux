"""Attach, detach, replay scoping, and the reload that kills nothing
(DESIGN 5.5, 5.6, 5.9, 13) — the central behaviour of the server.

A closed socket is nobody's business but the sockets': the session keeps
running, another tab watching it is untouched, and a new connection can
resume it. A replay is meant for the one client that asked, so chunks that
append never reach a tab that already holds the transcript.
"""

from __future__ import annotations

import asyncio
import json
import time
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
    """Attach a connection with session/new and return the session id."""
    response = await request(ws, "new", "session/new")
    return response["result"]["sessionId"]


async def resume(ws: Any, session_id: str):
    """Attach with a resume; the v1 form replays nothing by itself."""
    return await request(ws, "resume", "session/resume", {"sessionId": session_id})


async def assert_silent(ws: Any, seconds: float = 0.3) -> None:
    """Nothing arrives within the window (a replay scoped to someone else,
    a dropped notification, and so on)."""
    with pytest.raises(asyncio.TimeoutError):
        await asyncio.wait_for(ws.recv(), seconds)


async def record_everything(ws: Any, seconds: float) -> list[dict[str, Any]]:
    """Everything that arrives within the window, then silence by force."""
    received: list[dict[str, Any]] = []
    try:
        while True:
            text = await asyncio.wait_for(ws.recv(), seconds)
            received.append(json.loads(text))
    except asyncio.TimeoutError:
        return received


async def test_unattached_session_request_is_refused() -> None:
    """A session-scoped request from a connection that never attached gets
    -32002 with data.sessionId, and the agent is not told."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with (
            connect(handle.ws_url) as owner,
            connect(handle.ws_url) as stranger,
        ):
            await initialize(owner)
            await initialize(stranger)
            session_id = await new_session(owner)
            refused = await request(
                stranger, 1, "session/prompt", {"sessionId": session_id, "prompt": []}
            )
            assert refused["error"]["code"] == -32002
            assert refused["error"]["data"] == {"sessionId": session_id}
            assert not any('"session/prompt"' in line for line in handle.agent_log())


async def test_attach_to_child_session_is_refused() -> None:
    """Clients attach to root sessions; a child (from a subagent_update)
    gets -32602."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_SUBAGENT": "1"}, protocol_version=1)
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            session_id = await new_session(ws)
            await send(
                ws,
                {
                    "jsonrpc": "2.0",
                    "id": "p",
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            # Wait for the child announcement.
            while True:
                update = await recv_json(ws)
                inner = update["params"]["update"]
                if inner["sessionUpdate"] == "subagent_update":
                    child_id = inner["sessionId"]
                    break
            refused = await request(ws, "r", "session/resume", {"sessionId": child_id})
            assert refused["error"]["code"] == -32602


async def test_two_tabs_share_one_session() -> None:
    """Both subscribers see the same updates; one prompt reaches both."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with (
            connect(handle.ws_url) as tab_a,
            connect(handle.ws_url) as tab_b,
        ):
            await initialize(tab_a)
            await initialize(tab_b)
            session_id = await new_session(tab_a)
            await resume(tab_b, session_id)
            await send(
                tab_a,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            # The response ends the turn only for the tab that prompted;
            # both saw the same chunks on the way.
            seen_a = 0
            while True:
                message = await recv_json(tab_a)
                if message.get("id") == 1:
                    break
                seen_a += 1
            seen_b = 0
            while seen_b < 2:
                message = await recv_json(tab_b)
                if "method" in message:
                    seen_b += 1
            assert seen_a == 2 and seen_b == 2
            await assert_silent(tab_b)


async def test_close_from_first_of_two_tabs_does_not_close() -> None:
    """With two subscribers, session/close detaches the sender and answers
    {} locally; the agent is never told, and the other tab keeps its
    session. The last viewer's close is forwarded."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with (
            connect(handle.ws_url) as tab_a,
            connect(handle.ws_url) as tab_b,
        ):
            await initialize(tab_a)
            await initialize(tab_b)
            session_id = await new_session(tab_a)
            await resume(tab_b, session_id)
            result = await request(tab_a, 1, "session/close", {"sessionId": session_id})
            assert result["result"] == {}
            assert not any('"session/close"' in line for line in handle.agent_log())
            # Tab A is detached: prompting now is -32002.
            refused = await request(
                tab_a, 2, "session/prompt", {"sessionId": session_id, "prompt": []}
            )
            assert refused["error"]["code"] == -32002
            # Tab B is the last subscriber; its close is forwarded.
            result = await request(tab_b, 3, "session/close", {"sessionId": session_id})
            assert result["result"] == {}
            assert any('"session/close"' in line for line in handle.agent_log())
            # ...and the session is gone from the table.
            refused = await request(
                tab_b, 4, "session/prompt", {"sessionId": session_id, "prompt": []}
            )
            assert refused["error"]["code"] == -32002


async def test_reload_mid_turn_loses_nothing() -> None:
    """The heart of it: a tab drops mid-turn, the agent keeps producing,
    and a new tab resumes and receives everything produced after the
    reattach — same agent process, never restarted. Chunks emitted while
    nobody was attached are gone (a real client re-syncs with a replay)."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_UPDATES": 60, "FAKE_AGENT_INTERVAL": 0.05},
        protocol_version=1,
    )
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
            first_chunk = await recv_json(first)
            assert first_chunk["params"]["update"]["content"]["text"].startswith("turn")
            # The socket is dropped mid-turn, just like a reload.
        await first_closed()
        async with connect(handle.ws_url) as second:
            await initialize(second)
            await resume(second, session_id)
            seen = 0
            while seen < 20:  # the turn is still running and it all arrives
                message = await recv_json(second)
                if message.get("id") == "resume":
                    continue
                assert message["params"]["update"]["content"]["text"].startswith("turn")
                seen += 1
        assert len(handle.agent_pids()) == 1  # never restarted


async def first_closed() -> None:
    """Give the dropped socket a moment to be noticed (nothing to await)."""
    await asyncio.sleep(0.2)


async def test_v1_replay_is_scoped_to_the_requester() -> None:
    """session/load streams history to the loading tab only; the other
    subscriber sees no chunks (their transcript would duplicate), and after
    the response everything flows to both again."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_REPLAY_CHUNKS": 5, "FAKE_AGENT_INTERVAL": 0.05},
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with (
            connect(handle.ws_url) as tab_a,
            connect(handle.ws_url) as tab_b,
        ):
            await initialize(tab_a)
            await initialize(tab_b)
            session_id = await new_session(tab_a)
            await resume(tab_b, session_id)
            await send(
                tab_b,
                {
                    "jsonrpc": "2.0",
                    "id": "load",
                    "method": "session/load",
                    "params": {"sessionId": session_id},
                },
            )
            # Tab B: five history chunks then the response.
            for _ in range(5):
                message = await recv_json(tab_b)
                assert message["params"]["update"]["content"]["text"] == "history"
            response = await expect_response(tab_b, "load")
            assert response["result"] == {}
            # Tab A saw none of the replay...
            await assert_silent(tab_a)
            # ...and both still get live updates.
            await send(
                tab_a,
                {
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            chunks_a = 0
            while True:
                message = await recv_json(tab_a)
                if message.get("id") == 9:
                    break
                assert message["params"]["update"]["content"]["text"] != "history"
                chunks_a += 1
            chunks_b = 0
            while chunks_b < 2:
                message = await recv_json(tab_b)
                if "method" in message:
                    assert message["params"]["update"]["content"]["text"] != "history"
                    chunks_b += 1


async def test_overlapping_replays_are_queued_per_session() -> None:
    """A second load of the same session waits for the first to finish, so
    the agent never interleaves two replays (the fake agent can interleave;
    the server's queue is what keeps them apart)."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_REPLAY_CHUNKS": 4, "FAKE_AGENT_INTERVAL": 0.1},
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with (
            connect(handle.ws_url) as tab_a,
            connect(handle.ws_url) as tab_b,
        ):
            await initialize(tab_a)
            await initialize(tab_b)
            session_id = await new_session(tab_a)
            await resume(tab_b, session_id)
            received_b: list[tuple[float, dict[str, Any]]] = []

            async def record() -> None:
                while True:
                    text = await tab_b.recv()
                    received_b.append((time.monotonic(), json.loads(text)))

            recorder = asyncio.create_task(record())
            await send(
                tab_a,
                {
                    "jsonrpc": "2.0",
                    "id": "load-a",
                    "method": "session/load",
                    "params": {"sessionId": session_id},
                },
            )
            await send(
                tab_b,
                {
                    "jsonrpc": "2.0",
                    "id": "load-b",
                    "method": "session/load",
                    "params": {"sessionId": session_id},
                },
            )
            # Tab A replays first and finishes...
            for _ in range(4):
                await recv_json(tab_a)
            assert (await expect_response(tab_a, "load-a"))["result"] == {}
            first_replay_done = time.monotonic()
            # ...and only then does Tab B's replay run; its recorder is the
            # only reader of that socket, so wait for its five messages.
            while len(received_b) < 5:
                await asyncio.sleep(0.05)
            recorder.cancel()
            chunk_times = [at for at, message in received_b if "method" in message]
            assert len(chunk_times) == 4
            response_times = [
                at for at, message in received_b if message.get("id") == "load-b"
            ]
            assert response_times
            assert min(chunk_times) >= first_replay_done


async def test_v2_replay_complete_ends_the_window() -> None:
    """v2: replayFrom streams to the loader, replay_complete marks the end,
    and later traffic reaches every subscriber again."""
    files = Files()
    config = make_config(
        files,
        env={
            "FAKE_AGENT_VERSION": 2,
            "FAKE_AGENT_REPLAY_CHUNKS": 3,
            "FAKE_AGENT_INTERVAL": 0.05,
        },
        protocol_version=2,
    )
    async with started(config, files) as handle:
        async with (
            connect(handle.ws_url) as tab_a,
            connect(handle.ws_url) as tab_b,
        ):
            await initialize(tab_a, version=2)
            await initialize(tab_b, version=2)
            session_id = await new_session(tab_a)
            await resume(tab_b, session_id)
            await send(
                tab_b,
                {
                    "jsonrpc": "2.0",
                    "id": "r",
                    "method": "session/resume",
                    "params": {
                        "sessionId": session_id,
                        "replayFrom": {"type": "start"},
                    },
                },
            )
            replay_done = False
            while not replay_done:
                message = await recv_json(tab_b)
                if message["params"]["update"]["sessionUpdate"] == "replay_complete":
                    replay_done = True
            assert (await expect_response(tab_b, "r"))["result"] == {}
            # Tab A saw no replay chunks and no marker — only the resumes'
            # state snapshots, which are idempotent and meant for everyone.
            recorded = await record_everything(tab_a, 0.3)
            assert recorded, "expected at least the resume snapshot"
            for message in recorded:
                assert message["params"]["update"]["sessionUpdate"] == "state_update"
            # A live prompt now reaches both tabs: the response ends up only
            # on the requester, the state changes on both.
            await send(
                tab_a,
                {
                    "jsonrpc": "2.0",
                    "id": "p",
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            while True:
                message = await recv_json(tab_a)
                if message.get("id") == "p":
                    break
                assert "history" not in json.dumps(message)
            while True:
                message = await recv_json(tab_b)
                update = message["params"]["update"]
                if (
                    update["sessionUpdate"] == "state_update"
                    and update.get("state") == "idle"
                ):
                    break
                assert "history" not in json.dumps(message)


async def test_updates_before_the_new_response_arrive_after_it() -> None:
    """An update naming a session before its session/new response is held
    and delivered right after the response, in order."""
    files = Files()
    config = make_config(files, env={"FAKE_AGENT_EARLY": "1"}, protocol_version=1)
    async with started(config, files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            response = await request(ws, "n", "session/new")
            session_id = response["result"]["sessionId"]
            early = await recv_json(ws)
            assert early["params"]["sessionId"] == session_id
            assert early["params"]["update"]["content"]["text"] == "early"


async def test_delete_drops_the_session() -> None:
    """session/delete is forwarded; on success the session is gone from the
    tables and later requests for it are -32002."""
    files = Files()
    async with started(make_config(files, protocol_version=1), files) as handle:
        async with connect(handle.ws_url) as ws:
            await initialize(ws)
            session_id = await new_session(ws)
            result = await request(ws, 1, "session/delete", {"sessionId": session_id})
            assert result["result"] == {}
            assert any('"session/delete"' in line for line in handle.agent_log())
            refused = await request(
                ws, 2, "session/prompt", {"sessionId": session_id, "prompt": []}
            )
            assert refused["error"]["code"] == -32002
