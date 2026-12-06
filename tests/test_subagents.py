"""Child sessions: announced by subagent_update, never attached to
(DESIGN 5.7).

A child session entry exists only to name its parent: everything for the
child resolves to the parent's root for routing, so tabs watching the parent
see the child's work without ever attaching to the child.
"""

from __future__ import annotations

import asyncio

import pytest
from harness import (
    Files,
    connect,
    initialize,
    make_config,
    recv_json,
    request,
    send,
    started,
)

pytestmark = pytest.mark.asyncio


async def test_child_updates_reach_the_parents_subscribers() -> None:
    """subagent_update registers the child; the child's own updates route to
    the parent's subscribers, on the child's sessionId."""
    files = Files()
    config = make_config(
        files,
        env={"FAKE_AGENT_SUBAGENT": "1", "FAKE_AGENT_UPDATES": "1"},
        protocol_version=1,
    )
    async with started(config, files) as handle:
        async with (
            connect(handle.ws_url) as watcher,
            connect(handle.ws_url) as outsider,
        ):
            await initialize(watcher)
            await initialize(outsider)
            response = await request(watcher, "new", "session/new")
            session_id = response["result"]["sessionId"]
            await request(outsider, "x", "session/list")  # just some traffic
            await send(
                watcher,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "session/prompt",
                    "params": {"sessionId": session_id, "prompt": []},
                },
            )
            child_id = None
            child_updates = 0
            parent_updates = 0
            while True:
                message = await recv_json(watcher)
                if message.get("id") == 1:
                    break  # the prompt response ends the turn
                update = message["params"]["update"]
                if update["sessionUpdate"] == "subagent_update":
                    child_id = update["sessionId"]
                elif message["params"]["sessionId"] != session_id:
                    assert message["params"]["sessionId"] == child_id
                    child_updates += 1
                else:
                    parent_updates += 1
            assert child_id and child_updates == 1 and parent_updates >= 1
            # The outsider, never attached, saw nothing at all.
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(outsider.recv(), 0.3)
