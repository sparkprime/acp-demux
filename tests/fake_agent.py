"""A scriptable ACP agent, run as the server's subprocess by every test.

It speaks v1 or v2 over stdio (one JSON-RPC message per line) and its
behaviour is chosen with FAKE_AGENT_* environment variables, so a scenario
is a server config plus a few knobs instead of a new fake per test:

- FAKE_AGENT_VERSION: answer this protocolVersion to any initialize (1 or
  2; default 1). The v2-shaped probe from the server gets this answer too,
  which is how the probe's kill-and-respawn path is exercised.
- FAKE_AGENT_LOG / FAKE_AGENT_PIDFILE: append every received line / every
  spawn's pid, so tests can assert what the agent saw and how often it ran.
- FAKE_AGENT_UPDATES / FAKE_AGENT_INTERVAL: chunks per prompt and the delay
  between them (default 2 / 0.01s), so a test can drop a socket mid-turn.
- FAKE_AGENT_PERMISSION: during each prompt, send a session/request_permission
  and wait for the answer before finishing the turn.
- FAKE_AGENT_SUBAGENT: during each prompt, announce a child session and send
  the child's updates on the child's own sessionId.
- FAKE_AGENT_REPLAY_CHUNKS: chunks a load/resume-with-replay streams.
- FAKE_AGENT_EXIT_AFTER: exit with this status right after initialize.
- FAKE_AGENT_STUBBORN: ignore stdin EOF (the server must SIGKILL the group).
- FAKE_AGENT_BADLINE: emit one non-JSON line before answering initialize.
- FAKE_AGENT_STDERR: emit one stderr line at start.
- FAKE_AGENT_FS: answer session/prompt by asking fs/read_text_file (the
  server never advertises fs support, so this exercises the -32601 answer).

Everything it does not understand is answered with an empty result, which is
what lets tests forward arbitrary methods through the server untouched.
"""

from __future__ import annotations

import asyncio
import json
import os
import signal
import sys
from typing import Any

VERSION = int(os.environ.get("FAKE_AGENT_VERSION", "1"))
UPDATES = int(os.environ.get("FAKE_AGENT_UPDATES", "2"))
INTERVAL = float(os.environ.get("FAKE_AGENT_INTERVAL", "0.01"))
PERMISSION = os.environ.get("FAKE_AGENT_PERMISSION", "") == "1"
SUBAGENT = os.environ.get("FAKE_AGENT_SUBAGENT", "") == "1"
REPLAY_CHUNKS = int(os.environ.get("FAKE_AGENT_REPLAY_CHUNKS", "3"))
EXIT_AFTER = os.environ.get("FAKE_AGENT_EXIT_AFTER", "")
STUBBORN = os.environ.get("FAKE_AGENT_STUBBORN", "") == "1"
BADLINE = os.environ.get("FAKE_AGENT_BADLINE", "") == "1"
STDERR = os.environ.get("FAKE_AGENT_STDERR", "") == "1"
FS = os.environ.get("FAKE_AGENT_FS", "") == "1"
EARLY = os.environ.get("FAKE_AGENT_EARLY", "") == "1"
CANCEL = os.environ.get("FAKE_AGENT_CANCEL", "") == "1"
STRAY = os.environ.get("FAKE_AGENT_STRAY", "") == "1"
STRAY_REQUEST = os.environ.get("FAKE_AGENT_STRAY_REQUEST", "") == "1"
HUGE = os.environ.get("FAKE_AGENT_HUGE", "") == "1"
STARTUP_DEATH = os.environ.get("FAKE_AGENT_STARTUP_DEATH", "") == "1"
LOG_PATH = os.environ.get("FAKE_AGENT_LOG")
PIDFILE = os.environ.get("FAKE_AGENT_PIDFILE")

AGENT_INFO = {"name": "fake-agent", "version": "0.1.0"}
AGENT_CAPS = {
    "loadSession": True,
    "promptCapabilities": {"image": False, "audio": False, "embeddedContext": False},
    "sessionCapabilities": {
        "list": True,
        "resume": True,
        "close": True,
        "delete": True,
        "fork": True,
    },
}


def write(message: dict[str, Any]) -> None:
    """One line to stdout, flushed immediately."""
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def log_received(text: str) -> None:
    """Append one received line to the log tests read."""
    if LOG_PATH:
        with open(LOG_PATH, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def chunk(session_id: str, text: str) -> dict[str, Any]:
    """One agent_message_chunk update."""
    return {
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {
            "sessionId": session_id,
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": text},
            },
        },
    }


def state(
    session_id: str, state_name: str, stop_reason: str | None = None
) -> dict[str, Any]:
    """One v2 state_update notification."""
    update: dict[str, Any] = {"sessionUpdate": "state_update", "state": state_name}
    if stop_reason is not None:
        update["stopReason"] = stop_reason
    return {
        "jsonrpc": "2.0",
        "method": "session/update",
        "params": {"sessionId": session_id, "update": update},
    }


async def stream_updates(session_id: str, count: int, text: str) -> None:
    """count chunks, INTERVAL apart."""
    for _ in range(count):
        await asyncio.sleep(INTERVAL)
        write(chunk(session_id, text))


async def read_stdin() -> str:
    """One line of stdin, off the event loop (the executor thread blocks)."""
    return await asyncio.get_running_loop().run_in_executor(None, sys.stdin.readline)


async def run_load(session_id: str, msg_id: Any) -> None:
    """Stream the history, then answer; concurrent with the dispatch loop."""
    await stream_updates(session_id, REPLAY_CHUNKS, "history")
    write({"jsonrpc": "2.0", "id": msg_id, "result": {}})


async def run_prompt(session_id: str, msg_id: Any, answered: asyncio.Event) -> None:
    """One turn: chunks (a child's, optionally), a permission prompt
    optionally, and the version-appropriate end of turn."""
    if VERSION == 2:
        write({"jsonrpc": "2.0", "id": msg_id, "result": {"messageId": f"m{msg_id}"}})
        write(state(session_id, "running"))
    if PERMISSION:
        write(
            {
                "jsonrpc": "2.0",
                "id": f"perm-{msg_id}",
                "method": "session/request_permission",
                "params": {
                    "sessionId": session_id,
                    "options": [
                        {"optionId": "allow", "name": "Allow", "kind": "enable_once"},
                        {
                            "optionId": "reject",
                            "name": "Reject",
                            "kind": "disable_once",
                        },
                    ],
                },
            }
        )
        if CANCEL:
            # The agent retracts its own question before any answer arrives.
            await asyncio.sleep(INTERVAL)
            write(
                {
                    "jsonrpc": "2.0",
                    "method": "$/cancel_request",
                    "params": {"requestId": f"perm-{msg_id}"},
                }
            )
        else:
            await answered.wait()
    if SUBAGENT:
        child_id = f"child-{session_id}"
        write(
            {
                "jsonrpc": "2.0",
                "method": "session/update",
                "params": {
                    "sessionId": session_id,
                    "update": {
                        "sessionUpdate": "subagent_update",
                        "sessionId": child_id,
                        "title": "investigator",
                    },
                },
            }
        )
        await stream_updates(child_id, UPDATES, "child working")
    await stream_updates(session_id, UPDATES, f"turn of {session_id}")
    if VERSION == 2:
        write(state(session_id, "idle", "end_turn"))
    else:
        write({"jsonrpc": "2.0", "id": msg_id, "result": {"stopReason": "end_turn"}})


async def main() -> None:
    """The dispatch loop; one line in, one response or a spawned task out."""
    if STARTUP_DEATH:
        sys.exit(1)
    if PIDFILE:
        with open(PIDFILE, "a", encoding="utf-8") as handle:
            handle.write(f"{os.getpid()}\n")
    if STDERR:
        sys.stderr.write("fake agent starting up\n")
        sys.stderr.flush()
    if STUBBORN:
        # A stubborn agent ignores both the stdin EOF and SIGTERM, so only
        # the server's final SIGKILL can end it.
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    sessions: list[str] = []
    next_session = 0
    permission_answered = asyncio.Event()

    while True:
        line = await read_stdin()
        if not line:
            # Stdin EOF is the ACP shutdown; a stubborn agent ignores it so
            # the server has to escalate to signals.
            if STUBBORN:
                while True:
                    await asyncio.sleep(3600)
            return
        line = line.strip()
        if not line:
            continue
        log_received(line)
        try:
            message = json.loads(line)
        except ValueError:
            continue
        method = message.get("method")
        msg_id = message.get("id")
        params = message.get("params", {})
        if method is None:
            # A response to a request this agent made (permission answers).
            permission_answered.set()
            continue
        if msg_id is None:
            # A notification; there is nothing to answer.
            continue
        if method == "initialize":
            if BADLINE:
                sys.stdout.write("this line is not JSON\n")
                sys.stdout.flush()
            if STRAY:
                # An update naming a session nothing attached to and nothing
                # is creating: the server warns and drops it.
                write(chunk("s-unknown", "stray"))
            if STRAY_REQUEST:
                # A request for an unknown session: answered -32602 by the
                # server and never broadcast.
                write(
                    {
                        "jsonrpc": "2.0",
                        "id": "stray-req",
                        "method": "session/request_permission",
                        "params": {"sessionId": "s-unknown", "options": []},
                    }
                )
            write(
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "protocolVersion": VERSION,
                        "agentInfo": AGENT_INFO,
                        "agentCapabilities": AGENT_CAPS,
                    },
                }
            )

            if EXIT_AFTER:
                sys.stdout.flush()
                sys.exit(int(EXIT_AFTER))
            continue
        if method == "session/new":
            next_session += 1
            session_id = f"s{next_session}"
            sessions.append(session_id)
            if EARLY:
                # An update naming the session before its response, as a v2
                # agent may send; the server holds it and delivers it after
                # the response.
                await asyncio.sleep(0)
                write(chunk(session_id, "early"))
            write({"jsonrpc": "2.0", "id": msg_id, "result": {"sessionId": session_id}})
            continue
        if method == "session/prompt":
            session_id = params.get("sessionId")
            if FS:
                write(
                    {
                        "jsonrpc": "2.0",
                        "id": f"fs-{msg_id}",
                        "method": "fs/read_text_file",
                        "params": {"path": "/tmp/opencode/agent.txt"},
                    }
                )
                continue
            asyncio.create_task(run_prompt(session_id, msg_id, permission_answered))
            continue
        if method == "session/load":
            session_id = params.get("sessionId")
            sessions.append(session_id)
            # A concurrent replay, so the server's replay queueing (not the
            # agent's own serialization) is what keeps two replays apart.
            asyncio.create_task(run_load(session_id, msg_id))
            continue
        if method == "session/resume":
            session_id = params.get("sessionId")
            if session_id not in sessions:
                sessions.append(session_id)
            if VERSION == 2:
                if params.get("replayFrom") is not None:
                    await stream_updates(session_id, REPLAY_CHUNKS, "history")
                    write(
                        {
                            "jsonrpc": "2.0",
                            "method": "session/update",
                            "params": {
                                "sessionId": session_id,
                                "update": {"sessionUpdate": "replay_complete"},
                            },
                        }
                    )
                write(state(session_id, "idle"))
            write({"jsonrpc": "2.0", "id": msg_id, "result": {}})
            continue
        if method in ("session/close", "session/delete"):
            if params.get("sessionId") in sessions:
                sessions.remove(params["sessionId"])
            write({"jsonrpc": "2.0", "id": msg_id, "result": {}})
            continue
        if method == "session/list":
            write({"jsonrpc": "2.0", "id": msg_id, "result": {"sessions": []}})
            if HUGE:
                # A single line over the server's max_message_size, once it
                # is serving: the stream cannot be resynchronized, so the
                # server treats it as a crash.
                sys.stdout.write("x" * 65536 + "\n")
                sys.stdout.flush()
            continue
        write({"jsonrpc": "2.0", "id": msg_id, "result": {}})


if __name__ == "__main__":
    asyncio.run(main())
