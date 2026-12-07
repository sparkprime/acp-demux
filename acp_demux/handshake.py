"""The server's own initialize handshake with the agent, and the cached
answer it serves to every client.

One agent process speaks one protocol version, so the server serves one
version at a time: it initializes the agent **once, at start-up** and answers
each client's `initialize` from that cached result, checking only the
version. A client that wants a version the agent does not speak finds out
from the answer, exactly as it would against a websocketd-wrapped agent.

The probe copies agent-mission-control's `negotiate.ts`: a v2-shaped
`initialize` first; if the agent does not answer v2, that process is killed
and a **fresh** one is asked with a v1-shaped request (an agent that rejected
the first request may have closed the socket, and one that answered v1 never
saw a v1 `clientInfo`). `--protocol-version` pins the shape and skips the
probing. The capability set the server advertises is the set mission control
sends, so it needs no change; `--client-capabilities` replaces it wholesale
(`acp-demux generate-capabilities` writes the default as an editable JSON
file). See `docs/decisions/server-answers-initialize.md`.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Mapping, cast

from acp_demux import jsonrpc
from acp_demux.agent_process import AgentProcess
from acp_demux.config import ServerConfig
from acp_demux.errors import StartupError

__all__ = [
    "HandshakeResult",
    "client_initialize_reply",
    "initialize_agent",
    "normalize_version",
]

logger = logging.getLogger(__name__)

SERVER_NAME = "acp-demux"
SERVER_VERSION = "0.1.0"
INITIALIZE_TIMEOUT = 30.0

#: The v1 capabilities the server advertises for all its clients by default:
#: elicitation, plan, compaction, notices, boolean config options, subagents
#: and opencode's child-session flag; no `fs` and no `terminal`. The same set
#: agent-mission-control sends, so its v1 handshake works unchanged.
V1_DEFAULT_CLIENT_CAPABILITIES: dict[str, Any] = {
    "elicitation": {"form": {}, "url": {}},
    "session": {"compaction": {}, "notices": {}, "configOptions": {"boolean": {}}},
    "subagents": {},
    "plan": {},
    "_meta": {"opencode/child-session-updates": True},
}

#: The same capabilities in v2's shape (v2 nests everything the same way from
#: the client's side; the opencode flag moves to the top-level `_meta`).
V2_DEFAULT_CAPABILITIES: dict[str, Any] = {
    "elicitation": {"form": {}, "url": {}},
    "session": {"compaction": {}, "notices": {}, "configOptions": {"boolean": {}}},
    "subagents": {},
    "plan": {},
}


@dataclass(frozen=True, slots=True)
class HandshakeResult:
    """The negotiated initialize answer, served to every client verbatim.

    `initialize_result` is the raw result object from the agent's
    `initialize` response; its `protocolVersion` is the negotiated version.
    """

    initialize_result: Mapping[str, Any]
    protocol_version: int


def normalize_version(value: Any) -> int | None:
    """The wire value is numeric; a string is tolerated. Any integer is
    returned as-is (a client asking for 99 still gets the cached answer,
    whose version it then judges, exactly as an agent answers today); only
    a missing or non-numeric version is invalid."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.isdigit():
        return int(value)
    return None


def _v2_params(capabilities: Mapping[str, Any] | None) -> dict[str, Any]:
    params: dict[str, Any] = {
        "protocolVersion": 2,
        "info": {
            "name": SERVER_NAME,
            "title": "acp-demux",
            "version": SERVER_VERSION,
        },
        "capabilities": (
            capabilities if capabilities is not None else V2_DEFAULT_CAPABILITIES
        ),
    }
    if capabilities is None:
        params["_meta"] = {"opencode/child-session-updates": True}
    return params


def _v1_params(capabilities: Mapping[str, Any] | None) -> dict[str, Any]:
    return {
        "protocolVersion": 1,
        "clientInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        "clientCapabilities": (
            capabilities if capabilities is not None else V1_DEFAULT_CLIENT_CAPABILITIES
        ),
    }


class _Probe:
    """Collects the agent's answer to one initialize request, buffering
    every other line the agent produces meanwhile, for replay once the
    multiplexer takes over the stream."""

    def __init__(self, request_id: int) -> None:
        self._request_id = request_id
        self.lines: list[str] = []
        self.answer: asyncio.Future[jsonrpc.Response] = (
            asyncio.get_running_loop().create_future()
        )

    def __call__(self, text: str) -> None:
        msg = jsonrpc.parse(text)
        if (
            isinstance(msg, jsonrpc.Response)
            and msg.id == self._request_id
            and not self.answer.done()
        ):
            self.answer.set_result(msg)
        else:
            self.lines.append(text)


@dataclass(frozen=True, slots=True)
class _Attempt:
    """One initialize exchange against one fresh process."""

    agent: AgentProcess
    response: jsonrpc.Response
    probe: _Probe
    version: int | None


async def _attempt(
    spawn: Callable[[], Awaitable[AgentProcess]],
    params: Mapping[str, Any],
    expected_version: int,
) -> _Attempt:
    agent = await spawn()
    probe = _Probe(expected_version)
    agent.set_on_line(probe)
    await agent.send(
        jsonrpc.dumps(
            {
                "jsonrpc": "2.0",
                "id": expected_version,
                "method": "initialize",
                "params": params,
            }
        )
    )
    answer_task = asyncio.ensure_future(probe.answer)
    await asyncio.wait(
        [answer_task, agent.death],
        return_when=asyncio.FIRST_COMPLETED,
        timeout=INITIALIZE_TIMEOUT,
    )
    if not probe.answer.done():
        answer_task.cancel()
        report = agent.exit_report()
        agent.dispose()
        raise StartupError(
            f"agent exited before answering initialize (status {report.returncode!r}); "
            f"stderr tail: {report.stderr_tail!r}"
        )
    response = probe.answer.result()
    version = None
    if response.error is None and isinstance(response.result, dict):
        # The isinstance above narrows result to dict[Unknown, Unknown]; the
        # cast returns it to what the schema says it is.
        result = cast(
            "dict[str, Any]",
            response.result,  # pyright: ignore[reportUnknownMemberType]
        )
        version = normalize_version(result.get("protocolVersion"))
    if version is None:
        if response.error is not None:
            logger.info("agent refused initialize: %s", response.error.message)
        else:
            logger.info("agent answered an unrecognized protocolVersion to initialize")
    return _Attempt(agent, response, probe, version)


async def initialize_agent(
    spawn: Callable[[], Awaitable[AgentProcess]],
    config: ServerConfig,
) -> tuple[AgentProcess, HandshakeResult, list[str]]:
    """Initialize the agent, probing when no version is pinned.

    Returns the live process, the cached handshake result, and the lines the
    agent produced outside the exchange (to be replayed into the
    multiplexer). Raises :class:`StartupError` when the agent never comes up.
    """
    caps = config.client_capabilities
    if config.protocol_version == 2:
        attempt = await _attempt(spawn, _v2_params(caps), 2)
        if attempt.version != 2:
            attempt.agent.dispose()
            raise StartupError(
                "agent does not speak protocol version 2; use --protocol-version 1"
            )
        return attempt.agent, _result(attempt), attempt.probe.lines
    if config.protocol_version == 1:
        attempt = await _attempt(spawn, _v1_params(caps), 1)
        if attempt.version not in (1, 2):
            attempt.agent.dispose()
            raise StartupError("agent failed the v1 initialize")
        return attempt.agent, _result(attempt), attempt.probe.lines

    # No pin: try v2, then a fresh process with v1.
    try:
        attempt = await _attempt(spawn, _v2_params(caps), 2)
    except StartupError as exc:
        logger.info("v2 probe failed (%s); retrying with v1 on a fresh process", exc)
        attempt = None
    if attempt is not None and attempt.version == 2:
        return attempt.agent, _result(attempt), attempt.probe.lines
    if attempt is not None:
        await _discard(attempt.agent)
        attempt.agent.dispose()
    second = await _attempt(spawn, _v1_params(caps), 1)
    if second.version not in (1, 2):
        second.agent.dispose()
        raise StartupError("agent failed to initialize with v1 and v2")
    logger.info("agent negotiated protocol version %d", second.version)
    return second.agent, _result(second), second.probe.lines


def _result(attempt: _Attempt) -> HandshakeResult:
    assert attempt.response.result is not None
    return HandshakeResult(attempt.response.result, attempt.version or 1)


async def _discard(agent: AgentProcess) -> None:
    """Kill a probed process that answered the wrong version."""
    await agent.shutdown(5.0)


def client_initialize_reply(result: HandshakeResult, request: jsonrpc.Request) -> str:
    """The server's answer to a client's initialize, from the cache.

    A missing or unrecognized version is `-32602`; a version at or above the
    negotiated one gets the cached result (whose own `protocolVersion` is the
    negotiated one, which the client then judges); a version below it gets
    `-32022` with the requested and supported versions as structured data.
    """
    requested = normalize_version(request.params.get("protocolVersion"))
    if requested is None:
        return jsonrpc.error_text(
            request.id, jsonrpc.INVALID_PARAMS, "Invalid protocol version"
        )
    if requested >= result.protocol_version:
        return jsonrpc.result_text(request.id, dict(result.initialize_result))
    return jsonrpc.error_text(
        request.id,
        jsonrpc.UNSUPPORTED_PROTOCOL_VERSION,
        "Unsupported protocol version",
        data={"requested": requested, "supported": [result.protocol_version]},
    )
