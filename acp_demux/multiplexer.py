"""The Multiplexer: one agent stream shared by many connections.

Routing state lives here and nowhere else, and it is only mutated from
synchronous code paths, so there are no locks: the agent-stdout reader calls
:meth:`Multiplexer.on_agent_line` and each connection's reader task calls
:meth:`Multiplexer.on_client_text`, and neither awaits between reading state
and changing it. The one await in a client message's life is the final write
to the agent's stdin (:meth:`AgentChannel.send`), the backpressure point.

Ids are the one thing the multiplexer rewrites. Client requests get a fresh
server-wide integer id, and the mapping back is kept until the agent answers;
agent requests keep the agent's own id (unique on its stream already).
Everything else — notifications, agent requests, `$/cancel_request` — is
forwarded byte for byte, in the order the agent sent it, because ACP
requires per-session ordering and forbids resynchronizing.

Sessions are routed by `params.sessionId` alone, which is what lets the
multiplexer stay ignorant of the rest of the protocol: a notification for
session S goes to every subscriber of S's root session; a request from the
agent for S goes to those same connections, the **first** response wins, and
the losers get `$/cancel_request`. Attach state is created when the request
is sent, so traffic that names a session before its attach response can still
be routed. A closed socket changes nothing for the agent: the connection is
simply removed from the subscribers, the session keeps running, and a new
connection can resume it.

Every message the multiplexer routes is logged at info, so the log alone
reconstructs a session's flow. A request's answer is logged with the time
between routing the request out and routing its answer back (`started` on
the pending), so the log shows the pace as well.
"""

from __future__ import annotations

import itertools
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Protocol, TypeGuard, cast

from acp_demux import jsonrpc
from acp_demux.config import Limits
from acp_demux.handshake import HandshakeResult, client_initialize_reply

__all__ = [
    "AgentChannel",
    "ATTACH_METHODS",
    "ClientChannel",
    "Connection",
    "Multiplexer",
    "PendingAgentRequest",
    "PendingClientRequest",
    "Session",
]

logger = logging.getLogger(__name__)

#: The methods whose success attaches a connection to a session. New ones are
#: one line here, provided the id comes from the response (like `new`/`fork`)
#: or from the request params (like `load`/`resume`).
ATTACH_METHODS = ("session/new", "session/load", "session/resume", "session/fork")

CANCEL_METHOD = "$/cancel_request"


class ClientChannel(Protocol):
    """A client socket as the multiplexer sees it: enqueue or close.

    `send` never blocks (it enqueues on a bounded outbox and may close the
    connection with 1013 when that outbox is full — see
    :mod:`acp_demux.server`); this is what keeps routing synchronous.
    """

    def send(self, text: str) -> None:
        """Enqueue one message without ever blocking."""

    def close(self, code: int, reason: str) -> None:
        """Close the socket with a WebSocket close code."""


class AgentChannel(Protocol):
    """The agent's stdin as the multiplexer sees it."""

    async def send(self, text: str) -> None:
        """Send one message; awaiting it is the backpressure point."""


@dataclass(slots=True)
class PendingClientRequest:
    """A client request in flight to the agent, keyed by the rewritten id.
    `started` is the clock reading when the request was routed out, so the
    answer can be logged with its round-trip time."""

    connection: Connection
    original_id: int | str
    method: str
    session_id: str | None
    replays: bool = False
    started: float = 0.0


@dataclass(slots=True)
class PendingAgentRequest:
    """An agent request in flight to the clients.

    The raw line is kept so redelivery needs no re-serialization;
    `delivered_to` tracks which connections have seen it, both to send the
    losers a `$/cancel_request` when the first response arrives and to know
    what a newly attached connection has not seen yet.
    """

    key: jsonrpc.RequestKey
    session_id: str | None
    method: str
    raw: str
    started: float = 0.0
    delivered_to: set["Connection"] = field(default_factory=set["Connection"])


@dataclass(slots=True)
class _Held:
    """Notifications for a session id the table has no entry for yet."""

    messages: list[tuple[float, str]] = field(default_factory=list[tuple[float, str]])


@dataclass(slots=True)
class Session:
    """Routing state for one session id.

    `subscribers` live on the **root** session only; a child session entry
    exists just to name its parent, and everything for a child resolves to
    the parent's root for routing and authorization. `replay_to` scopes
    replay traffic to the one connection that asked for it.
    """

    id: str
    parent: str | None
    subscribers: set["Connection"] = field(default_factory=set["Connection"])
    replay_to: Connection | None = None
    prompts_in_flight: int = 0
    replay_queue: list[tuple["Connection", str]] = field(
        default_factory=list[tuple["Connection", str]]
    )
    #: Entry created optimistically by a pending load/resume; rolled back if
    #: the attach fails with no other subscriber to keep it alive.
    created_pending: bool = False


class Connection:
    """One client socket's routing identity.

    The principal and the outbox live in :mod:`acp_demux.server`; this
    object is what routing keys and logs refer to. `initialized` gates every
    request except `initialize` itself, which the server answers from its
    cache any number of times.
    """

    _ids = itertools.count(1)

    def __init__(self, channel: ClientChannel) -> None:
        self.id = next(Connection._ids)
        self.channel = channel
        self.initialized = False
        #: Server-written ids of this connection's requests in flight.
        self.pending: dict[int, PendingClientRequest] = {}

    def __repr__(self) -> str:
        return f"<connection {self.id}>"


class Multiplexer:
    """All routing state: sessions, id maps, held messages.

    ``on_agent_line`` is synchronous; the few things it must send to the
    agent (error answers to unroutable requests) are collected and the server
    drains them with :meth:`take_agent_sends` after each line. Queued replay
    requests work the same way through :meth:`take_replay_followups`.
    """

    def __init__(
        self, agent: AgentChannel, handshake: HandshakeResult, limits: Limits
    ) -> None:
        self._agent = agent
        self._handshake = handshake
        self._limits = limits
        self._next_id = itertools.count(1)
        self._connections: set[Connection] = set()
        #: Server-written id -> in-flight client request.
        self._pending_client: dict[int, PendingClientRequest] = {}
        #: Agent request id -> in-flight agent request.
        self._pending_agent: dict[jsonrpc.RequestKey, PendingAgentRequest] = {}
        self.sessions: dict[str, Session] = {}
        self._held: dict[str, _Held] = {}
        self._attaching_new = 0
        self._agent_sends: list[str] = []
        self._replay_followups: list[tuple[Connection, str]] = []
        self._clock: Any = time.monotonic

    # -- connection lifecycle --------------------------------------------------

    def add_connection(self, conn: Connection) -> None:
        """Register a live connection with no sessions attached yet."""
        self._connections.add(conn)

    def remove_connection(self, conn: Connection) -> None:
        """Detach on socket close. The agent is not told and nothing is
        cancelled; the sessions keep running."""
        self._connections.discard(conn)
        for session in self.sessions.values():
            session.subscribers.discard(conn)
            session.replay_queue = [
                (c, t) for c, t in session.replay_queue if c is not conn
            ]
        for pending in self._pending_agent.values():
            pending.delivered_to.discard(conn)
        # In-flight client requests keep their entries: the routing side
        # effects of the agent's response (attach confirm, replay window
        # end, prompt count) still happen; only the delivery is dropped.

    # -- client -> agent -------------------------------------------------------

    async def on_client_text(self, conn: Connection, text: str) -> None:
        """One frame from one client; the only await is the agent write."""
        msg = jsonrpc.parse(text)
        if isinstance(msg, jsonrpc.BadMessage):
            conn.channel.send(jsonrpc.error_text(None, msg.code, msg.message))
        elif isinstance(msg, jsonrpc.Response):
            await self._client_response(conn, msg, text)
        elif isinstance(msg, jsonrpc.Notification):
            await self._client_notification(conn, msg, text)
        elif msg.method == "initialize":
            reply = client_initialize_reply(self._handshake, msg)
            conn.channel.send(reply)
            logger.info("initialize from %s answered from the cache", conn)
            answered = jsonrpc.parse(reply)
            if isinstance(answered, jsonrpc.Response) and answered.error is None:
                conn.initialized = True
        elif not conn.initialized:
            conn.channel.send(
                jsonrpc.error_text(
                    msg.id, jsonrpc.INVALID_REQUEST, "initialize required"
                )
            )
        else:
            await self._client_request(conn, msg, text)

    async def _client_request(
        self, conn: Connection, msg: jsonrpc.Request, raw: str
    ) -> None:
        session_id = _session_id(msg.params)
        logger.info(
            "client request %s%s from %s", msg.method, _session_tag(session_id), conn
        )
        root: Session | None = None
        if session_id is not None:
            root = self._root_of(session_id)
            if msg.method in ATTACH_METHODS:
                child = self.sessions.get(session_id)
                if child is not None and child.parent is not None:
                    conn.channel.send(
                        jsonrpc.error_text(
                            msg.id,
                            jsonrpc.INVALID_PARAMS,
                            "cannot attach to a child session",
                        )
                    )
                    return
                if (
                    self._replays(msg)
                    and root is not None
                    and root.replay_to is not None
                ):
                    # An overlapping replay waits for the one in progress.
                    root.replay_queue.append((conn, raw))
                    return
                if self._replays(msg) and root is not None:
                    root.replay_to = conn
                # Attach state exists from the moment the request is sent,
                # so traffic naming the session before the response still
                # routes.
                self._create_pending_attach(conn, session_id)
            else:
                if root is None or conn not in root.subscribers:
                    conn.channel.send(
                        jsonrpc.error_text(
                            msg.id,
                            jsonrpc.SESSION_NOT_ACTIVE,
                            "session is not active on this connection",
                            data={"sessionId": session_id},
                        )
                    )
                    return
                if msg.method == "session/close" and len(root.subscribers) > 1:
                    # Not the last viewer: detaching this tab is not
                    # cancelling the work the others are watching, so the
                    # agent is not told.
                    root.subscribers.discard(conn)
                    logger.info(
                        "session/close from %s detached a viewer; %d remain",
                        conn,
                        len(root.subscribers),
                    )
                    conn.channel.send(jsonrpc.result_text(msg.id, {}))
                    return
        if msg.method in ("session/new", "session/fork"):
            self._attaching_new += 1
        gw_id = next(self._next_id)
        pending = PendingClientRequest(
            conn, msg.id, msg.method, session_id, self._replays(msg), self._clock()
        )
        self._pending_client[gw_id] = pending
        conn.pending[gw_id] = pending
        if msg.method == "session/prompt" and root is not None:
            root.prompts_in_flight += 1
        await self._agent.send(jsonrpc.dumps(dict(msg.obj, id=gw_id)))

    async def _client_response(
        self, conn: Connection, msg: jsonrpc.Response, raw: str
    ) -> None:
        if msg.id is None:
            logger.debug("response with null id from %s dropped", conn)
            return
        key = jsonrpc.request_key(msg.id)
        pending = self._pending_agent.get(key)
        if pending is None or conn not in pending.delivered_to:
            logger.debug("late or unknown response from %s dropped", conn)
            return
        # First response wins; the agent is answered unchanged, and every
        # other recipient has its prompt dismissed.
        del self._pending_agent[key]
        logger.info(
            "agent request %s%s answered by %s in %.3fs",
            pending.method,
            _session_tag(pending.session_id),
            conn,
            self._clock() - pending.started,
        )
        await self._agent.send(raw)
        cancel = jsonrpc.dumps(
            {"jsonrpc": "2.0", "method": CANCEL_METHOD, "params": {"requestId": msg.id}}
        )
        for other in pending.delivered_to:
            if other is not conn:
                other.channel.send(cancel)

    async def _client_notification(
        self, conn: Connection, msg: jsonrpc.Notification, raw: str
    ) -> None:
        logger.info(
            "client notification %s%s from %s",
            msg.method,
            _session_tag(_session_id(msg.params)),
            conn,
        )
        if msg.method == CANCEL_METHOD:
            # Names the client's own id; translate to the rewritten id.
            requested = msg.params.get("requestId")
            gw_id: int | None = None
            if _valid_request_id(requested):
                for gid, pending in conn.pending.items():
                    if pending.original_id == requested:
                        gw_id = gid
                        break
            if gw_id is not None:
                await self._agent.send(
                    jsonrpc.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": CANCEL_METHOD,
                            "params": dict(msg.params, requestId=gw_id),
                        }
                    )
                )
            return
        session_id = _session_id(msg.params)
        if session_id is not None:
            root = self._root_of(session_id)
            if root is None or conn not in root.subscribers:
                logger.warning(
                    "notification %s for unattached session dropped", msg.method
                )
                return
        await self._agent.send(raw)

    # -- agent -> clients ------------------------------------------------------

    def on_agent_line(self, text: str) -> None:
        """One line from the agent; synchronous, never raises."""
        msg = jsonrpc.parse(text)
        if isinstance(msg, jsonrpc.BadMessage):
            logger.warning("non-JSON line from agent dropped: %.120s", text)
        elif isinstance(msg, jsonrpc.Response):
            self._agent_response(msg, text)
        elif isinstance(msg, jsonrpc.Notification):
            self._agent_notification(msg, text)
        else:
            self._agent_request(msg, text)

    def _agent_response(self, msg: jsonrpc.Response, raw: str) -> None:
        gw_id = msg.id
        if not isinstance(gw_id, int):
            logger.debug("response with non-integer id from agent dropped: %.120s", raw)
            return
        pending = self._pending_client.get(gw_id)
        if pending is None:
            logger.debug("unknown response from agent dropped: %.120s", raw)
            return
        del self._pending_client[gw_id]
        conn = pending.connection
        conn.pending.pop(gw_id, None)
        error = msg.error
        success = error is None
        elapsed = self._clock() - pending.started
        if success:
            logger.info(
                "client request %s%s from %s answered in %.3fs",
                pending.method,
                _session_tag(pending.session_id),
                conn,
                elapsed,
            )
        else:
            logger.info(
                "client request %s%s from %s failed in %.3fs: %s",
                pending.method,
                _session_tag(pending.session_id),
                conn,
                elapsed,
                error.message,
            )
        attach_held: list[str] = []
        redeliver_root: Session | None = None
        if pending.method in ("session/new", "session/fork"):
            self._attaching_new -= 1
            if success:
                new_id = _result_session_id(msg)
                if new_id is not None:
                    session = self._register(new_id, None)
                    session.subscribers.add(conn)
                    attach_held = self._flush_held(new_id)
                    redeliver_root = session
        elif pending.method in ("session/load", "session/resume"):
            session = self.sessions.get(pending.session_id or "")
            if session is not None:
                if success:
                    session.subscribers.add(conn)
                    session.created_pending = False
                    redeliver_root = self._root_of(session.id)
                else:
                    session.subscribers.discard(conn)
                    if session.created_pending and not session.subscribers:
                        self._drop_session(pending.session_id or "")
                if session.replay_to is conn:
                    session.replay_to = None
                    self._queue_replay_followups(session)
        elif pending.method == "session/prompt" and pending.session_id:
            root = self._root_of(pending.session_id)
            if root is not None and root.prompts_in_flight > 0:
                root.prompts_in_flight -= 1
        elif (
            pending.method in ("session/close", "session/delete")
            and success
            and pending.session_id
        ):
            self._drop_session(pending.session_id)
        # The response reaches only the requester, if it still exists; the
        # side effects above happened either way.
        conn.channel.send(jsonrpc.dumps(dict(msg.obj, id=pending.original_id)))
        for line in attach_held:
            conn.channel.send(line)
        if redeliver_root is not None:
            self._redeliver_pending(redeliver_root, conn)

    def _agent_notification(self, msg: jsonrpc.Notification, raw: str) -> None:
        if msg.method == CANCEL_METHOD:
            requested = msg.params.get("requestId")
            if _valid_request_id(requested):
                key = jsonrpc.request_key(requested)
                pending = self._pending_agent.pop(key, None)
                if pending is not None:
                    logger.info(
                        "agent request %s%s cancelled after %.3fs",
                        pending.method,
                        _session_tag(pending.session_id),
                        self._clock() - pending.started,
                    )
                    for conn in pending.delivered_to:
                        conn.channel.send(raw)
            return
        logger.info(
            "agent notification %s%s",
            msg.method,
            _session_tag(_session_id(msg.params)),
        )
        if msg.method == "session/update":
            update = msg.params.get("update")
            if isinstance(update, dict):
                payload = cast(dict[str, Any], update)
                kind = payload.get("sessionUpdate")
                if kind == "subagent_update":
                    outer = _session_id(msg.params)
                    child = payload.get("sessionId")
                    if outer is not None and isinstance(child, str) and child:
                        if child not in self.sessions:
                            # The agent announces a child before any traffic
                            # naming it, so the entry is always ahead.
                            self._register(child, outer)
                elif (
                    kind == "replay_complete" and self._handshake.protocol_version == 2
                ):
                    session_id = _session_id(msg.params)
                    if session_id is not None:
                        root = self._root_of(session_id)
                        if root is not None and root.replay_to is not None:
                            root.replay_to.channel.send(raw)
                            root.replay_to = None
                            self._queue_replay_followups(root)
                            return
        session_id = _session_id(msg.params)
        if session_id is None:
            # Agent-level traffic reaches everyone: whoever answers an
            # agent-level login or request does it for all tabs.
            for conn in list(self._connections):
                conn.channel.send(raw)
            return
        root = self._root_of(session_id)
        if root is None:
            self._hold(session_id, raw)
            return
        if root.replay_to is not None:
            # A replay is meant for the one client that asked; chunks append,
            # so other subscribers must not see them twice.
            root.replay_to.channel.send(raw)
            return
        for conn in list(root.subscribers):
            conn.channel.send(raw)

    def _agent_request(self, msg: jsonrpc.Request, raw: str) -> None:
        # The server never advertises fs or terminal support, so a v1 agent
        # that asks anyway is refused outright rather than broadcast.
        if msg.method.startswith("fs/") or msg.method.startswith("terminal/"):
            logger.warning("agent sent unsupported request %s", msg.method)
            self._agent_sends.append(
                jsonrpc.error_text(
                    msg.id, jsonrpc.METHOD_NOT_FOUND, "method not supported"
                )
            )
            return
        session_id = _session_id(msg.params)
        root: Session | None = None
        if session_id is not None:
            root = self._root_of(session_id)
            if root is None:
                logger.warning("agent request %s for unknown session", msg.method)
                self._agent_sends.append(
                    jsonrpc.error_text(
                        msg.id, jsonrpc.INVALID_PARAMS, "unknown session"
                    )
                )
                return
        key = jsonrpc.request_key(msg.id)
        pending = PendingAgentRequest(
            key, session_id, msg.method, raw, started=self._clock()
        )
        self._pending_agent[key] = pending
        targets: Iterable[Connection] = (
            root.subscribers if root is not None else self._connections
        )
        for conn in targets:
            pending.delivered_to.add(conn)
            conn.channel.send(raw)
        logger.info(
            "agent request %s%s delivered to %d connections",
            msg.method,
            _session_tag(session_id),
            len(pending.delivered_to),
        )
        # No subscribers: the request simply waits, and a connection that
        # attaches later (after its attach completes) receives it.

    # -- followups for the server loop ----------------------------------------

    def take_agent_sends(self) -> list[str]:
        """Lines the server must write to the agent (error answers)."""
        sends, self._agent_sends = self._agent_sends, []
        return sends

    def take_replay_followups(self) -> list[tuple[Connection, str]]:
        """Client requests queued behind a replay, to be re-fed through
        :meth:`on_client_text` now that the replay window has closed."""
        followups, self._replay_followups = self._replay_followups, []
        return followups

    # -- session table helpers ---------------------------------------------------

    def _register(self, session_id: str, parent: str | None) -> Session:
        session = self.sessions.get(session_id)
        if session is None:
            session = Session(session_id, parent)
            self.sessions[session_id] = session
        return session

    def _create_pending_attach(self, conn: Connection, session_id: str) -> None:
        session = self.sessions.get(session_id)
        if session is None:
            session = self._register(session_id, None)
            session.created_pending = True
        session.subscribers.add(conn)

    def _root_of(self, session_id: str) -> Session | None:
        """The root session of `session_id`, following parents while they
        exist; a child routes to (and is authorized by) its parent's root."""
        session = self.sessions.get(session_id)
        while session is not None and session.parent is not None:
            parent = self.sessions.get(session.parent)
            if parent is None:
                break
            session = parent
        return session

    def _drop_session(self, session_id: str) -> None:
        """Remove a session and any children hanging under it."""
        doomed = {session_id}
        while True:
            grown = False
            for other, session in self.sessions.items():
                if other not in doomed and session.parent in doomed:
                    doomed.add(other)
                    grown = True
            if not grown:
                break
        for key in doomed:
            self.sessions.pop(key, None)
            self._held.pop(key, None)

    def _replays(self, msg: jsonrpc.Request) -> bool:
        """Does this request stream a replay at the requester?"""
        if msg.method == "session/load":
            return True
        return (
            msg.method == "session/resume"
            and self._handshake.protocol_version == 2
            and msg.params.get("replayFrom") is not None
        )

    def _queue_replay_followups(self, session: Session) -> None:
        for conn, raw in session.replay_queue:
            self._replay_followups.append((conn, raw))
        session.replay_queue = []

    def _hold(self, session_id: str, text: str) -> None:
        """Hold a notification for a session with no entry yet (updates can
        precede the session/new response); drop it with a warning when
        nothing is attaching."""
        if self._attaching_new <= 0:
            logger.warning("agent traffic for unknown session %s dropped", session_id)
            return
        held = self._held.setdefault(session_id, _Held())
        held.messages.append((self._clock(), text))
        if len(held.messages) > self._limits.held_messages:
            logger.warning(
                "held messages for unknown session %s overflow; dropping oldest",
                session_id,
            )
            del held.messages[0]

    def _flush_held(self, session_id: str) -> list[str]:
        held = self._held.pop(session_id, None)
        if held is None:
            return []
        now = self._clock()
        return [
            text for at, text in held.messages if now - at <= self._limits.held_seconds
        ]

    def _redeliver_pending(self, root: Session, conn: Connection) -> None:
        """After an attach completes (replay included), the connection
        receives every still-pending agent request it has not seen."""
        for pending in self._pending_agent.values():
            if pending.session_id and self._root_of(pending.session_id) is root:
                if conn not in pending.delivered_to:
                    pending.delivered_to.add(conn)
                    conn.channel.send(pending.raw)


def _session_id(params: Mapping[str, Any]) -> str | None:
    value = params.get("sessionId")
    return value if isinstance(value, str) and value else None


def _session_tag(session_id: str | None) -> str:
    """`" session=<id>"` for log messages, or empty when the message names
    no session."""
    return f" session={session_id}" if session_id else ""


def _result_session_id(msg: jsonrpc.Response) -> str | None:
    if isinstance(msg.result, dict):
        # Narrowed to dict[Unknown, Unknown] by the isinstance; the cast
        # returns it to what the schema says it is.
        result = cast(
            dict[str, Any], msg.result  # pyright: ignore[reportUnknownMemberType]
        )
        value = result.get("sessionId")
        if isinstance(value, str) and value:
            return value
    return None


def _valid_request_id(value: Any) -> TypeGuard[int | str]:
    """True when `value` can be a request id (int or str, not null)."""
    return (isinstance(value, int) and not isinstance(value, bool)) or isinstance(
        value, str
    )
