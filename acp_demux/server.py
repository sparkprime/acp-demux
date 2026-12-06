"""AcpDemuxServer: websockets glue around the Multiplexer.

This layer owns everything socket-shaped: the HTTP handshake (TLS, origins,
authentication, tickets, `/healthz` and the little status page), per-connection
bounded outboxes, ping/pong liveness, and process lifetimes. It knows the ACP
methods `initialize` (which it answers from the cache) and nothing else; all
other routing belongs to :mod:`acp_demux.multiplexer`.

Ordering and backpressure come from structure: the agent's stdout is read by
one task that dispatches synchronously into per-connection outboxes, so every
connection sees agent messages in agent order. A slow client's outbox is
bounded; when it fills, that connection alone is closed with 1013 (reconnect
and resume is exactly the recovery ACP specifies), so one stuck tab cannot
stall the agent for everyone.

The both-die rule lives here too: the server starts the agent before it
listens, closes every socket with 1011 when the agent exits, and on a
requested stop closes sockets with 1001 and shuts the agent down through
stdin EOF, SIGTERM, SIGKILL (see :mod:`acp_demux.agent_process`).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import signal
import time
from typing import Any, Sequence
from urllib.parse import parse_qsl

import websockets.exceptions
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.http11 import Request, Response
from websockets.typing import Subprotocol

from acp_demux.agent_process import AgentProcess
from acp_demux.auth import (
    AuthenticationError,
    HandshakeRequest,
    Headers,
    HttpEndpoints,
    NoAuth,
    Principal,
)
from acp_demux.config import (
    DEFAULT_ALLOWED_ORIGINS,
    Limits,
    ServerConfig,
    origin_allowed,
)
from acp_demux.errors import AgentExited, StartupError
from acp_demux.handshake import initialize_agent
from acp_demux.multiplexer import Connection, Multiplexer
from acp_demux.tickets import Accepted, Replayed, TicketStore

__all__ = ["AcpDemuxServer", "run"]

logger = logging.getLogger(__name__)

_STATIC_PAGE = "acp-demux is running\n"
MAX_OUTBOX_CLOSE_CODE = 1013


class _Outbox:
    """A connection's bounded outbox, drained by its own writer task.

    The multiplexer enqueues without ever blocking; when the outbox is over
    its message or byte budget, the connection is closed with 1013 instead.
    """

    def __init__(self, websocket: ServerConnection, limits: Limits) -> None:
        self._ws = websocket
        self._limits = limits
        self._queue: asyncio.Queue[str] = asyncio.Queue(maxsize=limits.outbox_messages)
        self._queued_bytes = 0
        self._closed = False
        self._close_task: asyncio.Task[None] | None = None
        self._writer = asyncio.create_task(self._drain())

    def send(self, text: str) -> None:
        """Enqueue one message, or close the connection with 1013 when the
        budget is spent (a slow tab never stalls the agent for others)."""
        if self._closed:
            return
        if self._queued_bytes + len(text) > self._limits.outbox_bytes:
            self.close(MAX_OUTBOX_CLOSE_CODE, "outbox full")
            return
        try:
            self._queue.put_nowait(text)
        except asyncio.QueueFull:
            self.close(MAX_OUTBOX_CLOSE_CODE, "outbox full")
            return
        self._queued_bytes += len(text)

    def close(self, code: int, reason: str) -> None:
        """Close the socket; safe to call more than once and from sync code."""
        if self._closed:
            return
        self._closed = True
        self._close_task = asyncio.ensure_future(self._ws.close(code, reason))

    async def stop(self) -> None:
        """End the writer task and let the close task finish (connection over)."""
        self._closed = True
        self._writer.cancel()
        if self._close_task is not None:
            with contextlib.suppress(Exception):
                await self._close_task

    async def _drain(self) -> None:
        try:
            while True:
                text = await self._queue.get()
                self._queued_bytes -= len(text)
                await self._ws.send(text)
        except (websockets.exceptions.WebSocketException, OSError):
            # The socket died mid-send; the reader loop notices next.
            self._closed = True


class AcpDemuxServer:
    """One agent, many WebSockets; usable as a library or via `run()`.

    Use as an async context manager: the agent is spawned and initialized and
    the socket is listening on entry. `port` exposes the bound port (port 0
    is supported for tests). :meth:`wait_closed` returns when :meth:`close`
    completes and raises :class:`AgentExited` if the agent dies first.
    """

    def __init__(self, config: ServerConfig) -> None:
        self._config = config
        self._limits = config.limits
        self._agent: AgentProcess | None = None
        self._mux: Multiplexer | None = None
        self._serve: Server | None = None
        self._port: int | None = None
        self._channels: dict[Connection, _Outbox] = {}
        self._connections: dict[Connection, ServerConnection] = {}
        self._ticket_sockets: dict[str, ServerConnection] = {}
        self._closing = False
        self._closed_event = asyncio.Event()
        self._watch_task: asyncio.Task[None] | None = None
        self._tickets: TicketStore | None = None
        if config.tickets:
            self._tickets = TicketStore(
                config.limits.ticket_ttl,
                config.limits.ticket_capacity,
                config.limits.ticket_memory,
            )

    @property
    def agent_pid(self) -> int | None:
        """The agent's process id, for liveness checks and diagnostics."""
        agent = self._agent
        return agent.pid if agent is not None else None

    @property
    def port(self) -> int:
        """The port actually bound (not the configured one when it was 0)."""
        if self._port is None:
            raise StartupError("server is not started")
        return self._port

    async def start(self) -> None:
        """Spawn and initialize the agent, then listen. Clients are never
        accepted before the agent is ready."""
        self._validate_security()

        async def spawn() -> AgentProcess:
            return await AgentProcess.start(
                self._config.agent, _noop_line, self._limits
            )

        agent, handshake, leftover = await initialize_agent(spawn, self._config)
        try:
            if agent.death.done():
                # The agent died between its answer and here; serving from
                # the initialize cache with a dead agent would hang every
                # client, so a death during start-up fails the start.
                report = agent.exit_report()
                raise StartupError(
                    f"agent exited during start-up (status {report.returncode!r})"
                )
            self._agent = agent
            mux = Multiplexer(agent, handshake, self._limits)
            self._mux = mux
            for line in leftover:
                mux.on_agent_line(line)
            agent.set_on_line(self._on_agent_line)
            self._watch_task = asyncio.create_task(self._watch_agent())
            self._serve = await serve(
                self._handle_connection,
                self._config.host,
                self._config.port,
                ssl=self._config.ssl,
                process_request=self._process_request,
                select_subprotocol=self._select_subprotocol,
                max_size=self._limits.max_message_size,
                ping_interval=self._limits.ping_interval,
                ping_timeout=self._limits.ping_timeout,
            )
        except Exception:
            # A failed start leaves no half-alive process behind.
            if self._agent is not None and not self._agent.death.done():
                self._agent.dispose()
            raise
        sockets = self._serve.sockets
        if sockets:
            self._port = int(sockets[0].getsockname()[1])
        else:  # pragma: no cover (websockets always binds here)
            self._port = self._config.port
        logger.info(
            "listening on %s://%s:%d%s for agent %s",
            "wss" if self._config.ssl is not None else "ws",
            self._config.host,
            self._port,
            self._config.path,
            " ".join(self._config.agent.argv),
        )

    async def __aenter__(self) -> "AcpDemuxServer":
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def wait_closed(self) -> None:
        """Return once :meth:`close` has run; raise :class:`AgentExited`
        when the agent dies first."""
        if self._agent is None:
            raise StartupError("server is not started")
        death = asyncio.ensure_future(self._agent.death)
        closed = asyncio.ensure_future(self._closed_event.wait())
        await asyncio.wait([death, closed], return_when=asyncio.FIRST_COMPLETED)
        closed.cancel()
        if not self._closed_event.is_set():
            death.cancel()
            report = self._agent.exit_report()
            raise AgentExited(report.returncode, report.stderr_tail)

    async def close(self) -> None:
        """The graceful path: stop listening, close sockets with 1001, shut
        the agent down (stdin EOF, then signals to the process group)."""
        if self._closing:
            await self._closed_event.wait()
            return
        self._closing = True
        try:
            if self._serve is not None:
                self._serve.close(close_connections=False)
            for outbox in list(self._channels.values()):
                outbox.close(1001, "server shutting down")
            if self._serve is not None:
                await self._serve.wait_closed()
            if self._agent is not None and not self._agent.death.done():
                await self._agent.shutdown(self._limits.shutdown_grace)
        finally:
            self._closed_event.set()

    # -- security ------------------------------------------------------------

    def _validate_security(self) -> None:
        """A reachable server without both TLS and an authenticator would be
        remote code execution with the server user's privileges, and an
        authenticator without TLS would be one no browser could use: the
        browser's only path past it is the wss-only ticket exchange
        (docs/decisions/tickets-as-subprotocols.md)."""
        config = self._config
        if not isinstance(config.authenticator, NoAuth) and config.ssl is None:
            raise StartupError(
                "refusing to serve an authenticator without TLS; a browser "
                "can only authenticate through the ticket exchange, which is "
                "wss-only; pass --tls-cert/--tls-key, or drop the "
                "authenticator (a loopback server needs none)"
            )
        if config.insecure:
            logger.warning("--insecure: serving without the non-loopback protections")
            return
        if config.is_loopback:
            return
        if config.ssl is None:
            raise StartupError(
                f"refusing to bind {config.host} without TLS; "
                "pass --tls-cert/--tls-key, bind loopback, or pass --insecure"
            )
        if isinstance(config.authenticator, NoAuth):
            raise StartupError(
                f"refusing to bind {config.host} without an authenticator; "
                "pass --key-file or an authenticator, bind loopback, or pass --insecure"
            )

    def _effective_origins(self) -> Sequence[str] | None:
        if self._config.allowed_origins is not None:
            return self._config.allowed_origins
        if self._config.is_loopback:
            return DEFAULT_ALLOWED_ORIGINS
        return None

    # -- websockets plumbing ---------------------------------------------------

    async def _handle_connection(self, websocket: ServerConnection) -> None:
        mux = self._mux
        if mux is None:  # pragma: no cover (serve is up only after mux exists)
            await websocket.close(1011, "server is not ready")
            return
        if len(self._channels) >= self._limits.max_connections:
            await websocket.close(MAX_OUTBOX_CLOSE_CODE, "too many connections")
            return
        principal: Principal | None = _stash_get(websocket, "principal")
        outbox = _Outbox(websocket, self._limits)
        conn = Connection(outbox)
        mux.add_connection(conn)
        self._channels[conn] = outbox
        self._connections[conn] = websocket
        ticket = _stash_get(websocket, "ticket")
        if isinstance(ticket, str):
            self._ticket_sockets[ticket] = websocket
        expiry_task: asyncio.Task[None] | None = None
        if principal is not None and principal.expires_at is not None:
            expiry_task = asyncio.create_task(
                self._expire(principal.expires_at, outbox)
            )
        try:
            async for message in websocket:
                if isinstance(message, bytes):
                    outbox.close(1003, "binary frames are not supported")
                    break
                await mux.on_client_text(conn, message)
        except websockets.exceptions.ConnectionClosed:
            pass
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("connection handler failed")
        finally:
            mux.remove_connection(conn)
            self._channels.pop(conn, None)
            self._connections.pop(conn, None)
            if isinstance(ticket, str):
                self._ticket_sockets.pop(ticket, None)
            if expiry_task is not None:
                expiry_task.cancel()
            await outbox.stop()

    async def _expire(self, expires_at: float, outbox: _Outbox) -> None:
        """Close a socket when its credential's lifetime ends (4401); the
        client reconnects with a fresh credential."""
        delay = expires_at - time.time()
        if delay > 0:
            await asyncio.sleep(delay)
        outbox.close(4401, "credential expired")

    def _on_agent_line(self, text: str) -> None:
        """Dispatch one agent line, then drain the follow-ups the routing
        could not do synchronously."""
        mux = self._mux
        agent = self._agent
        assert mux is not None and agent is not None
        mux.on_agent_line(text)
        for line in mux.take_agent_sends():
            asyncio.ensure_future(agent.send(line))
        for conn, raw in mux.take_replay_followups():
            asyncio.ensure_future(mux.on_client_text(conn, raw))

    async def _watch_agent(self) -> None:
        """The both-die path: when the agent ends, close every socket with
        1011 and stop listening; `wait_closed` turns this into an exit
        status."""
        agent = self._agent
        assert agent is not None
        await agent.death
        if self._closing:
            return
        report = agent.exit_report()
        logger.error(
            "agent exited with status %r; closing sockets: %s",
            report.returncode,
            report.stderr_tail[-400:],
        )
        for outbox in list(self._channels.values()):
            outbox.close(1011, "agent exited")
        if self._serve is not None:
            self._serve.close(close_connections=False)

    # -- HTTP: auth, tickets, health, status page -------------------------------

    async def _process_request(
        self, connection: ServerConnection, request: Request
    ) -> Response | None:
        path, _, query_string = request.path.partition("?")
        if path == "/healthz":
            return connection.respond(200, "ok\n")
        if self._ticket_path() is not None and path == self._ticket_path():
            return await self._ticket_endpoint(connection, request, query_string)
        if _is_websocket_upgrade(request):
            return await self._authenticate_websocket(connection, request, query_string)
        return await self._plain_http(connection, request, query_string)

    async def _authenticate_websocket(
        self, connection: ServerConnection, request: Request, query_string: str
    ) -> Response | None:
        origin = request.headers.get("Origin")
        if origin is not None and not origin_allowed(origin, self._effective_origins()):
            return connection.respond(403, "origin not allowed\n")
        offered = _offered_subprotocols(request)
        ticket_entry = None
        for subprotocol in offered:
            if subprotocol.startswith("acp-ticket."):
                ticket_entry = subprotocol
                break
        if ticket_entry is not None:
            if self._tickets is None:
                return connection.respond(404, "no ticket endpoint\n")
            return await self._redeem_ticket(connection, request, ticket_entry)
        handshake = self._handshake_request(request, query_string, b"")
        principal = await self._run_authenticator(connection, handshake)
        if isinstance(principal, Response):
            return principal
        echo = principal.subprotocol
        if echo is not None and echo not in _offered_subprotocols(request):
            echo = None
        _stash_set(connection, "principal", principal)
        _stash_set(connection, "subprotocol", echo)
        return None

    async def _redeem_ticket(
        self, connection: ServerConnection, request: Request, entry: str
    ) -> Response | None:
        assert self._tickets is not None
        if self._config.ssl is None:
            return connection.respond(403, "tickets require wss\n")
        value = entry[len("acp-ticket.") :]
        origin = request.headers.get("Origin")
        outcome = self._tickets.redeem(value, origin)
        if isinstance(outcome, Accepted):
            _stash_set(connection, "principal", outcome.principal)
            _stash_set(connection, "subprotocol", entry)
            _stash_set(connection, "ticket", value)
            return None
        if isinstance(outcome, Replayed):
            logger.warning(
                "replayed ticket presented from %s; closing the first connection",
                connection.remote_address,
            )
            doomed = self._ticket_sockets.get(outcome.ticket)
            if doomed is not None:
                with contextlib.suppress(Exception):
                    await doomed.close(4401, "ticket replayed")
            return connection.respond(401, "ticket already used\n")
        return connection.respond(401, f"{outcome.reason}\n")

    async def _run_authenticator(
        self, connection: ServerConnection, handshake: HandshakeRequest
    ) -> Principal | Response:
        """Run the authenticator; failures are plain HTTP responses and the
        handshake never becomes a WebSocket. Anything unexpected fails
        closed."""
        authenticator = self._config.authenticator
        try:
            return await authenticator.authenticate(handshake)
        except AuthenticationError as exc:
            response = connection.respond(exc.status, f"{exc.message}\n")
            for name, value in exc.headers:
                response.headers[name] = value
            return response
        except Exception:  # pylint: disable=broad-exception-caught
            logger.exception("authenticator raised; failing closed")
            return connection.respond(500, "authentication failed\n")

    async def _plain_http(
        self, connection: ServerConnection, request: Request, query_string: str
    ) -> Response | None:
        path = request.path.partition("?")[0]
        authenticator = self._config.authenticator
        if isinstance(authenticator, HttpEndpoints):
            handshake = self._handshake_request(request, query_string, b"")
            response = await authenticator.handle_http(handshake)
            if response is not None:
                return self._http_response(connection, response)
        if path == self._config.path or (
            self._config.path != "/" and path == self._config.path.rstrip("/")
        ):
            return connection.respond(200, _STATIC_PAGE)
        return connection.respond(404, "not found\n")

    def _http_response(self, connection: ServerConnection, response: Any) -> Response:
        web_response = connection.respond(
            response.status, response.body.decode("utf-8", "replace")
        )
        for name, value in response.headers:
            web_response.headers[name] = value
        return web_response

    async def _ticket_endpoint(
        self, connection: ServerConnection, request: Request, query_string: str
    ) -> Response:
        assert self._tickets is not None
        origin = request.headers.get("Origin")
        if request.method == "OPTIONS":
            return self._cors(connection.respond(204, ""), origin)
        if request.method != "POST":
            return connection.respond(405, "POST required\n")
        if self._config.ssl is None:
            return connection.respond(403, "tickets require wss\n")
        if origin is None or not origin_allowed(origin, self._effective_origins()):
            return connection.respond(403, "origin not allowed\n")
        handshake = self._handshake_request(request, query_string, b"")
        principal = await self._run_authenticator(connection, handshake)
        if isinstance(principal, Response):
            return self._cors(principal, origin)
        ticket = self._tickets.issue(principal, origin)
        ttl = self._limits.ticket_ttl
        expires_in: float | int = int(ttl) if float(ttl).is_integer() else ttl
        body = json.dumps({"ticket": ticket, "expiresIn": expires_in})
        return self._cors(connection.respond(200, body), origin)

    def _cors(self, response: Response, origin: str | None) -> Response:
        """CORS headers for origins on the allow list only, with credentials,
        which the cookie flows need."""
        if origin is not None and origin_allowed(origin, self._effective_origins()):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Allow-Headers"] = (
                "Authorization, Content-Type"
            )
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
            response.headers["Vary"] = "Origin"
        return response

    def _ticket_path(self) -> str | None:
        if not self._config.tickets:
            return None
        base = self._config.path.rstrip("/")
        return base + "/ticket"

    def _handshake_request(
        self, request: Request, query_string: str, body: bytes
    ) -> HandshakeRequest:
        """Build the authenticator's view of a request. The path is logged
        without the query string; query values exist for the authenticator
        only."""
        query: dict[str, list[str]] = {}
        for key, value in parse_qsl(query_string):
            query.setdefault(key, []).append(value)
        return HandshakeRequest(
            method=request.method,
            path=request.path.partition("?")[0],
            query=query,
            headers=Headers(tuple(request.headers.raw_items())),
            body=body,
            remote_addr=None,
            peer_cert=None,
            secure=self._config.ssl is not None,
        )

    def _select_subprotocol(
        self, connection: ServerConnection, subprotocols: Sequence[Subprotocol]
    ) -> Subprotocol | None:
        """Echo the ticket (or authenticator-chosen) subprotocol so the
        browser's handshake completes."""
        echo = _stash_get(connection, "subprotocol")
        if isinstance(echo, str) and echo in subprotocols:
            return Subprotocol(echo)
        return None


def _stash_get(connection: ServerConnection, key: str) -> Any:
    return getattr(connection, f"_acp_{key}", None)


def _stash_set(connection: ServerConnection, key: str, value: Any) -> None:
    setattr(connection, f"_acp_{key}", value)


def _is_websocket_upgrade(request: Request) -> bool:
    return request.headers.get("Upgrade", "").lower() == "websocket"


def _offered_subprotocols(request: Request) -> list[str]:
    """The client's Sec-WebSocket-Protocol values; a browser sends them as
    one comma-separated line, so split each line."""
    offered: list[str] = []
    for value in request.headers.get_all("Sec-WebSocket-Protocol"):
        offered.extend(part.strip() for part in value.split(","))
    return offered


def _noop_line(text: str) -> None:
    """Placeholder dispatch until the handshake takes over the stream."""
    del text


async def run(config: ServerConfig) -> int:
    """Serve until SIGINT/SIGTERM (exit 0) or the agent dies (exit the
    agent's status, or 1). This is what the command line runs."""
    async with AcpDemuxServer(config) as server:
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError):
                loop.add_signal_handler(sig, stop.set)
        closer = asyncio.ensure_future(_close_when_stopped(server, stop))
        try:
            await server.wait_closed()
        except AgentExited as exc:
            # The agent's status, but never 0: an agent that exits on its own
            # has still killed every session. A signal death (negative
            # status) has no meaningful status to pass on, so it exits 1.
            logger.error("agent exited with status %r", exc.returncode)
            if exc.returncode is not None and exc.returncode > 0:
                return exc.returncode
            return 1
        finally:
            if not closer.done():
                closer.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await closer
        return 0


async def _close_when_stopped(server: AcpDemuxServer, stop: asyncio.Event) -> None:
    await stop.wait()
    await server.close()
