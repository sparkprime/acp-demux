"""Shared plumbing for the integration suite: a real server, a real client.

Every test drives a real :class:`acp_demux.server.AcpDemuxServer` on
port 0 with a real ``websockets`` client, against the ``tests/fake_agent.py``
subprocess — no in-memory short-cuts. A test file builds its config with
:func:`make_config` (which also owns the agent's scratch files), then runs
``async with started(config, files) as handle:``. Nothing here is a pytest
fixture, so each test file says exactly what it starts.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import os
import signal
import ssl
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlsplit

import websockets.asyncio.client

from acp_demux.config import AgentCommand, Limits, ServerConfig
from acp_demux.errors import AgentExited
from acp_demux.server import AcpDemuxServer

FAKE_AGENT = str(Path(__file__).resolve().parent / "fake_agent.py")
RECV_TIMEOUT = 5.0


@dataclass
class Files:
    """The fake agent's scratch files, owned by one server instance."""

    dir: Path = field(
        default_factory=lambda: Path(tempfile.mkdtemp(prefix="acpws-test-"))
    )

    @property
    def log(self) -> str:
        """The path of the received-lines log."""
        return str(self.dir / "agent-log")

    @property
    def pidfile(self) -> str:
        """The path of the spawn-pids file."""
        return str(self.dir / "agent-pids")

    def agent_log(self) -> list[str]:
        """Every line the agent received, in order."""
        path = self.dir / "agent-log"
        if not path.exists():
            return []
        return path.read_text(encoding="utf-8").splitlines()

    def agent_pids(self) -> list[int]:
        """One pid per spawn, in order."""
        path = self.dir / "agent-pids"
        if not path.exists():
            return []
        return [int(line) for line in path.read_text(encoding="utf-8").splitlines()]


def agent_env(files: Files, **knobs: Any) -> dict[str, str]:
    """The fake agent's environment: FAKE_AGENT_<KEY>=str(value)."""
    env = dict(os.environ)
    env["FAKE_AGENT_LOG"] = files.log
    env["FAKE_AGENT_PIDFILE"] = files.pidfile
    for key, value in knobs.items():
        env[f"FAKE_AGENT_{key.upper()}"] = str(value)
    return env


def make_config(
    files: Files, env: dict[str, Any] | None = None, **overrides: Any
) -> ServerConfig:
    """A config running the fake agent on loopback, port 0. `env` values may
    be any type; they are stringified like FAKE_AGENT_* knobs."""
    merged = agent_env(files)
    if env is not None:
        merged.update({key: str(value) for key, value in env.items()})
    kwargs: dict[str, Any] = {
        "agent": AgentCommand((sys.executable, FAKE_AGENT), env=merged),
        "host": "127.0.0.1",
        "port": 0,
    }
    kwargs.update(overrides)
    return ServerConfig(**kwargs)


@dataclass
class ServerHandle:
    """The running server plus its files; `agent_log`/`agent_pids` are what
    most assertions read."""

    server: AcpDemuxServer
    files: Files

    @property
    def port(self) -> int:
        """The port the server actually bound."""
        return self.server.port

    @property
    def ws_url(self) -> str:
        """The plain-WebSocket URL tests connect to."""
        return f"ws://127.0.0.1:{self.port}/"

    @property
    def wss_url(self) -> str:
        """The same socket over wss."""
        return f"wss://127.0.0.1:{self.port}/"

    def agent_log(self) -> list[str]:
        """Every line the agent received, from its log file."""
        return self.files.agent_log()

    def agent_pids(self) -> list[int]:
        """One pid per spawn, so tests can count restarts."""
        return self.files.agent_pids()

    async def stop(self) -> None:
        """The graceful path, as a signal handler triggers it."""
        await self.server.close()

    async def kill_agent(self) -> None:
        """SIGKILL the agent's process group, as an agent crash looks."""
        pid = self.server.agent_pid
        assert pid is not None
        os.killpg(pid, signal.SIGKILL)


@dataclass
class StartedServer:
    """``async with started(config, files) as handle:`` — the same lifecycle
    the CLI gives: agent spawned and initialized, sockets listening."""

    config: ServerConfig
    files: Files
    server: AcpDemuxServer | None = None

    async def __aenter__(self) -> ServerHandle:
        self.server = AcpDemuxServer(self.config)
        await self.server.start()
        return ServerHandle(self.server, self.files)

    async def __aexit__(self, *exc: Any) -> None:
        if self.server is not None:
            with contextlib.suppress(AgentExited):
                await self.server.close()


def started(config: ServerConfig, files: Files) -> StartedServer:
    """The context-manager form used by every test."""
    return StartedServer(config, files)


# -- client helpers -----------------------------------------------------------


async def recv_json(ws: Any) -> Any:
    """One message, as JSON, or a timeout failure."""
    text = await asyncio.wait_for(ws.recv(), RECV_TIMEOUT)
    assert isinstance(text, str), f"binary frame received: {text!r}"
    return json.loads(text)


async def expect_response(ws: Any, msg_id: Any) -> dict[str, Any]:
    """Receive until the response to `msg_id` arrives (updates may come
    first)."""
    while True:
        message = await recv_json(ws)
        assert isinstance(message, dict), message
        typed = cast("dict[str, Any]", message)
        if typed.get("id") == msg_id and ("result" in typed or "error" in typed):
            return typed


async def send(ws: Any, message: dict[str, Any]) -> None:
    """One raw message as text."""
    await ws.send(json.dumps(message))


async def request(
    ws: Any, msg_id: Any, method: str, params: dict[str, Any] | None = None
) -> dict[str, Any]:
    """Send a request and return its response (updates may interleave)."""
    message: dict[str, Any] = {"jsonrpc": "2.0", "id": msg_id, "method": method}
    if params is not None:
        message["params"] = params
    await send(ws, message)
    return await expect_response(ws, msg_id)


def connect(url: str, **kwargs: Any) -> websockets.asyncio.client.connect:
    """A real client connection factory; use it as an async context manager.
    `ssl=ctx` (and any other client option) passes straight through."""
    return websockets.connect(url, **kwargs)


async def initialize(ws: Any, version: int = 1) -> dict[str, Any]:
    """The handshake every client starts with; asserts success."""
    response = await request(ws, "init", "initialize", {"protocolVersion": version})
    assert "result" in response, response
    return response["result"]


# -- plain HTTP ----------------------------------------------------------------


def _http_request_sync(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One plain HTTP request, blocking; the server runs on this loop, so
    the async wrapper below keeps it in a thread."""
    parsed = urlsplit(url)
    if parsed.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            parsed.hostname or "127.0.0.1",
            parsed.port,
            context=unverified_ssl(),
            timeout=10,
        )
    else:
        conn = http.client.HTTPConnection(
            parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=10
        )
    conn.request(method, parsed.path or "/", body=body, headers=headers or {})
    response = conn.getresponse()
    data = response.read()
    result_headers = {k.lower(): v for k, v in response.getheaders()}
    conn.close()
    return response.status, result_headers, data


async def http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """The same request, off the loop so the server can answer it."""
    return await asyncio.to_thread(_http_request_sync, method, url, headers, body)


# -- TLS ---------------------------------------------------------------------------


def unverified_ssl() -> ssl.SSLContext:
    """A client context that accepts the test's self-signed certificate,
    which a browser cannot do by script but a non-browser client can."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def make_self_signed_cert(directory: str | Path) -> tuple[str, str]:
    """A self-signed localhost certificate, as an operator would make one
    (the DESIGN 8.4 recipe), generated fresh per test run."""
    cert = os.path.join(directory, "cert.pem")
    key = os.path.join(directory, "key.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "30",
            "-keyout",
            key,
            "-out",
            cert,
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    return cert, key


def server_ssl(cert: str, key: str) -> ssl.SSLContext:
    """The server's wss context."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    return context


def wait_until(predicate: Any, timeout: float = 5.0) -> None:
    """Poll until true; the fake agent writes its files from a subprocess."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError("condition not met in time")


def small_limits(**overrides: Any) -> Limits:
    """Limits that make backpressure and expiry observable in seconds."""
    kwargs: dict[str, Any] = {
        "outbox_messages": 4,
        "outbox_bytes": 1 << 20,
        "max_connections": 2,
        "shutdown_grace": 0.5,
        "held_messages": 16,
        "ticket_ttl": 0.2,
    }
    kwargs.update(overrides)
    return Limits(**kwargs)
