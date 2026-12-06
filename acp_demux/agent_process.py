"""The one agent subprocess: spawn, framing, and the both-die rule.

This module knows processes, not protocol: it spawns the agent command from
:mod:`acp_demux.config` (:class:`AgentCommand`), frames one JSON-RPC
message per line on stdin and stdout, keeps a 50-line stderr ring buffer for
the death report, and hands each stdout line to a callback as text. The
process runs in its own session (process group), so shutdown can signal the
agent and anything it spawned; on Linux the child additionally asks for
``SIGKILL`` at the parent's death as a best-effort guard against agents that
ignore stdin EOF.

There is deliberately no restart logic here. The server's routing tables and
the agent's in-memory sessions die together, so a fresh start is always a
clean start; a supervisor restarts the whole process (see
`docs/decisions/one-agent-many-sockets.md`).
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from collections import deque
from dataclasses import dataclass
from typing import Any, Callable

from acp_demux.config import AgentCommand, Limits
from acp_demux.errors import StartupError

__all__ = ["AgentExit", "AgentProcess"]

logger = logging.getLogger(__name__)
agent_logger = logging.getLogger("acp_demux.agent")

_STDERR_TAIL_LINES = 50


def _apply_pdeathsig() -> None:  # pragma: no cover (runs in the child)
    """Best-effort PR_SET_PDEATHSIG, so the agent dies with the server even
    if it ignores stdin EOF. Best effort only; nothing depends on it."""
    if sys.platform != "linux":
        return
    try:
        import ctypes  # pylint: disable=import-outside-toplevel

        libc: Any = ctypes.CDLL("libc.so.6", use_errno=True)
        libc.prctl(1, signal.SIGKILL)  # PR_SET_PDEATHSIG
    except Exception:  # pylint: disable=broad-exception-caught
        pass  # stdin EOF remains the shutdown path


@dataclass(frozen=True, slots=True)
class AgentExit:
    """How the agent ended: exit status (None for a signal) and stderr tail."""

    returncode: int | None
    stderr_tail: str


class AgentProcess:
    """The one agent subprocess; owns its stdio framing.

    Lines are dispatched synchronously to the current ``on_line`` callback;
    the callback can be swapped (:meth:`set_on_line`), which is how the
    start-up handshake (:mod:`acp_demux.handshake`) reads the stream
    before the multiplexer takes over. ``death`` is a future that resolves
    once with the exit report — whether the process exited, was killed, or
    the stdout stream desynchronised (an oversized line is fatal, because the
    stream cannot be resynced).
    """

    def __init__(
        self, process: asyncio.subprocess.Process, on_line: Callable[[str], None]
    ) -> None:
        self._process = process
        self._on_line = on_line
        self._stderr_tail: deque[str] = deque(maxlen=_STDERR_TAIL_LINES)
        self._send_queue: asyncio.Queue[str] = asyncio.Queue()
        self.death: asyncio.Future[AgentExit] = (
            asyncio.get_running_loop().create_future()
        )
        self._writer = asyncio.create_task(self._write_stdin())
        self._reader = asyncio.create_task(self._read_stdout())
        self._stderr_reader = asyncio.create_task(self._read_stderr())
        self._waiter = asyncio.create_task(self._wait())

    @classmethod
    async def start(
        cls, command: AgentCommand, on_line: Callable[[str], None], limits: Limits
    ) -> "AgentProcess":
        """Spawn the agent; raises :class:`StartupError` if it cannot."""
        try:
            process = await asyncio.create_subprocess_exec(
                *command.argv,
                cwd=command.cwd,
                env=dict(command.env) if command.env is not None else None,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=limits.max_message_size,
                start_new_session=True,
                preexec_fn=_apply_pdeathsig,
            )
        except (OSError, ValueError) as exc:
            raise StartupError(
                f"cannot start agent {command.argv[0]!r}: {exc}"
            ) from exc
        if (
            process.stdout is None or process.stdin is None or process.stderr is None
        ):  # pragma: no cover
            raise StartupError("agent stdio is not piped")  # pragma: exclude coverage
        return cls(process, on_line)

    @property
    def pid(self) -> int | None:
        """The agent's process id, or None before spawn completes."""
        return self._process.pid

    def set_on_line(self, on_line: Callable[[str], None]) -> None:
        """Swap the stdout dispatch callback; takes effect on the next line."""
        self._on_line = on_line

    async def send(self, text: str) -> None:
        """Queue one message for the agent's stdin.

        Awaits when the write queue is full, which is the single backpressure
        point for everything coming from clients (see
        :mod:`acp_demux.multiplexer`).
        """
        await self._send_queue.put(text)

    def exit_report(self) -> AgentExit:
        """A snapshot of how the agent ended (valid once death is done)."""
        return AgentExit(self._process.returncode, self.stderr_tail())

    def stderr_tail(self) -> str:
        """The last lines of the agent's stderr, as one string."""
        return "".join(self._stderr_tail)

    def dispose(self) -> None:
        """Release the transport after a failed start-up: the pipes, the
        reader and waiter tasks and any process still left all go with it,
        so nothing dangles until garbage collection. The transport is
        private to asyncio's Process, and closing it is the only way to
        release the pipes."""
        transport = getattr(self._process, "_transport")
        transport.close()

    async def shutdown(self, grace: float) -> None:
        """The graceful path: stdin EOF (the ACP shutdown), then SIGTERM,
        then SIGKILL, each to the whole process group and each given `grace`
        seconds to finish."""
        if self.death.done():
            return
        if self._process.stdin is not None:
            self._process.stdin.close()
        try:
            await asyncio.wait_for(self._process.wait(), grace)
            return
        except (TimeoutError, asyncio.TimeoutError):
            pass
        await self._signal_group(signal.SIGTERM)
        try:
            await asyncio.wait_for(self._process.wait(), grace)
            return
        except (TimeoutError, asyncio.TimeoutError):
            pass
        await self._signal_group(signal.SIGKILL)
        await self._process.wait()

    async def _signal_group(self, sig: signal.Signals) -> None:
        """Signal the process group; the group may already be gone."""
        if self._process.returncode is not None:
            return
        try:
            os.killpg(self._process.pid, sig)
        except (ProcessLookupError, PermissionError):
            logger.debug(
                "process group %s already gone before %s", self._process.pid, sig
            )

    def _resolve_death(self, exit_info: AgentExit) -> None:
        if not self.death.done():
            self.death.set_result(exit_info)

    async def _wait(self) -> None:
        returncode = await self._process.wait()
        self._resolve_death(AgentExit(returncode, self.stderr_tail()))

    async def _read_stdout(self) -> None:
        """Dispatch each stdout line; an oversized or fatal stream ends the
        server the same way an agent crash does."""
        assert self._process.stdout is not None
        while True:
            try:
                line = await self._process.stdout.readline()
            except (asyncio.LimitOverrunError, ValueError) as exc:
                logger.error("agent stdout line over the limit; crash: %s", exc)
                await self._signal_group(signal.SIGKILL)
                self._resolve_death(AgentExit(None, self.stderr_tail()))
                return
            if not line:
                self._resolve_death(self.exit_report())
                return
            self._on_line(line.decode("utf-8", errors="replace").rstrip("\n"))

    async def _read_stderr(self) -> None:
        """Log the agent's stderr line by line and keep the tail for the
        death report."""
        assert self._process.stderr is not None
        while True:
            line = await self._process.stderr.readline()
            if not line:
                return
            text = line.decode("utf-8", errors="replace").rstrip("\n")
            self._stderr_tail.append(text + "\n")
            agent_logger.info("%s", text)

    async def _write_stdin(self) -> None:
        """Drain the send queue to the agent's stdin, one line per message."""
        assert self._process.stdin is not None
        try:
            while True:
                text = await self._send_queue.get()
                self._process.stdin.write(text.encode("utf-8") + b"\n")
                await self._process.stdin.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass  # the agent died; the wait task reports it
