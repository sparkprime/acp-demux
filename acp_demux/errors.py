"""The two exceptions that decide the process exit status.

An exit status answers exactly one question: what ended the server? The agent,
its in-memory sessions and the server's routing tables die together, so an
operator always restarts the whole process; the distinction is only between
"asked to stop" (exit 0, see :mod:`acp_demux.server`) and "the agent
died" (:class:`AgentExited`, exit the agent's status or 1). Start-up
problems that happen before any client connects are :class:`StartupError`
and exit 2.
"""

__all__ = ["AgentExited", "StartupError"]


class AgentExited(Exception):
    """The agent process ended before the server was asked to stop.

    `returncode` is the agent's exit status, or `None` when a signal ended
    it; `stderr_tail` carries the last lines of its stderr ring buffer for
    logging. The server exits with `returncode` (or 1 when a signal ended
    the agent, which is itself a failure: an agent that exits with status 0
    on its own still killed the sessions).
    """

    def __init__(self, returncode: int | None, stderr_tail: str) -> None:
        super().__init__(f"agent exited with status {returncode!r}")
        self.returncode = returncode
        self.stderr_tail = stderr_tail


class StartupError(Exception):
    """The server could not start: bad usage, a spawn failure, a failed
    initialization probe or a refused security configuration.

    The command line exits 2 for these; nothing has been served yet.
    """
