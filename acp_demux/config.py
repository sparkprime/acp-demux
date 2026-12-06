"""Everything an operator can set, and the security defaults.

:class:`ServerConfig` is the single input to :class:`acp_demux.server.AcpDemuxServer`
and to `acp_demux.cli`; :class:`AgentCommand` names the agent subprocess
and :class:`Limits` the numeric knobs. All are frozen, so a running server
cannot be reconfigured underneath itself.

The default origin list below is the security model of the local mode: a
loopback server starts with no auth and no TLS, and admits only browser pages
from these origins (plus non-browser clients, which have no `Origin` header
and can set headers themselves). See `docs/decisions/loopback-by-default.md`.

An authenticator requires TLS: a browser can only authenticate through the
wss-only ticket exchange, so the server refuses that combination at start-up
(see `docs/decisions/tickets-as-subprotocols.md`).
"""

from __future__ import annotations

import ssl
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from acp_demux.auth import Authenticator, NoAuth

__all__ = [
    "AgentCommand",
    "DEFAULT_ALLOWED_ORIGINS",
    "Limits",
    "ServerConfig",
    "origin_allowed",
    "parse_origin",
]

#: Origins a loopback server admits browser pages from when the operator gives
#: no `--allow-origin`. The localhost entries match on **any port** (so
#: `npm start` on 4200 works); the hosted entry is the mission-control GitHub
#: Pages site (an Origin has no path, so this admits every page on that site).
DEFAULT_ALLOWED_ORIGINS: tuple[str, ...] = (
    "http://localhost",
    "https://localhost",
    "http://127.0.0.1",
    "https://127.0.0.1",
    "http://[::1]",
    "https://[::1]",
    "https://sparkprime.github.io",
)

#: Bound addresses that count as loopback for the defaults above.
LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


@dataclass(frozen=True, slots=True)
class AgentCommand:
    """The agent subprocess: argv and its environment.

    `env` replaces the server's environment wholesale when given; `None`
    inherits it. The server owns the process group (`start_new_session`), so
    shutting down signals the agent and anything it spawned.
    """

    argv: tuple[str, ...]
    cwd: str | None = None
    env: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class Limits:
    """Numeric bounds. Each also exists to keep a failure local: the outbox
    bounds isolate a slow tab, the agent queue turns agent backpressure into
    client backpressure, and the ticket bounds keep memory flat."""

    max_message_size: int = 32 << 20  # a frame larger closes with 1009
    max_connections: int = 64
    outbox_messages: int = 4096  # per connection; over it closes with 1013
    outbox_bytes: int = 64 << 20  # per connection, approximate queued payload
    agent_queue_messages: int = 256  # stdin write queue; full blocks senders
    ping_interval: float = 20.0
    ping_timeout: float = 20.0
    shutdown_grace: float = 5.0
    # Held notifications for a session that has no entry yet (5.7 in the
    # design): per unknown id, at most this many messages and this long.
    held_messages: int = 256
    held_seconds: float = 5.0
    # Ticket exchange (8.3a in the design).
    ticket_ttl: float = 15.0
    ticket_capacity: int = 1000
    ticket_memory: float = 600.0


@dataclass(frozen=True, slots=True)
class ServerConfig:
    """Everything the server needs; see the module docstring for the
    security-relevant combinations and :mod:`acp_demux.cli` for the
    flags that produce one.

    `allowed_origins` `None` means the default list on a loopback bind and
    no check otherwise; an explicit sequence replaces the defaults (the
    operator adds the defaults back if wanted). `protocol_version` `None`
    probes v2 then v1 at start-up; `client_capabilities` `None` advertises
    the built-in set on the agent's behalf.
    """

    agent: AgentCommand
    host: str = "127.0.0.1"
    port: int = 4097
    path: str = "/"
    ssl: ssl.SSLContext | None = None
    authenticator: Authenticator = field(default_factory=NoAuth)
    allowed_origins: Sequence[str] | None = None
    limits: Limits = field(default_factory=Limits)
    client_capabilities: Mapping[str, Any] | None = None
    protocol_version: int | None = None
    tickets: bool = True
    insecure: bool = False

    @property
    def is_loopback(self) -> bool:
        """True when the bind address can only be reached from this machine."""
        return self.host in LOOPBACK_HOSTS


def parse_origin(origin: str) -> tuple[str, str, int | None]:
    """Split an Origin (or an allowed-origin entry) into scheme, host, port.

    The host keeps IPv6 brackets, as in ``http://[::1]:4200``. An entry
    without a port (`http://localhost`) yields `None`, which matches any
    port; a request Origin always carries its port.
    """
    scheme, _, rest = origin.partition("://")
    if scheme not in ("http", "https") or not rest:
        return "", "", -1
    if rest.startswith("["):
        host, _, port_part = rest.partition("]")
        host = host + "]"  # keep the brackets
        port_str = port_part[1:] if port_part.startswith(":") else port_part
    else:
        host, _, port_str = rest.partition(":")
    port: int | None = None
    if port_str:
        try:
            port = int(port_str)
        except ValueError:
            return "", "", -1
    return scheme, host, port


def origin_allowed(origin: str, allowed: Sequence[str] | None) -> bool:
    """True when `origin` passes the allow list.

    `allowed` `None` means the check is off (a non-loopback bind without an
    explicit list; the authenticator is then the only protection). `"*"`
    turns the check off explicitly. An entry without a port matches any port.
    """
    if allowed is None:
        return True
    if "*" in allowed:
        return True
    scheme, host, port = parse_origin(origin)
    for entry in allowed:
        e_scheme, e_host, e_port = parse_origin(entry)
        if (scheme, host) == (e_scheme, e_host) and (e_port is None or e_port == port):
            return True
    return False
