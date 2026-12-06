"""acp-demux: one long-lived ACP agent behind many WebSockets.

An ACP agent is a subprocess speaking newline-delimited JSON-RPC on stdio;
this package hosts **one** such process and lets any number of WebSocket
clients share it. The agent, not the socket, owns session state (that is
ACP's own model), so a dropped or reloaded tab kills nothing: the session
keeps running, a new connection resumes it, and two tabs can watch the same
one. If the agent dies, the server dies with it — their states are one unit.

Four layers, each replaceable and testable on its own:

- :mod:`acp_demux.server` — websockets glue: handshake, TLS, origins,
  auth, tickets, `/healthz`, ping/pong, process lifetimes.
- :mod:`acp_demux.multiplexer` — all routing state: id rewriting,
  session tables, replay scoping, held and redelivered requests.
- :mod:`acp_demux.agent_process` — the subprocess, its framing and its
  shutdown; knows processes, not protocol.
- :mod:`acp_demux.handshake` — the one `initialize` exchange with the
  agent and the cached answer served to every client.

Configuration is frozen data (:mod:`acp_demux.config`); identity is the
:class:`acp_demux.auth.Principal` decided during the HTTP handshake.
Authentication decides who may connect, never which sessions they see: this
is a single-tenant tool, and every authenticated client shares the agent.
"""

from acp_demux.auth import (
    AuthenticationError,
    Authenticator,
    HandshakeRequest,
    HttpEndpoints,
    HttpResponse,
    NoAuth,
    Principal,
    SharedKeyAuth,
)
from acp_demux.config import AgentCommand, Limits, ServerConfig
from acp_demux.errors import AgentExited, StartupError
from acp_demux.handshake import HandshakeResult
from acp_demux.server import AcpDemuxServer, run

__all__ = [
    "AcpDemuxServer",
    "AgentCommand",
    "AgentExited",
    "AuthenticationError",
    "Authenticator",
    "HandshakeRequest",
    "HandshakeResult",
    "HttpEndpoints",
    "HttpResponse",
    "Limits",
    "NoAuth",
    "Principal",
    "ServerConfig",
    "SharedKeyAuth",
    "StartupError",
    "run",
]
