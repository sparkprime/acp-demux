# One agent process behind many sockets

## Context

The existing way to put an ACP agent on the network is
`websocketd --port 4097 <agent>`: one agent process per WebSocket connection,
ended when the socket closes. For a browser this is the wrong lifetime — a
reload kills the turn in flight, a reconnect gets a brand-new agent that is
not running the session on disk, and two tabs can never see the same running
session. ACP itself assumes the opposite: the agent owns session state, and
a reconnecting client resumes with `session/load` or `session/resume`.

## Decision

`acp-demux` hosts exactly one agent subprocess, started before the
server listens, and every WebSocket client shares it. A closed socket
detaches silently: the agent is not told, nothing is cancelled, and the
session keeps running for the next connection. When either the agent or the
server dies, both die: the server closes every socket with 1011 on an agent
death, and on a requested stop it closes them with 1001 and shuts the agent
down through stdin EOF, then SIGTERM, then SIGKILL to the whole process
group.

There is deliberately no restart logic. The agent's initialized state, its
in-memory sessions and the server's routing tables are one unit, so any
fresh start is a clean start; a supervisor restarts the whole process.

## Alternatives considered

- **websocketd.** One process per socket, the exact lifetime problem this
  project exists to remove.
- **Restarting the agent inside the server.** The routing tables would
  survive while the sessions behind them vanish, which is the half-alive
  state the both-die rule exists to avoid.
- **Hosting several agents in one server.** One server per agent stays as
  simple as the websocketd setup it replaces, and sessions remain shared
  across every connection to one agent.