# The server answers initialize from its own cache

## Context

One agent process negotiates exactly one protocol version on its single
stdio connection, and the capabilities the client advertises in
`initialize` decide what the agent may send (a v1 agent sends compaction,
notices and subagent updates only to a client that says it handles them).
With many clients sharing one agent, there is exactly one real
initialization, so it cannot reflect each tab, and it fixes one version for
everyone.

## Decision

The server initializes the agent once, at start-up, and answers every
client's `initialize` itself from the cached result. A client asking for a
version at or above the negotiated one gets the cached answer (whose
`protocolVersion` is the negotiated one, which the client then judges); a
client asking for a lower one gets `-32022` with the requested and supported
versions. A missing or invalid version gets `-32602`.

Without a pinned `--protocol-version`, the server probes the way
agent-mission-control does: a v2-shaped `initialize`, and if the agent does
not answer v2, that process is killed and a fresh one is asked with a
v1-shaped request — an agent that rejected the first request may have closed
the socket, and one that answered v1 never saw a v1 `clientInfo`. The
capability set advertised on all clients' behalf is the set mission control
sends: elicitation, plan, compaction, notices, boolean config options,
subagents, and opencode's child-session flag; no `fs` and no `terminal`.

## Alternatives considered

- **Lazy initialization pinned to the first client.** It adapts to the first
  tab and locks in whatever it says; mission control's first attempt is a
  v2 handshake without v1 capability flags, so a lazy server would
  permanently lock its agent out of compaction, notices and subagents.
- **Intersecting every client's capabilities.** Several clients cannot
  intersect into one agent connection, and a tab arriving later could not
  change an initialization already performed.
- **Serving v1 and v2 concurrently.** It needs one agent process per
  version, which breaks the one-process rule and the shared sessions.