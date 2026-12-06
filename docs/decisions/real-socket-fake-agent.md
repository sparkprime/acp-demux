# A real server and a real fake agent in every test

## Context

The bugs this server exists to catch live in lifetimes and ordering: a
socket dropped mid-turn, a permission prompt pending across a reload, a
replay racing a second tab. None of them can be expressed against an
in-memory short-circuit, because there is no socket to drop and no
subprocess to outlive.

## Decision

The suite is integration-only. Every test starts a real
`AcpDemuxServer` on port 0 and connects with a real `websockets`
client, against `tests/fake_agent.py` as the subprocess — a scriptable ACP
agent whose behaviour is chosen with `FAKE_AGENT_*` environment variables,
so a scenario is a config plus a few knobs. The fake agent appends every
line it receives and every pid it runs under to files the tests assert on:
what the agent saw, and how often it was (never) restarted. Coverage is
enforced at 90%.

## Alternatives considered

- **Unit tests of the Multiplexer with in-memory channels.** Faster, but the
  interesting behaviour is exactly the part in-memory fakes cannot express:
  real handshakes, real close codes, real process groups.
- **The real `opencode acp` as the test agent.** It is v1-only and its
  behaviour is not ours to script; the fake agent answers both versions and
  takes knobs.