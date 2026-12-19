# acp-demux

One long-lived ACP agent process, shared by any number of WebSocket clients.

```bash
acp-demux run --port 4097 -- opencode acp
```

Its main client is [agent-mission-control](https://github.com/sparkprime/agent-mission-control), a browser app. A WebSocket connection is disposable; behind `acp-demux`, the ACP server stays running.

## Strategy

- **One agent, many sockets.** The agent process starts with the server and outlives every socket. A reload, a closed tab or a sleeping laptop kills nothing: the session keeps running, a new connection resumes it, and two tabs can watch the same session.
- **Both die together.** If the agent dies the server dies, and vice versa.
- **The server owns the handshake.** The agent is initialized once, at start-up; every client's `initialize` is answered from that cache. One agent speaks one protocol version, so the server serves one version at a time.
- **Route by sessionId, nothing else.** Session-scoped traffic carries `params.sessionId`, which is the only protocol knowledge the router needs. Methods the server has no reason to intercept are forwarded byte for byte.
- **Ids are rewritten, everything else passes through.** N clients each choosing id `1` cannot collide on the one stdio stream; the server rewrites client request ids on the way in and restores them on the way out.
- **A replay belongs to the client that asked for it.** History chunks append, so replay traffic goes only to the requesting connection; a second replay of the same session waits for the first.
- **Pending prompts are never lost.** The agent never learns a socket died, so requests the agent sent before a tab dropped are kept and redelivered to the next attach; among several recipients the first answer wins and the others are dismissed with `$/cancel_request`.
- **Loopback is safe by default.** On `127.0.0.1` the server runs with no flags, no auth and no TLS, admitting only browser pages from a default origin list (localhost on any port, the hosted mission control) and non-browser clients. A non-loopback bind without both TLS and an authenticator is refused outright.
- **Browsers authenticate by ticket.** A browser cannot put a header on a WebSocket, but `fetch` can send any header: `POST /ticket` with the real secret returns a single-use, 15-second token the page presents as the `acp-ticket.<value>` subprotocol — never a query string. The exchange is wss-only, so a config pairing an authenticator with no TLS is refused at start-up. A spent ticket presented again is detected and the connection it created is closed.
- **Backpressure fails small.** A slow client's bounded outbox closes that one socket with 1013 (reconnect-and-resume is exactly the recovery ACP specifies); an oversized frame closes with 1009; the agent's stdin queue is bounded, so a slow agent pushes back on clients, not on memory.
- **Every command is in the log.** Each ACP message the router forwards is one info line — method, session, which connection — and each request's answer is logged with the time between routing it out and routing the answer back, so the log alone shows a session's flow and pace. `generate-log-config` writes the logging setup as editable JSON for when that is too much or too little.
- **A library with a command line.** Everything the serving command does is `ServerConfig`; the two generators only write the built-in defaults — the logging setup and the advertised client capabilities — as editable JSON. The authenticator is an injected async protocol that sees the whole HTTP handshake, so OAuth, JWT or mTLS modules plug in without touching the server.

## Running it

The package is on PyPI, so running it is only:

```bash
pip install acp-demux        # or: uv tool install acp-demux
```

To work on a checkout, use a virtualenv (typically `.venv`, managed with uv) and activate it before running anything. Install the package with its dev dependencies, then:

```bash
./format.sh          # isort + black over tests and the package
./lint.sh            # pylint (pyright --strict is the other half of the gate)
pytest               # the integration suite, with coverage enforced
```

Serve an agent (see `acp-demux run --help` for every flag):

```bash
acp-demux run --port 4097 -- opencode acp                  # loopback, no setup
ACP_DEMUX_KEY=… acp-demux run --port 4097 \
  --tls-cert cert.pem --tls-key key.pem \
  --allow-origin https://sparkprime.github.io -- opencode acp  # secured
```

Clients present that key as a bare `Authorization: Bearer` token — no
username, because ACP is a single-user protocol.

The two defaults the server bakes in are one command away as editable JSON,
and `run` takes both back as files:

```bash
acp-demux generate-log-config > log.json      # the logging setup (dictConfig)
acp-demux generate-capabilities > caps.json   # the advertised client capabilities
acp-demux run --log-config log.json --client-capabilities caps.json -- opencode acp
```

## Repository map

Start at `acp_demux/server.py`, which owns everything socket-shaped and hands routing to the multiplexer.

```
acp_demux/
  server.py          websockets glue: handshake, TLS, origins, auth, tickets,
                     healthz, outboxes, the both-die lifetimes, run()
  multiplexer.py     all routing state: id rewriting, session tables, replay
                     scoping, held and redelivered agent requests (no I/O)
  agent_process.py   the subprocess: framing, stderr tail, group shutdown
  handshake.py       the one initialize exchange and the cached client answer
  auth.py            the injected protocols: Authenticator, HttpEndpoints,
                     Principal, and the built-ins (NoAuth, BearerKeyAuth)
  tickets.py         the single-use ticket store behind POST /ticket
  jsonrpc.py         parse / classify / build messages, error codes
  config.py          ServerConfig, AgentCommand, Limits, the default origins
  cli.py             click commands: run (flags -> ServerConfig -> run()),
                     generate-log-config and generate-capabilities
  errors.py          AgentExited and StartupError, the two exit statuses
tests/
  fake_agent.py      the scriptable ACP agent every test drives (FAKE_AGENT_*)
  harness.py         a real server on port 0, a real client, certs, HTTP
  test_*.py          one file per behaviour area; integration tests only
docs/decisions/      why things are the way they are, and what was rejected
```

## Working on the code

Documentation lives in the code, in a hierarchy: every package starts with a `__init__.py` docstring, every module opens with its contract, and symbols carry a comment only where their behaviour is not obvious. Each level assumes you have read the levels above it on the path to the thing you are changing, so it adds detail and does not repeat what a parent already says. To learn an area, read the `__init__.py` files from the root down, then the module docstring, then the symbol.

When you add or change documentation:

- Put a fact at the most specific level where it is still true, and say it once. A rule about the whole server belongs in a module docstring; a rule only one function needs belongs next to it.
- Write as of now. Documentation says why things are the way they are, framed as advantages in the current world, never by reference to how they used to be.
- Keep "why" and "what else was considered" out of the code. They go in [docs/decisions/](docs/decisions/), and the code links to the record where it helps explain behaviour.
- A strange decision in the code gets a line in Strategy above.

### Tests

The suite is integration-only: every test starts a real server on port 0 and drives it with a real `websockets` client against the `tests/fake_agent.py` subprocess, whose behaviour is chosen with `FAKE_AGENT_*` environment variables (see its module docstring). Coverage is enforced at 90% and reported on every `pytest` run.

## License

MIT — see [LICENSE](LICENSE).
