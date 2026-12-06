# Tickets as subprotocols, never query strings

## Context

A browser's `new WebSocket(url)` cannot carry an `Authorization` header —
the browser builds the handshake itself. What survives: `fetch` can send any
header, and subprotocols travel in the `Sec-WebSocket-Protocol` header. A
credential in the URL (`?token=…`) always works, but URLs are what proxies
and access logs record.

## Decision

The server exchanges a header-borne credential for a one-time ticket at
`POST <path>/ticket`, which runs the installed authenticator — so any
scheme (shared key, OAuth bearer) can mint them. The page then opens the
socket with `acp-ticket.<value>` as a subprotocol, and the server echoes it
so the browser accepts the handshake. The ticket is valid for 15 seconds,
single use, bound to the issuing `Origin`, and `wss`-only with no loopback
exception — the long-lived secret never appears in a URL. An authenticator
without TLS is therefore refused at start-up: no browser could ever
authenticate against it.

A spent ticket is remembered for ten minutes: presenting it again gets
`401` and closes the connection the first redemption created (4401), so a
ticket found in a log cannot be used quietly. Non-browser clients skip all
of this and send `Authorization` on the handshake directly.

## Alternatives considered

- **`?token=` in the URL.** It works everywhere, and that is the problem:
  the credential ends up in server logs, proxy logs and history.
- **A cookie set by the login flow.** It needs `SameSite=None; Secure`
  across sites and dies where third-party cookies are blocked; the ticket
  works for a static app pointed at any agent URL.
- **Answer `403` at the ticket endpoint and leave the configuration
  startable.** The browser discovers a setup no browser can use, and the
  server log says only `403 Forbidden`; refusing at start-up names the
  problem and the fix before anything listens.