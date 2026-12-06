# Loopback by default, with origin checks

## Context

An ACP agent runs code with the server user's privileges, so a reachable
server that nobody authenticated is remote code execution. But the common
case — the same person, their browser, their local agent — should need no
flags, no accounts and no certificates.

## Decision

Bound to loopback (`127.0.0.1`, the default) the server runs with no auth
and no TLS, and admits only browser pages from the default origin list:
localhost on any port (so `npm start` on 4200 works) and the hosted
mission-control. Page script cannot forge the `Origin` header, so a random
web page cannot drive the agent even though it can reach the port.
Non-browser clients send no `Origin` and can set headers themselves anyway.

Any other bind is refused unless the operator passes both TLS and an
authenticator — or explicitly `--insecure`. Each `--allow-origin` replaces
the default list (add the defaults back explicitly if wanted); `*` disables
the check. The same list gates which origins may call `/ticket`.

## Alternatives considered

- **websocketd's behaviour (any page may connect).** Fine for a trusted
  machine, but a hostile page reaching `localhost` is a real attack, and
  the cost of checking is one header.
- **Auth on loopback too.** It breaks the zero-setup promise; the origin
  list already covers the browser, and non-browser clients on loopback are
  the same user.