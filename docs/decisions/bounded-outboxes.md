# Bounded outboxes instead of unbounded queues

## Context

The agent's output is read by one task and must reach every connection in
agent order, but a client that stops reading (a hidden tab, a broken
network) must not stall the agent for everyone. Naively, an unread
connection means either unbounded memory or a blocked reader.

## Decision

Each connection has a bounded outbox (4096 messages / 64 MiB) drained by its
own writer task; when it fills, that connection alone is closed with 1013
("try again later"). This is safe because reconnect-and-resume is exactly
the recovery ACP specifies, and it keeps the failure local. Writes to the
agent's stdin go through a bounded queue too, so a slow agent applies
backpressure to the client readers instead of to memory. Frames are capped
at `max_message_size` (32 MiB, sized for base64 images): an oversized client
frame closes with 1009, an oversized agent line is fatal — the stream cannot
be resynchronized — and the server exits like an agent crash.

## Alternatives considered

- **Unbounded per-connection queues.** Simple and correct until one tab
  sleeps through a long turn and the server grows without bound.
- **Blocking the agent reader on a slow client.** One stuck tab would
  freeze every session for everyone; the opposite of the goal.