# Replay scoped to the requester, pending prompts redelivered

## Context

Replays append: `session/load` (v1) and `session/resume` with `replayFrom`
(v2) stream history as ordinary `session/update` chunks. Delivered to a tab
that already holds the transcript, the same history arrives twice. The
mirror image is the agent's own requests: an agent never learns that a
socket died, so a permission prompt pending when a tab dropped is never
re-sent by the agent.

## Decision

A replaying request scopes the session's notifications to the one
connection that asked, until v2's `replay_complete` marker or (v1) the
response itself ends the window; an error response ends it too. A second
replay of the same session waits in a per-session queue until the first
finishes, so the agent never interleaves two replays.

Agent-initiated requests are kept with the raw line and the set of
connections they were delivered to. The first response wins and is forwarded
unchanged; every other recipient gets `$/cancel_request`, which dismisses
its prompt. When a connection attaches and its attach completes — replay
included — every still-pending request it has not seen is redelivered: the
reloaded tab gets its permission prompt back after its resume.

## Alternatives considered

- **Broadcasting replays to all subscribers.** Duplicated transcripts for
  every tab that was already watching.
- **Cancelling pending prompts when a socket dies.** The agent cannot
  unsend; only the server can hold and redeliver.
- **Answering the agent on the tab's behalf.** It would fabricate a decision
  the user never made.