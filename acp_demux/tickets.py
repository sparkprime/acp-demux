"""One-time tickets: a credential a browser WebSocket can actually carry.

A browser cannot put an `Authorization` header on a WebSocket handshake, but
`fetch` can send any header, and the WebSocket API accepts subprotocols,
which travel in one. So the server exchanges a header-borne credential for a
random, single-use, 15-second ticket at `POST <path>/ticket`, and the page
redeems it as the `acp-ticket.<value>` subprotocol — the same trick
Kubernetes uses for its bearer tokens. The long-lived secret never appears in
a URL, which is what proxies and access logs record.

Rules (all must hold): 15-second expiry, single use, same `Origin` as the
issuing request, `wss` only (the server enforces that). A spent ticket is
remembered for 10 minutes so a replay of the same value is detected: the
second presentation gets `401` and the connection the first redemption
created is closed (4401), so a ticket found in a log cannot be used quietly.
Stores are bounded; the oldest tickets are dropped when full.
"""

from __future__ import annotations

import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Callable

from acp_demux.auth import Principal

__all__ = ["Accepted", "Rejected", "Replayed", "TicketStore"]

TICKET_PREFIX = "acp-ticket."


@dataclass(frozen=True, slots=True)
class Accepted:
    """Redeemed; the principal the ticket was issued for."""

    principal: Principal


@dataclass(frozen=True, slots=True)
class Replayed:
    """Already spent; the server also closes the first redemption's socket."""

    ticket: str


@dataclass(frozen=True, slots=True)
class Rejected:
    """Unknown, expired, wrong origin or store overflow."""

    reason: str


@dataclass(frozen=True, slots=True)
class _Entry:
    principal: Principal
    origin: str | None
    expires_at: float


class TicketStore:
    """Bounded, in-memory ticket bookkeeping; no persistence, ever."""

    def __init__(
        self,
        ttl: float = 15.0,
        capacity: int = 1000,
        memory: float = 600.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._ttl = ttl
        self._capacity = capacity
        self._memory = memory
        self._clock = clock
        self._live: OrderedDict[str, _Entry] = OrderedDict()
        self._spent: OrderedDict[str, float] = OrderedDict()

    def issue(self, principal: Principal, origin: str | None) -> str:
        """Mint a ticket bound to `principal` and the `Origin` of the
        issuing request (the browser sets it; page script cannot forge it)."""
        self._sweep()
        while len(self._live) >= self._capacity:
            self._live.popitem(last=False)  # oldest dropped
        value = secrets.token_urlsafe(16)  # 128 random bits, base64url
        self._live[value] = _Entry(principal, origin, self._clock() + self._ttl)
        return value

    def redeem(self, value: str, origin: str | None) -> Accepted | Replayed | Rejected:
        """Single-use redemption; the first success deletes the ticket."""
        self._sweep()
        entry = self._live.get(value)
        if entry is None:
            if value in self._spent:
                return Replayed(value)
            return Rejected("unknown ticket")
        del self._live[value]
        self._remember_spent(value)
        if self._clock() >= entry.expires_at:
            return Rejected("expired ticket")
        if entry.origin != origin:
            return Rejected("ticket origin mismatch")
        return Accepted(entry.principal)

    def _remember_spent(self, value: str) -> None:
        self._spent[value] = self._clock() + self._memory
        while len(self._spent) >= self._capacity:
            self._spent.popitem(last=False)

    def _sweep(self) -> None:
        now = self._clock()
        expired = [v for v, e in self._live.items() if e.expires_at <= now]
        for value in expired:
            del self._live[value]
        stale = [v for v, until in self._spent.items() if until <= now]
        for value in stale:
            del self._spent[value]
