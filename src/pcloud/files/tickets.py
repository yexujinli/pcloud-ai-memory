"""Short-lived, one-time ZIP download tickets.

Used only when a browser cannot deliver the preferred native form POST as an
attachment. Tokens are random, stored by digest, bound to the session owner and
an exact file-id set, expire after 60 seconds and are atomically consumed.
"""

from __future__ import annotations

import hashlib
import secrets
import threading
import time
from dataclasses import dataclass

TICKET_TTL_MS = 60_000
MAX_TICKETS = 64


@dataclass
class _Ticket:
    owner_id: str
    session_id: str
    epoch: int
    ids: tuple[str, ...]
    expires_at_ms: int


class ZipTicketStore:
    def __init__(self, *, clock=lambda: int(time.time() * 1000)) -> None:
        self.clock = clock
        self._lock = threading.Lock()
        self._tickets: dict[str, _Ticket] = {}

    def create(self, owner_id: str, session_id: str, epoch: int, ids: list[str]) -> str:
        token = secrets.token_urlsafe(32)
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self.clock()
        with self._lock:
            self._tickets = {k: v for k, v in self._tickets.items() if v.expires_at_ms > now}
            if len(self._tickets) >= MAX_TICKETS:
                oldest = min(self._tickets, key=lambda k: self._tickets[k].expires_at_ms)
                self._tickets.pop(oldest, None)
            self._tickets[digest] = _Ticket(owner_id, session_id, int(epoch), tuple(ids), now + TICKET_TTL_MS)
        return token

    def consume(self, token: str, owner_id: str, session_id: str, epoch: int) -> tuple[str, ...] | None:
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = self.clock()
        with self._lock:
            ticket = self._tickets.get(digest)
            if (ticket is None or ticket.owner_id != owner_id or ticket.session_id != session_id
                    or ticket.epoch != int(epoch) or ticket.expires_at_ms <= now):
                # Wrong session must not consume the legitimate holder's ticket.
                return None
            self._tickets.pop(digest, None)
            return ticket.ids


__all__ = ["TICKET_TTL_MS", "ZipTicketStore"]
