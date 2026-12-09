"""Quota ledger and reservations (DEV-02).

All changes happen inside an existing ``BEGIN IMMEDIATE`` transaction on the
owning database. Callers pass the connection (``*_in_conn`` helpers) so a
publish can convert reserved→used in the same transaction that marks the object
published. ``QuotaService`` wraps those helpers for standalone calls.
"""

from __future__ import annotations

import uuid
from typing import Any

from ..db.engine import Database, now_ms
from .errors import QuotaExceeded, ReservationConflict, ReservationStateError

ALLOC_UNIT = 4096
MAX_SCOPE_BYTES = {"files": 6_000_000_000, "ai": 9_000_000_000}


def alloc_bytes(size: int) -> int:
    """Logical allocation unit A(x)=ceil(x/4096)*4096 (not a physical claim)."""
    if size < 0:
        raise ValueError("size must be >= 0")
    return ((size + ALLOC_UNIT - 1) // ALLOC_UNIT) * ALLOC_UNIT


def peak_bytes(plaintext_size: int, chunk_lengths: list[int], ciphertext_size) -> int:
    """T = Σ A(C(chunk)) + A(C(S)); chunk lengths must sum to S exactly."""
    ciphertext_size(plaintext_size)  # enforce the 2GB bound first (SizeError)
    if plaintext_size == 0:
        if chunk_lengths:
            raise ValueError("empty object must not have chunks")
    else:
        if not chunk_lengths or any(length <= 0 for length in chunk_lengths):
            raise ValueError("chunk list must be non-empty and positive")
        if sum(chunk_lengths) != plaintext_size:
            raise ValueError("chunk lengths must sum to plaintext_size")
    total = 0
    for length in chunk_lengths:
        total += alloc_bytes(ciphertext_size(length))
    total += alloc_bytes(ciphertext_size(plaintext_size))
    return total


def _row_to_dict(row) -> dict[str, Any]:
    return {key: row[key] for key in row.keys()}


def _event(conn, request_id: str, event: str, *, scope: str, result: str = "ok",
           object_id: str | None = None, reservation_id: str | None = None,
           state_from: str | None = None, state_to: str | None = None,
           bytes_: int | None = None, error_code: str | None = None) -> None:
    conn.execute(
        "INSERT INTO storage_events (ts_ms, request_id, event, object_id, reservation_id, "
        "state_from, state_to, bytes, result, error_code) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (now_ms(), request_id, event, object_id, reservation_id, state_from, state_to, bytes_, result, error_code),
    )


def quota_row(conn, scope: str) -> dict[str, Any]:
    row = conn.execute("SELECT scope, quota_bytes, used_bytes, reserved_bytes FROM quota WHERE scope = ?", (scope,)).fetchone()
    if row is None:
        raise QuotaExceeded(f"quota row missing for scope {scope}")
    return _row_to_dict(row)


def carve_child_in_conn(
    conn,
    *,
    parent_id: str,
    amount: int,
    owner_type: str,
    owner_id: str,
    operation_key: str,
    request_id: str = "req-local",
) -> dict[str, Any]:
    """Move ``amount`` of a parent promise into a child reservation atomically.

    Total reserved bytes do not change: the parent shrinks and the child is born
    reserved. The child can later be consumed (persisted) or returned to the
    parent on failure, avoiding a release/re-acquire window.
    """
    if amount <= 0:
        raise ReservationConflict("child amount must be positive")
    parent = conn.execute("SELECT * FROM reservations WHERE id = ?", (parent_id,)).fetchone()
    if parent is None:
        raise ReservationStateError("parent reservation not found")
    if parent["state"] != "reserved":
        raise ReservationStateError(f"parent reservation is {parent['state']}")
    existing = conn.execute("SELECT * FROM reservations WHERE operation_key = ?", (operation_key,)).fetchone()
    if existing is not None:
        data = _row_to_dict(existing)
        if data["parent_id"] != parent_id or data["bytes"] != amount or data["owner_id"] != owner_id:
            raise ReservationConflict("child operation_key reused with different parameters")
        return data
    if int(parent["bytes"]) < amount:
        raise QuotaExceeded("parent reservation has no remaining share")
    child_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO reservations (id, parent_id, operation_key, scope, owner_type, owner_id, bytes, "
        "consumed_bytes, state, created_at_ms, expires_at_ms) "
        "VALUES (?,?,?,?,?,?,?,NULL,'reserved',?,NULL)",
        (child_id, parent_id, operation_key, parent["scope"], owner_type, owner_id, amount, now_ms()),
    )
    conn.execute(
        "UPDATE reservations SET bytes = bytes - ? WHERE id = ? AND bytes >= ? AND state = 'reserved'",
        (amount, parent_id, amount),
    )
    _event(conn, request_id, "quota.carve_child", scope=parent["scope"], reservation_id=child_id,
           state_to="reserved", bytes_=amount)
    return {
        "id": child_id, "parent_id": parent_id, "operation_key": operation_key,
        "scope": parent["scope"], "owner_type": owner_type, "owner_id": owner_id,
        "bytes": amount, "consumed_bytes": None, "state": "reserved",
    }


def cancel_child_to_parent_in_conn(conn, child_id: str, *, request_id: str = "req-local", reason: str = "child_cancelled") -> dict[str, Any]:
    """Return a still-reserved child share to its parent (no quota release window)."""
    row = conn.execute("SELECT * FROM reservations WHERE id = ?", (child_id,)).fetchone()
    if row is None:
        raise ReservationStateError("reservation not found")
    data = _row_to_dict(row)
    if data["state"] == "cancelled":
        return data
    if data["state"] != "reserved":
        raise ReservationStateError("only reserved children can be returned")
    parent_id = data.get("parent_id")
    if not parent_id:
        return cancel_in_conn(conn, child_id, request_id=request_id, reason=reason)
    parent = conn.execute("SELECT state FROM reservations WHERE id = ?", (parent_id,)).fetchone()
    if parent is not None and parent["state"] == "reserved":
        conn.execute("UPDATE reservations SET bytes = bytes + ? WHERE id = ? AND state = 'reserved'",
                     (data["bytes"], parent_id))
        conn.execute("UPDATE reservations SET state = 'cancelled' WHERE id = ? AND state = 'reserved'",
                     (child_id,))
        _event(conn, request_id, f"quota.cancel_child_to_parent:{reason}", scope=data["scope"],
               reservation_id=child_id, state_from="reserved", state_to="cancelled", bytes_=data["bytes"])
        data["state"] = "cancelled"
        return data
    return cancel_in_conn(conn, child_id, request_id=request_id, reason=reason)


def reserve_in_conn(
    conn,
    *,
    scope: str,
    size: int,
    owner_type: str,
    owner_id: str,
    operation_key: str,
    request_id: str = "req-local",
    expires_at_ms: int | None = None,
) -> dict[str, Any]:
    if size < 0:
        raise QuotaExceeded("negative reservation")
    existing = conn.execute("SELECT * FROM reservations WHERE operation_key = ?", (operation_key,)).fetchone()
    if existing is not None:
        data = _row_to_dict(existing)
        if (
            data["scope"] != scope
            or data["bytes"] != size
            or data["owner_type"] != owner_type
            or data["owner_id"] != owner_id
        ):
            raise ReservationConflict("operation_key reused with different parameters")
        return data

    cur = conn.execute(
        "UPDATE quota SET reserved_bytes = reserved_bytes + ?, updated_at_ms = ? "
        "WHERE scope = ? AND used_bytes + reserved_bytes + ? <= quota_bytes",
        (size, now_ms(), scope, size),
    )
    if cur.rowcount != 1:
        raise QuotaExceeded(f"scope {scope} has insufficient quota")
    reservation_id = uuid.uuid4().hex
    conn.execute(
        "INSERT INTO reservations (id, operation_key, scope, owner_type, owner_id, bytes, consumed_bytes, "
        "state, created_at_ms, expires_at_ms) VALUES (?,?,?,?,?,?,NULL,'reserved',?,?)",
        (reservation_id, operation_key, scope, owner_type, owner_id, size, now_ms(), expires_at_ms),
    )
    _event(
        conn, request_id, "quota.reserve", scope=scope, reservation_id=reservation_id,
        state_to="reserved", bytes_=size,
    )
    return {
        "id": reservation_id,
        "operation_key": operation_key,
        "scope": scope,
        "owner_type": owner_type,
        "owner_id": owner_id,
        "bytes": size,
        "consumed_bytes": None,
        "state": "reserved",
    }


def consume_in_conn(conn, reservation_id: str, actual_bytes: int | None, *, request_id: str = "req-local") -> dict[str, Any]:
    row = conn.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
    if row is None:
        raise ReservationStateError("reservation not found")
    data = _row_to_dict(row)
    if data["state"] == "consumed":
        if actual_bytes is not None and data["consumed_bytes"] != actual_bytes:
            raise ReservationConflict("reservation already consumed with a different size")
        return data
    if data["state"] != "reserved":
        raise ReservationStateError(f"reservation state is {data['state']}")
    actual = data["bytes"] if actual_bytes is None else actual_bytes
    if actual < 0 or actual > data["bytes"]:
        raise ReservationConflict("actual bytes outside the reserved range")
    cur = conn.execute(
        "UPDATE quota SET used_bytes = used_bytes + ?, reserved_bytes = reserved_bytes - ?, updated_at_ms = ? "
        "WHERE scope = ? AND used_bytes + ? <= quota_bytes AND reserved_bytes >= ?",
        (actual, data["bytes"], now_ms(), data["scope"], actual, data["bytes"]),
    )
    if cur.rowcount != 1:
        raise QuotaExceeded("convert reserved→used would exceed quota")
    conn.execute(
        "UPDATE reservations SET state = 'consumed', consumed_bytes = ? WHERE id = ? AND state = 'reserved'",
        (actual, reservation_id),
    )
    _event(
        conn, request_id, "quota.consume", scope=data["scope"], reservation_id=reservation_id,
        state_from="reserved", state_to="consumed", bytes_=actual,
    )
    data.update({"state": "consumed", "consumed_bytes": actual})
    return data


def cancel_in_conn(conn, reservation_id: str, *, request_id: str = "req-local", reason: str = "cancelled") -> dict[str, Any]:
    row = conn.execute("SELECT * FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
    if row is None:
        raise ReservationStateError("reservation not found")
    data = _row_to_dict(row)
    if data["state"] == "cancelled":
        return data
    if data["state"] != "reserved":
        raise ReservationStateError("only reserved reservations can be cancelled")
    conn.execute(
        "UPDATE quota SET reserved_bytes = reserved_bytes - ?, updated_at_ms = ? WHERE scope = ? AND reserved_bytes >= ?",
        (data["bytes"], now_ms(), data["scope"], data["bytes"]),
    )
    conn.execute("UPDATE reservations SET state = 'cancelled' WHERE id = ? AND state = 'reserved'", (reservation_id,))
    _event(
        conn, request_id, f"quota.cancel:{reason}", scope=data["scope"], reservation_id=reservation_id,
        state_from="reserved", state_to="cancelled", bytes_=data["bytes"],
    )
    data["state"] = "cancelled"
    return data


def release_used_in_conn(conn, *, scope: str, size: int, ref_key: str, request_id: str = "req-local") -> bool:
    """Idempotently release used bytes after physical reclamation."""
    existing = conn.execute(
        "SELECT scope, bytes FROM quota_releases WHERE ref_key = ?", (ref_key,)
    ).fetchone()
    if existing is not None:
        if existing["scope"] != scope or existing["bytes"] != size:
            raise ReservationConflict("release ref reused with different scope/bytes")
        return False
    conn.execute(
        "INSERT INTO quota_releases (ref_key, scope, bytes, created_at_ms) VALUES (?,?,?,?)",
        (ref_key, scope, size, now_ms()),
    )
    cur = conn.execute(
        "UPDATE quota SET used_bytes = used_bytes - ?, updated_at_ms = ? WHERE scope = ? AND used_bytes >= ?",
        (size, now_ms(), scope, size),
    )
    if cur.rowcount != 1:
        raise QuotaExceeded("cannot release more than used")
    _event(conn, request_id, "quota.release", scope=scope, bytes_=size, state_to="released")
    return True


def pending_commitments_in_conn(conn) -> int:
    """Bytes promised by reservations that have not yet been written to disk."""
    row = conn.execute(
        "SELECT COALESCE(SUM(bytes - allocated_bytes), 0) AS c FROM reservations WHERE state = 'reserved'"
    ).fetchone()
    return int(row["c"] or 0)


def mark_allocated_in_conn(conn, reservation_id: str, amount: int, *, request_id: str = "req-local") -> int:
    row = conn.execute("SELECT bytes, allocated_bytes, state, scope FROM reservations WHERE id = ?", (reservation_id,)).fetchone()
    if row is None:
        raise ReservationStateError("reservation not found")
    if row["state"] != "reserved":
        return int(row["allocated_bytes"])
    remaining = int(row["bytes"]) - int(row["allocated_bytes"])
    increment = max(0, min(amount, remaining))
    if increment == 0:
        return int(row["allocated_bytes"])
    conn.execute(
        "UPDATE reservations SET allocated_bytes = allocated_bytes + ? WHERE id = ? AND allocated_bytes + ? <= bytes",
        (increment, reservation_id, increment),
    )
    _event(conn, request_id, "quota.allocated", scope=row["scope"], reservation_id=reservation_id,
           bytes_=increment, state_to="allocated")
    return int(row["allocated_bytes"]) + increment


class QuotaService:
    def __init__(self, db: Database) -> None:
        self.db = db

    def reserve(self, scope: str, size: int, *, owner_type: str, owner_id: str, operation_key: str,
                expires_at_ms: int | None = None, request_id: str = "req-local") -> dict[str, Any]:
        return self.db.transaction(
            lambda conn: reserve_in_conn(
                conn, scope=scope, size=size, owner_type=owner_type, owner_id=owner_id,
                operation_key=operation_key, request_id=request_id, expires_at_ms=expires_at_ms,
            )
        )

    def consume(self, reservation_id: str, actual_bytes: int | None = None, *, request_id: str = "req-local") -> dict[str, Any]:
        return self.db.transaction(
            lambda conn: consume_in_conn(conn, reservation_id, actual_bytes, request_id=request_id)
        )

    def cancel(self, reservation_id: str, *, reason: str = "cancelled", request_id: str = "req-local") -> dict[str, Any]:
        return self.db.transaction(
            lambda conn: cancel_in_conn(conn, reservation_id, request_id=request_id, reason=reason)
        )

    def release_used(self, scope: str, size: int, *, ref_key: str, request_id: str = "req-local") -> bool:
        return self.db.transaction(
            lambda conn: release_used_in_conn(conn, scope=scope, size=size, ref_key=ref_key, request_id=request_id)
        )

    def get(self, reservation_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM reservations WHERE id = ?", (reservation_id,))
        return _row_to_dict(row) if row else None

    def quota_row(self, scope: str) -> dict[str, Any]:
        def job(conn):
            return quota_row(conn, scope)

        return self.db.transaction(job)

    def details(self, scope: str) -> dict[str, Any]:
        quota = self.quota_row(scope)
        reservations = [
            _row_to_dict(row)
            for row in self.db.query_all("SELECT * FROM reservations WHERE scope = ? ORDER BY created_at_ms", (scope,))
        ]
        return {"quota": quota, "reservations": reservations}

    def unallocated_commitments(self) -> int:
        rows = self.db.query_all("SELECT quota_bytes, used_bytes, reserved_bytes FROM quota")
        return sum(int(r["quota_bytes"]) - int(r["used_bytes"]) - int(r["reserved_bytes"]) for r in rows)

    def pending_commitments(self) -> int:
        return self.db.submit(lambda conn: pending_commitments_in_conn(conn))

    def mark_allocated(self, reservation_id: str, amount: int, *, request_id: str = "req-local") -> int:
        return self.db.transaction(
            lambda conn: mark_allocated_in_conn(conn, reservation_id, amount, request_id=request_id)
        )


__all__ = [
    "ALLOC_UNIT",
    "MAX_SCOPE_BYTES",
    "QuotaService",
    "alloc_bytes",
    "cancel_child_to_parent_in_conn",
    "cancel_in_conn",
    "carve_child_in_conn",
    "consume_in_conn",
    "mark_allocated_in_conn",
    "peak_bytes",
    "pending_commitments_in_conn",
    "quota_row",
    "release_used_in_conn",
    "reserve_in_conn",
]
