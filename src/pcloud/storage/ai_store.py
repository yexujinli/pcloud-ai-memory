"""AI encrypted BLOB primitive (DEV-02 revision).

Fixes after review v1.0:
- physical admission is enforced with the same shared coordinator as human writes;
- reserve + insert + consume happen in one DB transaction, so an aborted publish
  cannot leak a reservation;
- internal reclaim clears the ciphertext BLOB in the same transaction that
  releases used bytes, leaving only bounded metadata/idempotency state.
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import uuid
from typing import Any, Callable

from ..crypto import penc2
from ..db.engine import Database, now_ms
from ..keys import KeyStore
from .errors import EncIdConflict, ObjectNotFound, ObjectStateError, PhysicalSpaceError, ReservationConflict, StorageError
from .physical import PhysicalAdmission, PhysicalCoordinator
from .quota import QuotaService, alloc_bytes, consume_in_conn, release_used_in_conn, reserve_in_conn

KIND_TO_SCOPE = {"version": 3, "conflict": 4, "proposal": 5}


class AiStore:
    def __init__(
        self,
        db: Database,
        quota: QuotaService,
        keys: KeyStore,
        *,
        admission: PhysicalAdmission | None = None,
        commitments_provider: Callable[[], int] | None = None,
        coordinator: PhysicalCoordinator | None = None,
        read_only: bool = False,
    ) -> None:
        self.db = db
        self.quota = quota
        self.keys = keys
        self.read_only = read_only
        provider = commitments_provider or self.quota.pending_commitments
        if coordinator is None:
            if admission is None:
                raise StorageError("admission or coordinator required")
            coordinator = PhysicalCoordinator(admission, provider)
        self.coordinator = coordinator

    def _ensure_writable(self) -> None:
        if self.read_only:
            raise StorageError("AI store is read-only (recovery not completed)")

    def _event(self, conn, request_id: str, event: str, **kwargs) -> None:
        conn.execute(
            "INSERT INTO storage_events (ts_ms, request_id, event, object_id, reservation_id, "
            "state_from, state_to, bytes, result, error_code) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                now_ms(), request_id, event, kwargs.get("object_id"), kwargs.get("reservation_id"),
                kwargs.get("state_from"), kwargs.get("state_to"), kwargs.get("bytes"),
                kwargs.get("result", "ok"), kwargs.get("error_code"),
            ),
        )

    def _new_enc_id(self, scope: int, key_id: int, blob_id: str) -> bytes:
        for _ in range(8):
            candidate = os.urandom(16)
            try:
                self.db.execute(
                    "INSERT INTO encryption_attempts (enc_id, scope, key_id, object_id, state, created_at_ms) "
                    "VALUES (?,?,?,?,'started',?)",
                    (candidate, scope, key_id, blob_id, now_ms()),
                )
                return candidate
            except sqlite3.IntegrityError:
                continue
        raise EncIdConflict("could not allocate unique enc_id")

    def _attempt(self, enc_id: bytes, state: str) -> None:
        self.db.execute(
            "UPDATE encryption_attempts SET state = ?, completed_at_ms = ? WHERE enc_id = ?",
            (state, now_ms(), enc_id),
        )

    def put_blob(
        self,
        plaintext: bytes,
        *,
        kind: str,
        binding_id: bytes,
        request_id: str = "req-local",
        key_id: int | None = None,
        operation_key: str | None = None,
    ) -> dict[str, Any]:
        self._ensure_writable()
        scope = KIND_TO_SCOPE.get(kind)
        if scope is None:
            raise StorageError("kind must be version/conflict/proposal")
        if len(binding_id) != 16:
            raise StorageError("binding_id must be 16 bytes")
        if len(plaintext) > penc2.AI_MAX_PLAINTEXT:
            raise penc2.SizeError("blob exceeds 8MiB")
        cipher_bytes = penc2.ciphertext_size(len(plaintext), max_plaintext=penc2.AI_MAX_PLAINTEXT)
        charge = alloc_bytes(cipher_bytes)
        key_id = self.keys.active_key_id() if key_id is None else key_id
        fingerprint = hashlib.sha256(
            f"{kind}:{len(plaintext)}:{binding_id.hex()}:{hashlib.sha256(plaintext).hexdigest()}".encode("ascii")
        ).hexdigest()
        if operation_key is None:
            blob_id = uuid.uuid4().hex
        else:
            blob_id = uuid.uuid5(uuid.NAMESPACE_URL, f"pcloud-ai:{operation_key}").hex
            existing = self.db.query_one("SELECT * FROM ai_blobs WHERE operation_key = ?", (operation_key,))
            if existing is not None:
                if existing["fingerprint"] != fingerprint:
                    raise ReservationConflict("operation_key reused with different arguments")
                if existing["state"] == "published":
                    return {key: existing[key] for key in existing.keys()}
                raise ObjectStateError(f"operation in state {existing['state']}")
        master = self.keys.load(key_id)
        enc_id = self._new_enc_id(scope, key_id, blob_id)
        cipher = penc2.encrypt_bytes(
            plaintext, scope=scope, binding_id=binding_id, key_id=key_id,
            master_key=master, enc_id=enc_id,
        )
        if len(cipher) != cipher_bytes:
            self._attempt(enc_id, "failed")
            raise StorageError("ciphertext length mismatch")
        recheck = self.coordinator.recheck()
        if not recheck.allowed:
            self._attempt(enc_id, "failed")
            raise PhysicalSpaceError(f"post-encrypt admission failed: {recheck.reason}")

        def job(conn):
            reservation = reserve_in_conn(
                conn, scope="ai", size=charge, owner_type="ai_blob", owner_id=blob_id,
                operation_key=f"ai:{operation_key or blob_id}", request_id=request_id,
            )
            conn.execute(
                "INSERT INTO ai_blobs (id, kind, scope, binding_id, enc_id, key_id, cipher_bytes, charge_bytes, "
                "state, created_at_ms, cipher, operation_key, fingerprint) "
                "VALUES (?,?,?,?,?,?,?,?,'published',?,?,?,?)",
                (blob_id, kind, scope, binding_id, enc_id, key_id, cipher_bytes, charge, now_ms(), cipher,
                 operation_key, fingerprint),
            )
            consume_in_conn(conn, reservation["id"], charge, request_id=request_id)
            self._event(conn, request_id, "ai_blob.published", object_id=blob_id,
                        reservation_id=reservation["id"], state_to="published", bytes=charge)

        try:
            self.coordinator.admit(charge, lambda: self.db.transaction(job))
        except BaseException:
            self._attempt(enc_id, "failed")
            raise
        self._attempt(enc_id, "completed")
        post = self.coordinator.recheck()
        if not post.allowed:
            self.db.execute(
                "INSERT INTO storage_events (ts_ms, request_id, event, object_id, reservation_id, "
                "state_from, state_to, bytes, result, error_code) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (now_ms(), request_id, "ai_blob.low_space_after_commit", blob_id, None,
                 None, "published", charge, "warning", "low_space"),
            )
        return self.get_meta(blob_id) or {}

    def get_meta(self, blob_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM ai_blobs WHERE id = ?", (blob_id,))
        return {key: row[key] for key in row.keys()} if row else None

    def get_blob(self, blob_id: str) -> bytes:
        row = self.db.query_one("SELECT * FROM ai_blobs WHERE id = ?", (blob_id,))
        if row is None:
            raise ObjectNotFound(blob_id)
        if row["state"] != "published":
            raise ObjectStateError(f"blob state {row['state']}")
        if not row["cipher"]:
            raise ObjectStateError("blob payload was reclaimed")
        return penc2.decrypt_bytes(
            bytes(row["cipher"]),
            key_for=self.keys.resolver(),
            expected_scope=row["scope"],
            expected_binding_id=row["binding_id"],
        )

    def tombstone_internal(self, blob_id: str, *, request_id: str = "req-internal") -> dict[str, Any]:
        self._ensure_writable()
        def job(conn):
            row = conn.execute("SELECT * FROM ai_blobs WHERE id = ?", (blob_id,)).fetchone()
            if row is None:
                raise ObjectNotFound(blob_id)
            if row["state"] == "tombstoned":
                return dict(row)
            if row["state"] != "published":
                raise ObjectStateError("blob is not published")
            conn.execute("UPDATE ai_blobs SET state='tombstoned', tombstoned_at_ms=? WHERE id=?", (now_ms(), blob_id))
            self._event(conn, request_id, "ai_blob.tombstoned", object_id=blob_id, state_to="tombstoned")
            return dict(row, state="tombstoned")

        return self.db.transaction(job)

    def reclaim_internal(self, blob_id: str, *, request_id: str = "req-internal") -> dict[str, Any]:
        self._ensure_writable()
        def job(conn):
            row = conn.execute("SELECT * FROM ai_blobs WHERE id = ?", (blob_id,)).fetchone()
            if row is None:
                raise ObjectNotFound(blob_id)
            if row["state"] == "reclaimed":
                return dict(row)
            if row["state"] != "tombstoned":
                raise ObjectStateError("blob must be tombstoned first")
            release_used_in_conn(conn, scope="ai", size=row["charge_bytes"],
                                 ref_key=f"ai-reclaim:{blob_id}", request_id=request_id)
            conn.execute(
                "UPDATE ai_blobs SET state='reclaimed', reclaimed_at_ms=?, cipher=x'', cipher_bytes=0 WHERE id=?",
                (now_ms(), blob_id),
            )
            self._event(conn, request_id, "ai_blob.reclaimed", object_id=blob_id,
                        state_to="reclaimed", bytes=row["charge_bytes"])
            return dict(row, state="reclaimed", cipher=b"", cipher_bytes=0)

        return self.db.transaction(job)

    def list_blobs(self, state: str | None = None) -> list[dict[str, Any]]:
        if state is None:
            rows = self.db.query_all(
                "SELECT id, kind, state, cipher_bytes, charge_bytes FROM ai_blobs ORDER BY created_at_ms"
            )
        else:
            rows = self.db.query_all(
                "SELECT id, kind, state, cipher_bytes, charge_bytes FROM ai_blobs WHERE state = ? ORDER BY created_at_ms",
                (state,),
            )
        return [dict(row) for row in rows]

    def key_references(self, key_id: int) -> dict[str, int]:
        """References that prevent retiring a key generation."""
        blobs = self.db.query_one("SELECT COUNT(*) AS c FROM ai_blobs WHERE key_id = ? AND state != 'reclaimed'", (key_id,))["c"]
        attempts = self.db.query_one("SELECT COUNT(*) AS c FROM encryption_attempts WHERE key_id = ?", (key_id,))["c"]
        return {"ai_blobs": int(blobs), "attempts": int(attempts)}


__all__ = ["AiStore", "KIND_TO_SCOPE"]
