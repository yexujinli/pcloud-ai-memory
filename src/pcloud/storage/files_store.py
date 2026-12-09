"""Human-side encrypted object store (DEV-02 revision v1.2).

Addresses GPT v1.1 findings:
- single-writer root lock (in-process + OS file lock);
- quarantine move intents that are replayable across process aborts;
- cleanup never deletes finalized-object debts or unverifiable quarantine;
- persistent re-encryption state machine (reserved/written/switched/cleaned);
- content-bound operation fingerprints; no-recover mode blocks writes;
- bounded read streaming that honours short writes;
- publish verification compares readback SHA and expected encryption metadata;
- PID ownership is alive/dead/unknown (unknown is conservative).
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import uuid
from pathlib import Path
from typing import Any, BinaryIO, Callable

from ..crypto import penc2
from ..db.engine import Database, now_ms
from ..keys import KeyStore, KeyStoreError
from .errors import (
    EncIdConflict,
    LeaseError,
    ObjectNotFound,
    ObjectStateError,
    PhysicalSpaceError,
    QuotaExceeded,
    ReclaimError,
    ReservationConflict,
    ShortWriteError,
    StorageError,
)
from .fs import FileOps, RootLock
from .physical import PhysicalAdmission, PhysicalCoordinator
from .quota import (
    QuotaService,
    alloc_bytes,
    cancel_child_to_parent_in_conn,
    cancel_in_conn,
    consume_in_conn,
    mark_allocated_in_conn,
    release_used_in_conn,
    reserve_in_conn,
)

SCOPE_HUMAN_FINAL = 1
SMALL_READ_LIMIT = 8 * 1024 * 1024
PID_ALIVE = "alive"
PID_DEAD = "dead"
PID_UNKNOWN = "unknown"


class _HashingReader:
    def __init__(self, source: BinaryIO, on_read: Callable[[], None] | None = None) -> None:
        self.source = source
        self.sha = hashlib.sha256()
        self.on_read = on_read

    def read(self, size: int) -> bytes:
        data = self.source.read(size)
        if data:
            self.sha.update(data)
        if self.on_read is not None:
            self.on_read()
        return data


def _row(row) -> dict[str, Any] | None:
    return {key: row[key] for key in row.keys()} if row is not None else None


def _write_all(sink, data: bytes) -> None:
    """Honour BinaryIO short writes; None means no progress, never success.

    Callers that use a callback where ``None`` means "accepted everything" must
    wrap it in an explicit adapter that returns an integer count.
    """
    view = memoryview(data)
    while view:
        written = sink.write(view)
        if written is None:
            raise ShortWriteError("sink returned None (no bytes accepted; wrap accept-all sinks)")
        if written <= 0:
            raise ShortWriteError("sink made no progress")
        if written > len(view):
            raise ShortWriteError("sink reported writing more than it received")
        view = view[written:]


class FilesStore:
    def __init__(
        self,
        db: Database,
        quota: QuotaService,
        keys: KeyStore,
        admission: PhysicalAdmission | None,
        root: Path,
        *,
        fs: FileOps | None = None,
        commitments_provider: Callable[[], int] | None = None,
        coordinator: PhysicalCoordinator | None = None,
        instance_id: str | None = None,
        reference_providers: dict[str, Callable[[str], int]] | None = None,
        read_only: bool = False,
        lock_root: bool = True,
        fault_hook: Callable[[str, dict[str, Any]], None] | None = None,
        extra_key_references: Callable[[int], int] | None = None,
    ) -> None:
        self.db = db
        self.quota = quota
        self.keys = keys
        self.admission = admission
        self.root = Path(root)
        self.objects_dir = self.root / "objects"
        self.staging_dir = self.root / "staging"
        self.quarantine_dir = self.root / "quarantine"
        self.fs = fs or FileOps()
        self.fs.ensure_dirs(self.root, self.objects_dir, self.staging_dir, self.quarantine_dir)
        provider = commitments_provider or self.quota.pending_commitments
        if coordinator is None:
            if admission is None:
                raise StorageError("admission or coordinator required")
            coordinator = PhysicalCoordinator(admission, provider)
        self.coordinator = coordinator
        self.instance_id = instance_id or uuid.uuid4().hex
        self.owner_pid = os.getpid()
        self.reference_providers = (
            reference_providers
            if reference_providers is not None
            else {"dev02:none": lambda object_id: 0}
        )
        self.read_only = read_only
        self.fault_hook = fault_hook
        self.extra_key_references = extra_key_references
        self._lock = RootLock(self.root) if lock_root else None
        try:
            self._event_raw("boot", "store.instance", object_id=self.instance_id, state_to="started")
        except BaseException:
            if self._lock is not None:
                self._lock.release()
                self._lock = None
            raise

    def _event_raw(self, request_id: str, event: str, **kwargs) -> None:        self.db.execute(
            "INSERT INTO storage_events (ts_ms, request_id, event, object_id, reservation_id, "
            "state_from, state_to, bytes, result, error_code) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (now_ms(), request_id, event, kwargs.get("object_id"), kwargs.get("reservation_id"),
             kwargs.get("state_from"), kwargs.get("state_to"), kwargs.get("bytes"),
             kwargs.get("result", "ok"), kwargs.get("error_code")),
        )

    def close(self) -> None:
        if self._lock is not None:
            self._lock.release()
            self._lock = None

    def _fault(self, name: str, **data: Any) -> None:
        if self.fault_hook is not None:
            self.fault_hook(name, data)

    def _ensure_writable(self) -> None:
        if self.read_only:
            raise StorageError("store is read-only (recovery not completed)")

    # -- helpers -------------------------------------------------------
    def _final_path(self, object_id: str) -> Path:
        return self.objects_dir / object_id[:2] / f"{object_id}.penc"

    def _temp_path(self, object_id: str) -> Path:
        return self.staging_dir / f"{object_id}.penc.tmp"

    def _event(self, conn, request_id: str, event: str, **kwargs) -> None:
        conn.execute(
            "INSERT INTO storage_events (ts_ms, request_id, event, object_id, reservation_id, "
            "state_from, state_to, bytes, result, error_code) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (now_ms(), request_id, event, kwargs.get("object_id"), kwargs.get("reservation_id"),
             kwargs.get("state_from"), kwargs.get("state_to"), kwargs.get("bytes"),
             kwargs.get("result", "ok"), kwargs.get("error_code")),
        )

    def object(self, object_id: str) -> dict[str, Any] | None:
        return _row(self.db.query_one("SELECT * FROM storage_objects WHERE id = ?", (object_id,)))

    def list_objects(self, state: str | None = None) -> list[dict[str, Any]]:
        if state is None:
            rows = self.db.query_all("SELECT * FROM storage_objects ORDER BY created_at_ms")
        else:
            rows = self.db.query_all("SELECT * FROM storage_objects WHERE state = ? ORDER BY created_at_ms", (state,))
        return [dict(row) for row in rows]

    def get_operation(self, operation_key: str) -> dict[str, Any] | None:
        intent = self.db.query_one("SELECT * FROM storage_intents WHERE operation_key = ?", (operation_key,))
        if intent is None:
            return None
        return {"intent": dict(intent), "object": self.object(intent["object_id"])}

    def _references(self, object_id: str, *, strict: bool = False) -> int | None:
        if strict and not self.reference_providers:
            return None
        total = 0
        for provider in self.reference_providers.values():
            try:
                value = int(provider(object_id))
            except Exception:  # noqa: BLE001
                return None
            if value < 0:
                return None
            total += value
        return total

    def key_references(self, key_id: int) -> dict[str, int]:
        objects = self.db.query_one(
            "SELECT COUNT(*) AS c FROM storage_objects WHERE key_id = ? AND state NOT IN ('reclaimed','failed')",
            (key_id,),
        )["c"]
        attempts = self.db.query_one(
            "SELECT COUNT(*) AS c FROM encryption_attempts WHERE key_id = ?", (key_id,)
        )["c"]
        intents = self.db.query_one(
            "SELECT COUNT(*) AS c FROM storage_intents WHERE object_id IN "
            "(SELECT id FROM storage_objects WHERE key_id = ?) AND state NOT IN ('published','failed','cancelled')",
            (key_id,),
        )["c"]
        content = int(objects) + int(intents)
        reencryptions = self.db.query_all(
            "SELECT old_key_id, new_key_id, state, old_path, new_path, temp_path FROM storage_reencryptions"
        )
        for row in reencryptions:
            state = row["state"]
            if int(row["old_key_id"]) == key_id:
                active = state in ("reserved", "written", "switched")
                if not active:
                    active = Path(row["old_path"]).exists() or self._unresolved_debt(str(row["old_path"]))
                if active:
                    content += 1
            if int(row["new_key_id"]) == key_id:
                active = state in ("reserved", "written", "switched")
                if not active:
                    active = (
                        Path(row["new_path"]).exists()
                        or Path(row["temp_path"]).exists()
                        or self._unresolved_debt(str(row["new_path"]))
                        or self._unresolved_debt(str(row["temp_path"]))
                    )
                if active:
                    content += 1
        if self.extra_key_references is not None:
            try:
                content += max(0, int(self.extra_key_references(key_id)))
            except Exception:  # noqa: BLE001 - unknown business refs are conservative
                content += 1
        return {"content": content, "attempts": int(attempts)}

    def _unresolved_debt(self, path: str) -> bool:
        row = self.db.query_one(
            "SELECT COUNT(*) AS c FROM storage_debts WHERE path = ? AND resolved_at_ms IS NULL", (path,)
        )
        return bool(row["c"])

    # -- write / publish ----------------------------------------------
    def write_object(
        self,
        source: BinaryIO,
        plaintext_size: int,
        *,
        binding_id: bytes,
        request_id: str = "req-local",
        key_id: int | None = None,
        operation_key: str | None = None,
        plaintext_sha256: str | None = None,
    ) -> dict[str, Any]:
        self._ensure_writable()
        if not 0 <= plaintext_size <= penc2.HUMAN_MAX_PLAINTEXT:
            raise StorageError("plaintext size outside the 2GB target")
        if len(binding_id) != 16:
            raise StorageError("binding_id must be 16 bytes")
        if operation_key is not None and not plaintext_sha256:
            raise StorageError("operation_key requires the declared plaintext_sha256")
        fingerprint = hashlib.sha256(
            f"human_final:{plaintext_size}:{binding_id.hex()}:{plaintext_sha256 or '-'}".encode("ascii")
        ).hexdigest()

        if operation_key is not None:
            existing = self.get_operation(operation_key)
            if existing is not None:
                if existing["intent"]["fingerprint"] != fingerprint:
                    raise ReservationConflict("operation_key reused with different content/arguments")
                if existing["object"]["state"] == "published":
                    return existing["object"]
                raise ObjectStateError(f"operation {operation_key} is in state {existing['object']['state']}")

        key_id = self.keys.active_key_id() if key_id is None else key_id
        master_key = self.keys.load(key_id)
        object_id = uuid.uuid5(uuid.NAMESPACE_URL, f"pcloud:{operation_key}").hex if operation_key else uuid.uuid4().hex
        cipher_bytes = penc2.ciphertext_size(plaintext_size)
        charge_bytes = alloc_bytes(cipher_bytes)

        chosen_enc: bytes | None = None
        for _ in range(8):
            candidate = os.urandom(16)
            try:
                self.coordinator.admit(
                    charge_bytes,
                    lambda: self._begin_write(
                        object_id=object_id, operation_key=operation_key or object_id,
                        fingerprint=fingerprint, enc_id=candidate, key_id=key_id,
                        binding_id=binding_id, plaintext_size=plaintext_size,
                        cipher_bytes=cipher_bytes, charge_bytes=charge_bytes,
                        request_id=request_id,
                    ),
                )
                chosen_enc = candidate
                break
            except sqlite3.IntegrityError as exc:
                message = str(exc)
                if ("operation_key" in message or "storage_intents.id" in message
                        or "storage_objects.id" in message):
                    if operation_key is not None:
                        existing = self.get_operation(operation_key)
                        if existing is not None:
                            if existing["intent"]["fingerprint"] != fingerprint:
                                raise ReservationConflict("operation_key reused with different content/arguments")
                            if existing["object"]["state"] == "published":
                                return existing["object"]
                            raise ObjectStateError(f"operation {operation_key} is in progress")
                    raise ObjectStateError(f"operation {operation_key} is in progress")
                if "encryption_attempts.enc_id" not in message:
                    raise
                if operation_key is not None:
                    existing = self.get_operation(operation_key)
                    if existing is not None:
                        if existing["intent"]["fingerprint"] != fingerprint:
                            raise ReservationConflict("operation_key reused with different content/arguments")
                        if existing["object"]["state"] == "published":
                            return existing["object"]
                        raise ObjectStateError(f"operation {operation_key} is in progress")
                continue
        if chosen_enc is None:
            raise EncIdConflict("could not allocate a unique enc_id")
        enc_id = chosen_enc
        reservation = self.get_operation(operation_key or object_id)["intent"]["reservation_id"]
        final_path = self._final_path(object_id)
        temp_path = self._temp_path(object_id)
        try:
            sha = self._write_ciphertext(
                source, temp_path, expected_size=plaintext_size, scope=SCOPE_HUMAN_FINAL,
                binding_id=binding_id, key_id=key_id, master_key=master_key, enc_id=enc_id,
            )
            if plaintext_sha256 is not None and sha != plaintext_sha256:
                raise StorageError("declared plaintext SHA-256 does not match the uploaded stream")
            self.quota.mark_allocated(reservation, charge_bytes, request_id=request_id)
            recheck = self.coordinator.recheck()
            if not recheck.allowed:
                raise PhysicalSpaceError(f"post-write admission failed: {recheck.reason}")
            self._rename_into_place(temp_path, final_path)
            self._verify_object_file(
                final_path, cipher_bytes=cipher_bytes, binding_id=binding_id,
                plaintext_size=plaintext_size, enc_id=enc_id, key_id=key_id, expected_sha=sha,
            )
        except BaseException as exc:
            self._fail_after_write(object_id, reservation, request_id, exc)
            raise
        try:
            self._publish(object_id, reservation, request_id, sha)
        except BaseException:
            self._mark_recovery_pending(object_id, reservation, request_id, "publish_failed")
            raise
        post = self.coordinator.recheck()
        if not post.allowed:
            self._event_raw(request_id, "object.low_space_after_publish", object_id=object_id,
                            state_to="published", result="warning", error_code="low_space")
        self._attempt_state(enc_id, "completed")
        return self.object(object_id) or {}

    def _begin_write(self, **kwargs) -> None:
        object_id = kwargs["object_id"]

        def job(conn):
            conn.execute(
                "INSERT INTO encryption_attempts (enc_id, scope, key_id, object_id, state, created_at_ms) "
                "VALUES (?,?,?,?, 'started', ?)",
                (kwargs["enc_id"], SCOPE_HUMAN_FINAL, kwargs["key_id"], object_id, now_ms()),
            )
            reservation = reserve_in_conn(
                conn, scope="files", size=kwargs["charge_bytes"], owner_type="human_object",
                owner_id=object_id, operation_key=f"reserve:{kwargs['operation_key']}",
                request_id=kwargs["request_id"],
            )
            conn.execute(
                "INSERT INTO storage_objects (id, scope, binding_id, enc_id, key_id, plaintext_size, "
                "cipher_bytes, charge_bytes, sha256, state, final_path, created_at_ms) "
                "VALUES (?, 'files', ?, ?, ?, ?, ?, ?, NULL, 'writing', ?, ?)",
                (object_id, kwargs["binding_id"], kwargs["enc_id"], kwargs["key_id"],
                 kwargs["plaintext_size"], kwargs["cipher_bytes"], kwargs["charge_bytes"],
                 str(self._final_path(object_id)), now_ms()),
            )
            conn.execute(
                "INSERT INTO storage_intents (id, object_id, kind, state, reservation_id, temp_path, final_path, "
                "error_code, created_at_ms, updated_at_ms, operation_key, fingerprint) "
                "VALUES (?,?, 'write', 'writing', ?, ?, ?, NULL, ?, ?, ?, ?)",
                (uuid.uuid5(uuid.NAMESPACE_URL, f"intent:{kwargs['operation_key']}").hex,
                 object_id, reservation["id"], str(self._temp_path(object_id)),
                 str(self._final_path(object_id)), now_ms(), now_ms(),
                 kwargs["operation_key"], kwargs["fingerprint"]),
            )
            self._event(conn, kwargs["request_id"], "object.write_intent", object_id=object_id,
                        reservation_id=reservation["id"], state_to="writing", bytes=kwargs["charge_bytes"])

        self.db.transaction(job)

    def _write_ciphertext(self, source, temp_path, *, expected_size, scope, binding_id,
                          key_id, master_key, enc_id) -> str:
        charge = alloc_bytes(penc2.ciphertext_size(expected_size))
        coordinator = self.coordinator

        class _ProgressSink:
            def __init__(self, handle):
                self.handle = handle
                self.written = 0

            def write(self, data):
                count = self.handle.write(data)
                if count is None:
                    count = len(data)
                self.written += count
                decision = coordinator.recheck(progress=min(self.written, charge))
                if not decision.allowed:
                    raise PhysicalSpaceError(f"mid-write admission failed: {decision.reason}")
                return count

            def tell(self):
                return self.handle.tell()

            def flush(self):
                return self.handle.flush()

        reader = _HashingReader(source)
        handle = self.fs.open_write(temp_path)
        sink = _ProgressSink(handle)
        try:
            penc2.encrypt_stream(
                reader, sink, expected_size=expected_size, scope=scope, binding_id=binding_id,
                key_id=key_id, master_key=master_key, enc_id=enc_id,
            )
            self.fs.fsync_file(handle)
        finally:
            handle.close()
        written = self.fs.size(temp_path)
        expected = penc2.ciphertext_size(expected_size)
        if written != expected:
            raise StorageError(f"ciphertext length {written} != {expected}")
        return reader.sha.hexdigest()

    def _rename_into_place(self, temp_path: Path, final_path: Path) -> None:
        final_path.parent.mkdir(parents=True, exist_ok=True)
        self.fs.rename_no_overwrite(temp_path, final_path)
        self.fs.fsync_dir(final_path.parent)

    def _verify_object_file(self, path: Path, *, cipher_bytes: int, binding_id: bytes,
                            plaintext_size: int, enc_id: bytes, key_id: int,
                            expected_sha: str | None) -> str:
        digest = hashlib.sha256()

        class _Sink:
            def write(self, data: bytes) -> None:
                digest.update(data)

        with self.fs.open_read(path) as handle:
            result = penc2.decrypt_stream(
                handle, _Sink(), key_for=self.keys.resolver(),
                expected_scope=SCOPE_HUMAN_FINAL, expected_binding_id=binding_id,
                expected_total_bytes=cipher_bytes,
            )
        if (result.plaintext_size, result.enc_id, result.key_id, result.binding_id) != (
            plaintext_size, enc_id, key_id, binding_id
        ):
            raise StorageError("persisted ciphertext metadata does not match the intended object")
        actual = digest.hexdigest()
        if expected_sha is not None and actual != expected_sha:
            raise StorageError("readback plaintext SHA-256 mismatch")
        return actual

    def _fail_after_write(self, object_id: str, reservation_id: str, request_id: str, exc: BaseException) -> None:
        final_path = self._final_path(object_id)
        temp_path = self._temp_path(object_id)
        obj = self.object(object_id)
        charge = int(obj["charge_bytes"]) if obj else 0
        cipher = int(obj["cipher_bytes"]) if obj else 0
        if final_path.exists():
            self._quarantine(final_path, object_id, reservation_id, request_id,
                             "verification_failed", type(exc).__name__)
            return
        if temp_path.exists():
            try:
                self.fs.unlink(temp_path)
            except OSError:
                self._quarantine(temp_path, object_id, reservation_id, request_id,
                                 "cleanup_failed", "unlink_failed")
                return
            self._cancel_reservation(reservation_id, object_id, request_id, "write_failed_cleaned")
            return
        self._cancel_reservation(reservation_id, object_id, request_id, "write_not_started")

    def _cancel_reservation(self, reservation_id: str, object_id: str, request_id: str, reason: str) -> None:
        def job(conn):
            try:
                cancel_in_conn(conn, reservation_id, request_id=request_id, reason=reason)
            except StorageError:
                pass
            conn.execute("UPDATE storage_objects SET state = 'failed' WHERE id = ? AND state IN ('writing','durable')",
                         (object_id,))
            conn.execute("UPDATE storage_intents SET state = 'failed', error_code = ?, updated_at_ms = ? "
                         "WHERE object_id = ? AND state IN ('writing','durable','recovery_pending')",
                         (reason, now_ms(), object_id))
            self._event(conn, request_id, "object.write_failed", object_id=object_id,
                        reservation_id=reservation_id, state_to="failed", result="error", error_code=reason)

        self.db.transaction(job)

    def _mark_recovery_pending(self, object_id: str, reservation_id: str, request_id: str, reason: str) -> None:
        def job(conn):
            conn.execute("UPDATE storage_objects SET state = 'durable' WHERE id = ? AND state IN ('writing','durable')",
                         (object_id,))
            conn.execute("UPDATE storage_intents SET state = 'recovery_pending', updated_at_ms = ? "
                         "WHERE object_id = ? AND state IN ('writing','durable','recovery_pending')",
                         (now_ms(), object_id))
            self._event(conn, request_id, f"object.recovery_pending:{reason}", object_id=object_id,
                        reservation_id=reservation_id, state_to="recovery_pending")

        self.db.transaction(job)

    def _publish(self, object_id: str, reservation_id: str, request_id: str, sha256_hex: str) -> None:
        def job(conn):
            obj = conn.execute("SELECT * FROM storage_objects WHERE id = ?", (object_id,)).fetchone()
            if obj is None:
                raise ObjectNotFound(object_id)
            if obj["state"] == "published":
                return
            if obj["state"] not in ("writing", "durable"):
                raise ObjectStateError(f"cannot publish from {obj['state']}")
            consume_in_conn(conn, reservation_id, obj["charge_bytes"], request_id=request_id)
            conn.execute(
                "UPDATE storage_objects SET state = 'published', published_at_ms = ?, sha256 = ? "
                "WHERE id = ? AND state IN ('writing','durable')",
                (now_ms(), sha256_hex, object_id),
            )
            conn.execute("UPDATE storage_intents SET state = 'published', updated_at_ms = ? "
                         "WHERE object_id = ? AND state IN ('writing','durable','recovery_pending','failed')",
                         (now_ms(), object_id))
            self._event(conn, request_id, "object.published", object_id=object_id,
                        reservation_id=reservation_id, state_from="durable", state_to="published",
                        bytes=obj["charge_bytes"])

        self.db.transaction(job)

    def _attempt_state(self, enc_id: bytes, state: str) -> None:
        self.db.execute(
            "UPDATE encryption_attempts SET state = ?, completed_at_ms = ? WHERE enc_id = ?",
            (state, now_ms(), enc_id),
        )

    # -- quarantine moves ---------------------------------------------
    def _quarantine(self, source: Path, object_id: str, reservation_id: str | None,
                    request_id: str, reason: str, error_code: str) -> None:
        try:
            size = self.fs.size(source)
        except OSError:
            size = 0
        move_id = uuid.uuid4().hex
        target = self.quarantine_dir / f"{source.name}.{move_id[:8]}"
        self.db.transaction(
            lambda conn: (
                conn.execute(
                    "INSERT INTO quarantine_moves (id, object_id, source_path, target_path, reservation_id, "
                    "bytes, state, error_code, created_at_ms, updated_at_ms) "
                    "VALUES (?,?,?,?,?,?, 'pending', ?, ?, ?)",
                    (move_id, object_id, str(source), str(target), reservation_id, size,
                     error_code, now_ms(), now_ms()),
                ),
                self._event(conn, request_id, f"quarantine.begin:{reason}", object_id=object_id,
                            reservation_id=reservation_id, state_to="pending", bytes=size,
                            result="error", error_code=error_code),
            )
        )
        self._run_quarantine_move(move_id, request_id)

    def _run_quarantine_move(self, move_id: str, request_id: str = "req-recover") -> None:
        move = _row(self.db.query_one("SELECT * FROM quarantine_moves WHERE id = ?", (move_id,)))
        if move is None or move["state"] in ("finalized", "failed"):
            return
        source = Path(move["source_path"])
        target = Path(move["target_path"])
        if not target.exists() and source.exists():
            try:
                target.parent.mkdir(parents=True, exist_ok=True)
                self.fs.rename_no_overwrite(source, target)
            except OSError:
                self.db.transaction(lambda conn: conn.execute(
                    "UPDATE quarantine_moves SET state='pending', error_code='move_failed', updated_at_ms=? WHERE id=?",
                    (now_ms(), move_id),
                ))
                return
        if not target.exists():
            self.db.transaction(lambda conn: conn.execute(
                "UPDATE quarantine_moves SET state='failed', error_code='missing', updated_at_ms=? WHERE id=?",
                (now_ms(), move_id),
            ))
            return
        actual = 0
        try:
            actual = self.fs.size(target)
        except OSError:
            actual = int(move["bytes"])

        def finalize(conn):
            conn.execute("UPDATE quarantine_moves SET state='finalized', bytes=?, updated_at_ms=? WHERE id=?",
                         (actual, now_ms(), move_id))
            obj_id = move["object_id"]
            existing = conn.execute("SELECT state FROM storage_objects WHERE id = ?", (obj_id,)).fetchone()
            if existing is not None:
                conn.execute("UPDATE storage_objects SET state='quarantine' WHERE id = ?", (obj_id,))
                conn.execute("UPDATE storage_intents SET state='failed', error_code='quarantined', updated_at_ms=? "
                             "WHERE object_id = ? AND state IN ('writing','durable','recovery_pending','failed')",
                             (now_ms(), obj_id))
            conn.execute(
                "INSERT INTO storage_debts (id, object_id, kind, bytes, created_at_ms, reservation_id, path) "
                "VALUES (?,?, 'orphan', ?, ?, ?, ?)",
                (uuid.uuid4().hex, obj_id, actual, now_ms(), move["reservation_id"], str(target)),
            )
            self._event(conn, request_id, "quarantine.finalized", object_id=obj_id,
                        reservation_id=move["reservation_id"], state_to="finalized", bytes=actual,
                        result="error", error_code=move["error_code"])

        self.db.transaction(finalize)

    def _pending_quarantine_moves(self, request_id: str) -> list[str]:
        moves = [dict(row) for row in self.db.query_all(
            "SELECT id FROM quarantine_moves WHERE state IN ('pending','moved') ORDER BY created_at_ms"
        )]
        for move in moves:
            self._run_quarantine_move(move["id"], request_id)
        return [move["id"] for move in moves]

    def cleanup_quarantine(self, *, allow_unknown: bool = False, request_id: str = "req-clean") -> dict[str, Any]:
        self._ensure_writable()
        debts = [dict(row) for row in self.db.query_all(
            "SELECT * FROM storage_debts WHERE resolved_at_ms IS NULL AND path IS NOT NULL AND kind = 'orphan'"
        )]
        removed: list[str] = []
        retained: list[str] = []
        quarantine = self.quarantine_dir.resolve()
        for debt in debts:
            path = Path(debt["path"])
            try:
                inside = quarantine in path.resolve().parents
            except OSError:
                inside = False
            if not inside:
                retained.append(debt["id"])
                continue
            move = self.db.query_one(
                "SELECT state FROM quarantine_moves WHERE target_path = ? ORDER BY created_at_ms DESC",
                (debt["path"],),
            )
            if move is None or move["state"] != "finalized":
                retained.append(debt["id"])
                continue
            object_id = debt["object_id"]
            if object_id.startswith("orphan:"):
                if not allow_unknown:
                    retained.append(debt["id"])
                    continue
            else:
                obj = self.object(object_id)
                if obj is None or obj["state"] != "quarantine":
                    retained.append(debt["id"])
                    continue
                try:
                    self.keys.load(int(obj["key_id"]))
                except KeyStoreError:
                    retained.append(debt["id"])
                    continue
                refs = self._references(object_id, strict=True)
                if refs is None or refs > 0:
                    retained.append(debt["id"])
                    continue
                active = self.db.query_one(
                    "SELECT COUNT(*) AS c FROM leases WHERE object_id = ? AND state='active'", (object_id,)
                )["c"]
                if active:
                    retained.append(debt["id"])
                    continue
            try:
                if path.exists():
                    self.fs.unlink(path)
            except OSError:
                retained.append(debt["id"])
                continue

            def finish(conn, debt=debt):
                conn.execute("UPDATE storage_debts SET resolved_at_ms=? WHERE id=?", (now_ms(), debt["id"]))
                if debt.get("reservation_id"):
                    try:
                        cancel_in_conn(conn, debt["reservation_id"], request_id=request_id,
                                       reason="quarantine_cleaned")
                    except StorageError:
                        pass
                self._event(conn, request_id, "quarantine.cleaned", object_id=debt["object_id"],
                            reservation_id=debt.get("reservation_id"), result="ok")

            self.db.transaction(finish)
            removed.append(debt["id"])
        return {"removed": removed, "retained": retained}

    # -- read / leases -------------------------------------------------
    def acquire_lease(self, object_id: str, *, request_id: str = "req-local") -> dict[str, Any]:
        lease_id = uuid.uuid4().hex

        def job(conn):
            obj = conn.execute("SELECT * FROM storage_objects WHERE id = ?", (object_id,)).fetchone()
            if obj is None:
                raise ObjectNotFound(object_id)
            if obj["state"] != "published":
                raise ObjectStateError(f"object is {obj['state']}, not readable")
            conn.execute(
                "INSERT INTO leases (id, object_id, state, created_at_ms, owner_instance, owner_pid) "
                "VALUES (?,?, 'active', ?, ?, ?)",
                (lease_id, object_id, now_ms(), self.instance_id, self.owner_pid),
            )
            self._event(conn, request_id, "lease.acquire", object_id=object_id, state_to="active")
            return _row(obj)

        return {"lease_id": lease_id, "object": self.db.transaction(job)}

    def release_lease(self, lease_id: str, *, request_id: str = "req-local") -> None:
        def job(conn):
            conn.execute("UPDATE leases SET state = 'released', released_at_ms = ? WHERE id = ? AND state = 'active'",
                         (now_ms(), lease_id))
            self._event(conn, request_id, "lease.release", state_to="released")

        self.db.transaction(job)

    def stream_object(self, object_id: str, sink, *, request_id: str = "req-local") -> dict[str, Any]:
        lease = self.acquire_lease(object_id, request_id=request_id)
        try:
            return self.stream_lease_range(lease["lease_id"], sink, 0,
                                           int(lease["object"]["plaintext_size"]), request_id=request_id)
        finally:
            self.release_lease(lease["lease_id"], request_id=request_id)

    def stream_object_range(self, object_id: str, sink, start: int, length: int,
                            *, request_id: str = "req-local") -> dict[str, Any]:
        lease = self.acquire_lease(object_id, request_id=request_id)
        try:
            return self.stream_lease_range(lease["lease_id"], sink, start, length, request_id=request_id)
        finally:
            self.release_lease(lease["lease_id"], request_id=request_id)

    def stream_lease_range(self, lease_id: str, sink, start: int, length: int,
                           *, request_id: str = "req-local") -> dict[str, Any]:
        """Read a byte range under an existing lease, authenticating covered blocks."""
        lease = self.db.query_one("SELECT * FROM leases WHERE id = ?", (lease_id,))
        if lease is None or lease["state"] != "active":
            raise ObjectStateError("lease is not active")
        obj = self.object(lease["object_id"])
        if obj is None or obj["state"] not in ("published", "tombstoned", "reclaim_pending"):
            raise ObjectStateError("object is no longer readable")
        if start < 0 or length < 0 or start + length > int(obj["plaintext_size"]):
            raise StorageError("range outside object")
        digest = hashlib.sha256()
        full = start == 0 and length == int(obj["plaintext_size"])

        class _Sink:
            def write(self, data: bytes) -> int:
                _write_all(sink, data)
                if full:
                    digest.update(data)
                return len(data)

        with self.fs.open_read(Path(obj["final_path"])) as handle:
            penc2.decrypt_range_stream(
                handle, _Sink(), key_for=self.keys.resolver(),
                expected_scope=SCOPE_HUMAN_FINAL, expected_binding_id=obj["binding_id"],
                expected_total_bytes=obj["cipher_bytes"], start=start, length=length,
            )
        if full and obj["sha256"] and digest.hexdigest() != obj["sha256"]:
            raise StorageError("plaintext SHA-256 mismatch")
        return {"object": obj, "start": start, "length": length}

    def prepare_output(
        self,
        source: BinaryIO,
        plaintext_size: int,
        *,
        binding_id: bytes,
        reservation_id: str,
        sha256_declared: str | None,
        operation_key: str,
        request_id: str = "req-local",
        key_id: int | None = None,
    ) -> dict[str, Any]:
        """Write a final ciphertext using a child reservation, but do not publish.

        The object stays ``durable`` with a cancelled intent so the generic
        DEV-02 recovery never publishes it without the business CAS/authorization
        transaction.
        """
        reservation = self.quota.get(reservation_id)
        if reservation is None or reservation["state"] != "reserved":
            raise StorageError("output reservation is not reserved")
        if reservation["scope"] != "files" or reservation["owner_type"] != "output":
            raise StorageError("output reservation has wrong ownership")
        key_id = self.keys.active_key_id() if key_id is None else key_id
        master = self.keys.load(key_id)
        object_id = uuid.uuid5(uuid.NAMESPACE_URL, f"pcloud-output:{operation_key}").hex
        cipher_bytes = penc2.ciphertext_size(plaintext_size)
        charge = alloc_bytes(cipher_bytes)
        if int(reservation["bytes"]) < charge:
            raise StorageError("output reservation is smaller than the output charge")
        enc_id = os.urandom(16)
        final_path = self._final_path(object_id)
        temp_path = self._temp_path(object_id)

        def register(conn):
            conn.execute(
                "INSERT INTO encryption_attempts (enc_id, scope, key_id, object_id, state, created_at_ms) "
                "VALUES (?,?,?,?, 'started', ?)",
                (enc_id, SCOPE_HUMAN_FINAL, key_id, object_id, now_ms()),
            )
            conn.execute(
                "INSERT INTO storage_objects (id, scope, binding_id, enc_id, key_id, plaintext_size, "
                "cipher_bytes, charge_bytes, sha256, state, final_path, created_at_ms) "
                "VALUES (?, 'files', ?, ?, ?, ?, ?, ?, NULL, 'writing', ?, ?)",
                (object_id, binding_id, enc_id, key_id, plaintext_size, cipher_bytes, charge,
                 str(final_path), now_ms()),
            )
            conn.execute(
                "INSERT INTO storage_intents (id, object_id, kind, state, reservation_id, temp_path, final_path, "
                "error_code, created_at_ms, updated_at_ms) "
                "VALUES (?,?, 'write', 'cancelled', ?, ?, ?, 'business_prepared', ?, ?)",
                (uuid.uuid5(uuid.NAMESPACE_URL, f"prepare:{operation_key}").hex, object_id,
                 reservation_id, str(temp_path), str(final_path), now_ms(), now_ms()),
            )
            self._event(conn, request_id, "object.business_prepare", object_id=object_id,
                        reservation_id=reservation_id, state_to="writing", bytes=charge)

        self.db.transaction(register)
        try:
            sha = self._write_ciphertext(
                source, temp_path, expected_size=plaintext_size, scope=SCOPE_HUMAN_FINAL,
                binding_id=binding_id, key_id=key_id, master_key=master, enc_id=enc_id,
            )
            if sha256_declared is not None and sha != sha256_declared:
                raise StorageError("declared SHA-256 does not match the uploaded content")
            self.quota.mark_allocated(reservation_id, charge, request_id=request_id)
            self._rename_into_place(temp_path, final_path)
            self._verify_object_file(
                final_path, cipher_bytes=cipher_bytes, binding_id=binding_id,
                plaintext_size=plaintext_size, enc_id=enc_id, key_id=key_id, expected_sha=sha,
            )
        except BaseException:
            for path in (temp_path, final_path):
                try:
                    if path.exists():
                        self.fs.unlink(path)
                except OSError:
                    pass
            self.db.transaction(lambda conn: (
                conn.execute("UPDATE storage_objects SET state='failed' WHERE id = ?", (object_id,)),
                cancel_child_to_parent_in_conn(conn, reservation_id, request_id=request_id,
                                               reason="prepare_failed"),
            ))
            raise
        self.db.execute("UPDATE storage_objects SET state='durable', sha256=? WHERE id=?",
                        (sha, object_id))
        self._attempt_state(enc_id, "completed")
        return self.object(object_id) or {}

    def publish_prepared_in_conn(self, conn, object_id: str, reservation_id: str,
                                 sha256_hex: str, *, request_id: str = "req-publish") -> None:
        obj = conn.execute("SELECT * FROM storage_objects WHERE id = ?", (object_id,)).fetchone()
        if obj is None:
            raise ObjectNotFound(object_id)
        if obj["state"] == "published":
            return
        if obj["state"] != "durable":
            raise ObjectStateError(f"prepared object is {obj['state']}")
        consume_in_conn(conn, reservation_id, obj["charge_bytes"], request_id=request_id)
        conn.execute(
            "UPDATE storage_objects SET state='published', published_at_ms=?, sha256=? "
            "WHERE id=? AND state='durable'",
            (now_ms(), sha256_hex, object_id),
        )
        conn.execute("UPDATE storage_intents SET state='published', updated_at_ms=? WHERE object_id=?",
                     (now_ms(), object_id))
        self._event(conn, request_id, "object.business_published", object_id=object_id,
                    reservation_id=reservation_id, state_to="published", bytes=obj["charge_bytes"])

    def mark_tombstoned_in_conn(self, conn, object_id: str, *, request_id: str = "req-delete") -> None:
        cur = conn.execute(
            "UPDATE storage_objects SET state='tombstoned', tombstoned_at_ms=? "
            "WHERE id=? AND state='published'",
            (now_ms(), object_id),
        )
        if cur.rowcount:
            self._event(conn, request_id, "object.business_tombstoned", object_id=object_id,
                        state_to="tombstoned")

    def discard_prepared(self, object_id: str, reservation_id: str,
                         *, request_id: str = "req-discard") -> None:
        obj = self.object(object_id)
        if obj is None:
            return
        paths: list[Path] = []
        if obj["final_path"]:
            paths.append(Path(obj["final_path"]))
        for row in self.db.query_all(
            "SELECT temp_path FROM storage_intents WHERE object_id = ? AND temp_path IS NOT NULL",
            (object_id,),
        ):
            paths.append(Path(row["temp_path"]))
        failed = False
        seen: set[str] = set()
        for path in paths:
            key = str(path)
            if key in seen:
                continue
            seen.add(key)
            try:
                if path.exists():
                    self.fs.unlink(path)
            except OSError:
                failed = True
                self.db.execute(
                    "INSERT INTO storage_debts (id, object_id, kind, bytes, created_at_ms, reservation_id, path) "
                    "VALUES (?,?, 'unlink_failed', ?, ?, ?, ?)",
                    (uuid.uuid4().hex, object_id, obj["charge_bytes"], now_ms(), reservation_id, str(path)),
                )
        if failed:
            return

        def finish(conn):
            try:
                cancel_child_to_parent_in_conn(conn, reservation_id, request_id=request_id,
                                               reason="discard_output")
            except StorageError:
                pass
            conn.execute("UPDATE storage_objects SET state='failed' WHERE id=? AND state != 'published'",
                         (object_id,))
            self._event(conn, request_id, "object.business_discarded", object_id=object_id,
                        reservation_id=reservation_id, result="ok")

        self.db.transaction(finish)

    def read_plaintext(self, object_id: str, *, request_id: str = "req-local") -> dict[str, Any]:
        obj = self.object(object_id)
        if obj is None:
            raise ObjectNotFound(object_id)
        if obj["plaintext_size"] > SMALL_READ_LIMIT:
            raise StorageError("object too large for the bytes convenience API; use stream_object")
        import io

        sink = io.BytesIO()
        meta = self.stream_object(object_id, sink, request_id=request_id)
        return {"object": meta["object"], "plaintext": sink.getvalue(), "sha256_verified": True}

    # -- delete / reclaim ---------------------------------------------
    def tombstone(self, object_id: str, *, request_id: str = "req-local") -> dict[str, Any]:
        self._ensure_writable()

        def job(conn):
            obj = conn.execute("SELECT * FROM storage_objects WHERE id = ?", (object_id,)).fetchone()
            if obj is None:
                raise ObjectNotFound(object_id)
            if obj["state"] == "tombstoned":
                return _row(obj)
            if obj["state"] != "published":
                raise ObjectStateError(f"cannot tombstone from {obj['state']}")
            conn.execute("UPDATE storage_objects SET state = 'tombstoned', tombstoned_at_ms = ? WHERE id = ?",
                         (now_ms(), object_id))
            self._event(conn, request_id, "object.tombstoned", object_id=object_id,
                        state_from="published", state_to="tombstoned")
            return dict(obj, state="tombstoned")

        return self.db.transaction(job)

    def reclaim(self, object_id: str, *, request_id: str = "req-local") -> dict[str, Any]:
        self._ensure_writable()
        obj = self.object(object_id)
        if obj is None:
            raise ObjectNotFound(object_id)
        if obj["state"] == "reclaimed":
            return obj
        active = self.db.query_one(
            "SELECT COUNT(*) AS c FROM leases WHERE object_id = ? AND state = 'active'", (object_id,)
        )["c"]
        if active:
            raise LeaseError("object still has active leases")
        refs = self._references(object_id, strict=True)
        if refs is None:
            raise ReclaimError("reference check unavailable; refusing to reclaim")
        if refs > 0:
            raise ReclaimError(f"object has {refs} external references")
        if obj["state"] not in ("tombstoned", "reclaim_pending"):
            raise ObjectStateError(f"cannot reclaim from {obj['state']}")
        final_path = Path(obj["final_path"])
        self.db.transaction(lambda conn: conn.execute(
            "UPDATE storage_objects SET state='reclaim_pending' WHERE id=?", (object_id,)
        ))
        try:
            if final_path.exists():
                self.fs.unlink(final_path)
        except OSError as exc:
            def debt(conn):
                conn.execute(
                    "INSERT INTO storage_debts (id, object_id, kind, bytes, created_at_ms, reservation_id, path) "
                    "VALUES (?,?, 'unlink_failed', ?, ?, NULL, ?)",
                    (uuid.uuid4().hex, object_id, obj["charge_bytes"], now_ms(), str(final_path)),
                )
                conn.execute("UPDATE storage_objects SET state='tombstoned' WHERE id=?", (object_id,))
                self._event(conn, request_id, "object.reclaim_failed", object_id=object_id,
                            state_to="tombstoned", result="error", error_code="unlink_failed")
            self.db.transaction(debt)
            raise ReclaimError(f"unlink failed: {exc}") from exc

        def finish(conn):
            release_used_in_conn(conn, scope="files", size=obj["charge_bytes"],
                                 ref_key=f"reclaim:{object_id}", request_id=request_id)
            conn.execute("UPDATE storage_objects SET state='reclaimed', reclaimed_at_ms=? WHERE id=?",
                         (now_ms(), object_id))
            conn.execute("UPDATE storage_debts SET resolved_at_ms=? WHERE object_id=? AND resolved_at_ms IS NULL",
                         (now_ms(), object_id))
            self._event(conn, request_id, "object.reclaimed", object_id=object_id,
                        state_from="reclaim_pending", state_to="reclaimed", bytes=obj["charge_bytes"])

        self.db.transaction(finish)
        return self.object(object_id) or {}

    def gc(self, *, request_id: str = "req-local") -> dict[str, Any]:
        self._ensure_writable()
        reclaimed, failed = [], []
        for obj in self.list_objects("tombstoned") + self.list_objects("reclaim_pending"):
            try:
                self.reclaim(obj["id"], request_id=request_id)
                reclaimed.append(obj["id"])
            except (LeaseError, ObjectStateError, ReclaimError):
                continue
        cleaned = self.cleanup_quarantine(request_id=request_id)
        debts = [dict(row) for row in self.db.query_all(
            "SELECT id, object_id, kind, bytes, path, resolved_at_ms FROM storage_debts WHERE resolved_at_ms IS NULL"
        )]
        return {"reclaimed": reclaimed, "failed": failed, "cleanup": cleaned, "debts": debts}

    # -- re-encryption state machine -----------------------------------
    def reencrypt_object(self, object_id: str, *, request_id: str = "req-reencrypt",
                         new_key_id: int | None = None, operation_key: str | None = None) -> dict[str, Any]:
        self._ensure_writable()
        obj = self.object(object_id)
        if obj is None:
            raise ObjectNotFound(object_id)
        if obj["state"] != "published":
            raise ObjectStateError("only published objects can be re-encrypted")
        if obj["plaintext_size"] > SMALL_READ_LIMIT:
            raise StorageError("re-encrypt primitive is limited to small objects")
        active = self.db.query_one(
            "SELECT COUNT(*) AS c FROM leases WHERE object_id = ? AND state='active'", (object_id,)
        )["c"]
        if active:
            raise LeaseError("active readers must finish before rotation")

        operation_key = operation_key or f"reenc:{object_id}:{uuid.uuid4().hex}"
        existing = _row(self.db.query_one("SELECT * FROM storage_reencryptions WHERE operation_key = ?", (operation_key,)))
        if existing is not None:
            if existing["state"] == "cleaned" and bytes(existing["new_enc_id"]) == bytes(obj["enc_id"]):
                return obj
            raise ObjectStateError(f"re-encryption is in state {existing['state']}; run recover")

        plaintext = self.read_plaintext(object_id, request_id=request_id)["plaintext"]
        new_key_id = self.keys.active_key_id() if new_key_id is None else new_key_id
        master = self.keys.load(new_key_id)
        charge = obj["charge_bytes"]
        chosen = None
        for _ in range(8):
            enc_id = os.urandom(16)
            new_final = self.objects_dir / object_id[:2] / f"{object_id}.{enc_id.hex()}.penc"
            temp_path = self.staging_dir / f"{object_id}.{enc_id.hex()}.reenc.tmp"
            intent_id = uuid.uuid4().hex

            def register(conn, enc_id=enc_id, new_final=new_final, temp_path=temp_path, intent_id=intent_id):
                conn.execute(
                    "INSERT INTO encryption_attempts (enc_id, scope, key_id, object_id, state, created_at_ms) "
                    "VALUES (?,?,?,?, 'started', ?)",
                    (enc_id, SCOPE_HUMAN_FINAL, new_key_id, object_id, now_ms()),
                )
                reservation = reserve_in_conn(
                    conn, scope="files", size=charge, owner_type="reencrypt", owner_id=object_id,
                    operation_key=f"reenc:{object_id}:{enc_id.hex()}", request_id=request_id,
                )
                conn.execute(
                    "INSERT INTO storage_reencryptions (id, object_id, operation_key, old_enc_id, new_enc_id, "
                    "old_key_id, new_key_id, old_path, new_path, temp_path, reservation_id, charge_bytes, "
                    "state, created_at_ms, updated_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'reserved', ?, ?)",
                    (intent_id, object_id, operation_key, bytes(obj["enc_id"]), enc_id,
                     int(obj["key_id"]), new_key_id, obj["final_path"], str(new_final), str(temp_path),
                     reservation["id"], charge, now_ms(), now_ms()),
                )
                self._event(conn, request_id, "object.reencrypt_intent", object_id=object_id,
                            reservation_id=reservation["id"], state_to="reserved", bytes=charge)
                return reservation

            try:
                reservation = self.coordinator.admit(charge, lambda: self.db.transaction(register))
                chosen = (enc_id, new_final, temp_path, reservation)
                break
            except sqlite3.IntegrityError as exc:
                if "encryption_attempts.enc_id" not in str(exc) and "new_enc_id" not in str(exc):
                    raise
                existing = self.db.query_one(
                    "SELECT state FROM storage_reencryptions WHERE operation_key = ?", (operation_key,)
                )
                if existing is not None:
                    raise ObjectStateError(f"re-encryption is in state {existing['state']}; run recover")
                continue
        if chosen is None:
            raise EncIdConflict("could not allocate a unique re-encryption identity")
        enc_id, new_final, temp_path, reservation = chosen
        self._fault("reenc_registered", object_id=object_id)
        try:
            self._write_ciphertext(
                __import__("io").BytesIO(plaintext), temp_path, expected_size=obj["plaintext_size"],
                scope=SCOPE_HUMAN_FINAL, binding_id=obj["binding_id"], key_id=new_key_id,
                master_key=master, enc_id=enc_id,
            )
            self._fault("reenc_temp_written", object_id=object_id)
            self.quota.mark_allocated(reservation["id"], charge, request_id=request_id)
            recheck = self.coordinator.recheck()
            if not recheck.allowed:
                raise PhysicalSpaceError(f"post-write admission failed: {recheck.reason}")
            new_final.parent.mkdir(parents=True, exist_ok=True)
            self.fs.rename_no_overwrite(temp_path, new_final)
            self.fs.fsync_dir(new_final.parent)
            self._verify_object_file(
                new_final, cipher_bytes=obj["cipher_bytes"], binding_id=obj["binding_id"],
                plaintext_size=obj["plaintext_size"], enc_id=enc_id, key_id=new_key_id,
                expected_sha=obj["sha256"],
            )
        except BaseException:
            self._abort_reencrypt(intent_id, reservation["id"], request_id)
            raise
        self.db.transaction(lambda conn: conn.execute(
            "UPDATE storage_reencryptions SET state='written', updated_at_ms=? WHERE id=?", (now_ms(), intent_id)
        ))
        self._fault("reenc_before_switch", object_id=object_id)
        self._switch_reencrypt(intent_id, request_id)
        return self.object(object_id) or {}

    def _switch_reencrypt(self, intent_id: str, request_id: str) -> None:
        intent = _row(self.db.query_one("SELECT * FROM storage_reencryptions WHERE id = ?", (intent_id,)))
        if intent is None or intent["state"] not in ("written", "reserved"):
            return
        object_id = intent["object_id"]

        def job(conn):
            obj = conn.execute("SELECT * FROM storage_objects WHERE id = ?", (object_id,)).fetchone()
            if obj is None or obj["state"] != "published":
                raise ObjectStateError("object not published at switch time")
            if bytes(obj["enc_id"]) != bytes(intent["old_enc_id"]) or obj["final_path"] != intent["old_path"]:
                raise ObjectStateError("object changed during re-encryption")
            active = conn.execute(
                "SELECT COUNT(*) AS c FROM leases WHERE object_id = ? AND state='active'", (object_id,)
            ).fetchone()["c"]
            if active:
                raise LeaseError("active readers prevent switch")
            consume_in_conn(conn, intent["reservation_id"], intent["charge_bytes"], request_id=request_id)
            cur = conn.execute(
                "UPDATE storage_objects SET enc_id=?, key_id=?, final_path=?, cipher_bytes=?, charge_bytes=? "
                "WHERE id=? AND state='published' AND enc_id=? AND final_path=?",
                (intent["new_enc_id"], intent["new_key_id"], intent["new_path"],
                 obj["cipher_bytes"], intent["charge_bytes"], object_id,
                 intent["old_enc_id"], intent["old_path"]),
            )
            if cur.rowcount != 1:
                raise ObjectStateError("conditional switch failed")
            conn.execute("UPDATE storage_reencryptions SET state='switched', updated_at_ms=? WHERE id=?",
                         (now_ms(), intent_id))
            conn.execute("UPDATE storage_debts SET resolved_at_ms=? WHERE object_id=? AND path=? AND resolved_at_ms IS NULL",
                         (now_ms(), object_id, intent["new_path"]))
            self._event(conn, request_id, "object.reencrypt_switch", object_id=object_id,
                        reservation_id=intent["reservation_id"], state_to="switched")

        self.db.transaction(job)
        self._fault("reenc_after_switch", object_id=object_id)
        self._cleanup_old_after_switch(intent_id, request_id)

    def _cleanup_old_after_switch(self, intent_id: str, request_id: str) -> None:
        intent = _row(self.db.query_one("SELECT * FROM storage_reencryptions WHERE id = ?", (intent_id,)))
        if intent is None or intent["state"] != "switched":
            return
        old_path = Path(intent["old_path"])
        old_enc = bytes(intent["old_enc_id"])
        try:
            if old_path.exists():
                self.fs.unlink(old_path)
        except OSError:
            self.db.transaction(lambda conn: conn.execute(
                "INSERT INTO storage_debts (id, object_id, kind, bytes, created_at_ms, reservation_id, path) "
                "VALUES (?,?, 'unlink_failed', ?, ?, NULL, ?)",
                (uuid.uuid4().hex, intent["object_id"], intent["charge_bytes"], now_ms(), str(old_path)),
            ))
            return
        self.db.transaction(lambda conn: (
            release_used_in_conn(conn, scope="files", size=intent["charge_bytes"],
                                 ref_key=f"reenc-old:{intent['object_id']}:{old_enc.hex()}",
                                 request_id=request_id),
            conn.execute("UPDATE storage_reencryptions SET state='cleaned', updated_at_ms=? WHERE id=?",
                         (now_ms(), intent_id)),
            conn.execute("UPDATE storage_debts SET resolved_at_ms=? WHERE object_id=? AND path=? AND resolved_at_ms IS NULL",
                         (now_ms(), intent["object_id"], str(old_path))),
            self._event(conn, request_id, "object.reencrypt_cleaned", object_id=intent["object_id"],
                        state_to="cleaned", bytes=intent["charge_bytes"]),
        ))

    def _abort_reencrypt(self, intent_id: str, reservation_id: str, request_id: str) -> None:
        intent = _row(self.db.query_one("SELECT * FROM storage_reencryptions WHERE id = ?", (intent_id,)))
        if intent is None:
            return
        for path in (Path(intent["temp_path"]), Path(intent["new_path"])):
            if path.exists():
                try:
                    self.fs.unlink(path)
                except OSError:
                    self.db.transaction(lambda conn, path=path, intent=intent: conn.execute(
                        "INSERT INTO storage_debts (id, object_id, kind, bytes, created_at_ms, reservation_id, path) "
                        "VALUES (?,?, 'unlink_failed', ?, ?, ?, ?)",
                        (uuid.uuid4().hex, intent["object_id"], intent["charge_bytes"], now_ms(),
                         reservation_id, str(path)),
                    ))
                    return
        self.db.transaction(lambda conn: (
            cancel_in_conn(conn, reservation_id, request_id=request_id, reason="reencrypt_failed"),
            conn.execute("UPDATE storage_reencryptions SET state='failed', error_code='aborted', updated_at_ms=? WHERE id=?",
                         (now_ms(), intent_id)),
        ))

    # -- recovery ------------------------------------------------------
    def recover(self, *, request_id: str = "req-recover") -> dict[str, Any]:
        self._ensure_writable()
        self._pending_quarantine_moves(request_id)
        intents = [dict(row) for row in self.db.query_all(
            "SELECT * FROM storage_intents WHERE state IN "
            "('writing','durable','recovery_pending','failed') ORDER BY created_at_ms"
        )]
        republished, failed, quarantined = [], [], []
        for intent in intents:
            object_id = intent["object_id"]
            obj = self.object(object_id)
            if obj is None or obj["state"] in ("published", "quarantine", "reclaimed"):
                continue
            final_path = Path(obj["final_path"]) if obj.get("final_path") else self._final_path(object_id)
            temp_path = Path(intent["temp_path"]) if intent.get("temp_path") else self._temp_path(object_id)
            reservation_id = intent.get("reservation_id")
            if final_path.exists():
                try:
                    sha = self._verify_object_file(
                        final_path, cipher_bytes=obj["cipher_bytes"], binding_id=obj["binding_id"],
                        plaintext_size=obj["plaintext_size"], enc_id=obj["enc_id"],
                        key_id=obj["key_id"], expected_sha=obj["sha256"],
                    )
                except (penc2.Penc2Error, KeyStoreError, OSError, StorageError):
                    self._quarantine(final_path, object_id, reservation_id, request_id,
                                     "recovery_verify_failed", "verify_failed")
                    quarantined.append(object_id)
                    continue
                try:
                    self._publish(object_id, reservation_id, request_id, sha)
                except StorageError:
                    failed.append(object_id)
                    continue
                republished.append(object_id)
                continue
            if temp_path.exists():
                try:
                    self.fs.unlink(temp_path)
                except OSError:
                    self._quarantine(temp_path, object_id, reservation_id, request_id,
                                     "recovery_cleanup_failed", "unlink_failed")
                    failed.append(object_id)
                    continue
            self._cancel_reservation(reservation_id, object_id, request_id, "recovered_abandoned")
            failed.append(object_id)

        self._recover_orphan_reencrypt_reservations(request_id)
        self._recover_reencryptions(request_id)

        known = {Path(i["temp_path"]).name for i in intents if i.get("temp_path")}
        # Prepared/business intents may be in a non-scanned state (cancelled) but
        # their staging paths still belong to the service; never classify them as
        # unknown orphan files.
        for row in self.db.query_all("SELECT temp_path FROM storage_intents WHERE temp_path IS NOT NULL"):
            known.add(Path(row["temp_path"]).name)
        for row in self.db.query_all("SELECT temp_path, new_path FROM storage_reencryptions"):
            known.add(Path(row["temp_path"]).name)
            known.add(Path(row["new_path"]).name)
        for row in self.db.query_all("SELECT source_path, target_path FROM quarantine_moves"):
            known.add(Path(row["source_path"]).name)
            known.add(Path(row["target_path"]).name)
        for path in sorted(self.staging_dir.glob("*")):
            if path.name in known:
                continue
            self._quarantine(path, f"orphan:{path.name}", None, request_id, "unknown_staging", "orphan")
            quarantined.append(path.name)

        return {"republished": republished, "failed": failed, "quarantined": quarantined}

    def _recover_orphan_reencrypt_reservations(self, request_id: str) -> None:
        """Cancel reservations proven to belong to a lost re-encryption registration.

        Ownership proof: scope=files, owner_type=reencrypt, owner_id is a known
        object, operation_key carries ``reenc:<object_id>:`` and no intent row
        references the reservation. Unrelated reserved rows are never touched.
        """
        rows = [dict(row) for row in self.db.query_all(
            "SELECT r.* FROM reservations r WHERE r.state='reserved' AND r.scope='files' "
            "AND r.owner_type='reencrypt' AND r.operation_key LIKE 'reenc:%' "
            "AND NOT EXISTS (SELECT 1 FROM storage_reencryptions s WHERE s.reservation_id = r.id)"
        )]
        for row in rows:
            if self.object(row["owner_id"]) is None:
                continue
            prefix = f"reenc:{row['owner_id']}:"
            if not str(row["operation_key"]).startswith(prefix):
                continue

            def job(conn, row=row):
                try:
                    cancel_in_conn(conn, row["id"], request_id=request_id,
                                   reason="orphan_reencrypt_reservation")
                except StorageError:
                    return
                self._event(conn, request_id, "reencrypt.orphan_reservation_cancelled",
                            object_id=row["owner_id"], reservation_id=row["id"], result="ok")

            self.db.transaction(job)

    def _recover_reencryptions(self, request_id: str) -> None:
        rows = [dict(row) for row in self.db.query_all(
            "SELECT * FROM storage_reencryptions WHERE state IN ('reserved','written','switched','failed') "
            "ORDER BY created_at_ms"
        )]
        for intent in rows:
            try:
                state = intent["state"]
                obj = self.object(intent["object_id"])
                new_path = Path(intent["new_path"])
                temp_path = Path(intent["temp_path"])
                if state in ("reserved", "written"):
                    if obj is None or obj["state"] != "published" or bytes(obj["enc_id"]) != bytes(intent["old_enc_id"]):
                        self._abort_reencrypt(intent["id"], intent["reservation_id"], request_id)
                        continue
                    if not new_path.exists() and temp_path.exists():
                        try:
                            new_path.parent.mkdir(parents=True, exist_ok=True)
                            self.fs.rename_no_overwrite(temp_path, new_path)
                            self.fs.fsync_dir(new_path.parent)
                        except OSError:
                            continue  # keep ownership; staging stays known
                    if not new_path.exists():
                        self._abort_reencrypt(intent["id"], intent["reservation_id"], request_id)
                        continue
                    try:
                        self._verify_object_file(
                            new_path, cipher_bytes=obj["cipher_bytes"], binding_id=obj["binding_id"],
                            plaintext_size=obj["plaintext_size"], enc_id=bytes(intent["new_enc_id"]),
                            key_id=int(intent["new_key_id"]), expected_sha=obj["sha256"],
                        )
                    except (StorageError, penc2.Penc2Error, KeyStoreError, OSError):
                        self._abort_reencrypt(intent["id"], intent["reservation_id"], request_id)
                        continue
                    self.db.transaction(lambda conn, intent=intent: conn.execute(
                        "UPDATE storage_reencryptions SET state='written', updated_at_ms=? WHERE id=?",
                        (now_ms(), intent["id"]),
                    ))
                    self._switch_reencrypt(intent["id"], request_id)
                    continue
                if state == "switched":
                    self._cleanup_old_after_switch(intent["id"], request_id)
                    continue
                if state == "failed":
                    self._cleanup_failed_reencrypt(intent, request_id)
            except (StorageError, penc2.Penc2Error, KeyStoreError, OSError):
                continue

    def _cleanup_failed_reencrypt(self, intent: dict, request_id: str) -> None:
        paths = [Path(intent["temp_path"]), Path(intent["new_path"])]
        for path in paths:
            if not path.exists():
                continue
            try:
                self.fs.unlink(path)
            except OSError:
                return

        def job(conn):
            try:
                cancel_in_conn(conn, intent["reservation_id"], request_id=request_id,
                               reason="reencrypt_failed_cleaned")
            except StorageError:
                pass
            for path in paths:
                conn.execute("UPDATE storage_debts SET resolved_at_ms=? WHERE object_id=? AND path=? "
                             "AND resolved_at_ms IS NULL",
                             (now_ms(), intent["object_id"], str(path)))
            conn.execute("UPDATE storage_reencryptions SET state='failed', updated_at_ms=? WHERE id=?",
                         (now_ms(), intent["id"]))
            self._event(conn, request_id, "object.reencrypt_failed_cleaned",
                        object_id=intent["object_id"], reservation_id=intent["reservation_id"], result="ok")

        self.db.transaction(job)

    # -- instance/lease reconciliation ---------------------------------
    def reconcile_leases(self, *, request_id: str = "req-reconcile") -> list[str]:
        self._ensure_writable()
        rows = [dict(r) for r in self.db.query_all(
            "SELECT id, object_id, owner_instance, owner_pid FROM leases "
            "WHERE state='active' AND (owner_instance IS NULL OR owner_instance != ?)",
            (self.instance_id,),
        )]
        released = []
        for row in rows:
            pid = row["owner_pid"]
            if pid is None:
                continue
            if _pid_state(pid) != PID_DEAD:
                continue

            def job(conn, lease_id=row["id"]):
                conn.execute("UPDATE leases SET state='released', released_at_ms=? WHERE id=? AND state='active'",
                             (now_ms(), lease_id))
                self._event(conn, request_id, "lease.released_after_restart", object_id=row["object_id"])

            self.db.transaction(job)
            released.append(row["id"])
        return released


def _pid_state(pid: int) -> str:
    if pid <= 0:
        return PID_UNKNOWN
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel32.GetExitCodeProcess.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not handle:
            error = ctypes.get_last_error()
            if error == 87:  # ERROR_INVALID_PARAMETER -> no such process
                return PID_DEAD
            return PID_UNKNOWN  # access denied / handle limits / unknown
        try:
            exit_code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return PID_UNKNOWN
            return PID_ALIVE if exit_code.value == 259 else PID_DEAD
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return PID_ALIVE
    except ProcessLookupError:
        return PID_DEAD
    except PermissionError:
        return PID_UNKNOWN
    except OSError:
        return PID_UNKNOWN


__all__ = ["FilesStore", "SCOPE_HUMAN_FINAL", "SMALL_READ_LIMIT"]
