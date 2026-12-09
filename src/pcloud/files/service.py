"""DEV-03 human file protocol service.

Business rows live in files.db next to the DEV-02 storage tables. Chunks are
scope=2 PENC2 objects; the final output is prepared (durable, intent cancelled)
and only published inside the business transaction that also writes the file
row, job, idempotency result, output accounting and old-version tombstone.
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import io
import json
import os
import re
import sqlite3
import threading
import unicodedata
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

from ..config import MAX_FILE_BYTES, RETENTION_MS, UPLOAD_IDLE_MS, Config
from ..crypto import penc2
from ..db.engine import Database, now_ms
from ..keys import KeyStore, KeyStoreError
from ..storage.errors import (
    EncIdConflict, LeaseError, ObjectNotFound, ObjectStateError, PhysicalSpaceError,
    QuotaExceeded, ReclaimError, ReservationConflict, ReservationStateError, StorageError,
)
from ..storage.files_store import FilesStore, PID_DEAD, _pid_state
from ..storage.quota import (
    QuotaService, alloc_bytes, cancel_child_to_parent_in_conn, cancel_in_conn,
    carve_child_in_conn, consume_in_conn, peak_bytes, release_used_in_conn,
    reserve_in_conn,
)

CHUNK_SIZES = (262_144, 524_288, 1_048_576, 2_097_152, 4_194_304)
DEFAULT_CHUNK = 1_048_576
MAX_ACTIVE_UPLOADS = 2
MAX_QUEUED_JOBS = 2
MAX_LIST_LIMIT = 100
DEFAULT_LIST_LIMIT = 50
MAX_ZIP_ITEMS = 50
MAX_ZIP_BYTES = 2 * 1024**3
IDEM_KEY_MAX = 128
IDEM_TTL_MS = RETENTION_MS
CHUNK_RECEIVE_DEADLINE_MS = 300_000
JOB_LEASE_MS = 120_000


class ProtocolError(Exception):
    def __init__(self, status: int, code: str, *, headers: dict[str, str] | None = None) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.headers = headers or {}


def _canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _fingerprint(payload: Any) -> str:
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()


def normalize_name(raw: Any) -> tuple[str, str]:
    if not isinstance(raw, str):
        raise ProtocolError(422, "name_invalid")
    name = unicodedata.normalize("NFKC", raw).strip()
    if not 1 <= len(name) <= 255:
        raise ProtocolError(422, "name_invalid")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        raise ProtocolError(422, "name_invalid")
    if any(ch in name for ch in ("/", "\\", "\x00")) or name in (".", ".."):
        raise ProtocolError(422, "name_invalid")
    if re.match(r"^[A-Za-z]:", name):
        raise ProtocolError(422, "name_invalid")
    encoded = name.encode("utf-8")
    if len(encoded) > 255:
        raise ProtocolError(422, "name_invalid")
    return name, name.casefold()


def chunk_lengths(size: int, chunk_size: int) -> list[int]:
    if size == 0:
        return []
    count = (size + chunk_size - 1) // chunk_size
    return [chunk_size] * (count - 1) + [size - (count - 1) * chunk_size]


def parse_range_header(value: str | None, size: int) -> tuple[int, int] | None:
    if value is None:
        return None
    if "," in value:
        raise ProtocolError(400, "multiple_ranges")
    if not value.startswith("bytes="):
        raise ProtocolError(400, "range_invalid")
    spec = value[6:].strip()
    if "-" not in spec:
        raise ProtocolError(400, "range_invalid")
    left, right = spec.split("-", 1)
    if left == "":
        if not right.isdigit():
            raise ProtocolError(400, "range_invalid")
        suffix = int(right)
        if suffix <= 0:
            raise ProtocolError(416, "range_unsatisfiable", headers={"Content-Range": f"bytes */{size}"})
        if size == 0:
            raise ProtocolError(416, "range_unsatisfiable", headers={"Content-Range": "bytes */0"})
        start = max(0, size - suffix)
        end = size - 1
    else:
        if not left.isdigit():
            raise ProtocolError(400, "range_invalid")
        start = int(left)
        if right == "":
            end = size - 1
        elif right.isdigit():
            end = int(right)
        else:
            raise ProtocolError(400, "range_invalid")
        if start >= size or start > end:
            raise ProtocolError(416, "range_unsatisfiable", headers={"Content-Range": f"bytes */{size}"})
        end = min(end, size - 1)
    if size == 0:
        raise ProtocolError(416, "range_unsatisfiable", headers={"Content-Range": "bytes */0"})
    return start, end


@dataclass
class DownloadPlan:
    file_id: str
    name: str
    size: int
    sha256: str
    lease_id: str
    object_id: str
    status: int
    start: int
    end: int
    etag: str

    @property
    def length(self) -> int:
        return 0 if self.size == 0 else self.end - self.start + 1


@dataclass
class ZipEntry:
    name: str
    size: int
    lease_id: str
    object_id: str


@dataclass
class ZipPlan:
    entries: list[ZipEntry] = field(default_factory=list)


class _Discard:
    def write(self, data: bytes) -> int:
        return len(data)


class _ChunkReader:
    """Bounded per-chunk decrypting reader; never holds more than one chunk."""

    def __init__(self, service: "FileService", upload_id: str, chunks: list[dict]) -> None:
        self.service = service
        self.upload_id = upload_id
        self.chunks = chunks
        self.index = 0
        self.buffer = b""
        self.offset = 0

    def _fill(self) -> bool:
        if self.index >= len(self.chunks):
            return False
        chunk = self.chunks[self.index]
        self.index += 1
        plaintext = self.service._decrypt_chunk(chunk)
        if hashlib.sha256(plaintext).hexdigest() != chunk["sha256"]:
            raise StorageError("chunk SHA-256 mismatch during merge")
        self.buffer = plaintext
        self.offset = 0
        return True

    def read(self, size: int) -> bytes:
        while self.offset >= len(self.buffer):
            if not self._fill():
                return b""
        end = min(len(self.buffer), self.offset + max(1, size))
        data = self.buffer[self.offset:end]
        self.offset = end
        return data


class FileService:
    def __init__(
        self,
        cfg: Config,
        db: Database,
        quota: QuotaService,
        store: FilesStore,
        keys: KeyStore,
        *,
        authorizer: Callable[[str, int], bool] | None = None,
        transaction_authorizer: Callable[[Any, str, int, int], bool] | None = None,
        clock: Callable[[], int] = now_ms,
        instance_id: str | None = None,
        fault_hook: Callable[[str], None] | None = None,
    ) -> None:
        self.cfg = cfg
        self.db = db
        self.quota = quota
        self.store = store
        self.keys = keys
        self.clock = clock
        self.instance_id = instance_id or uuid.uuid4().hex
        self.owner_pid = os.getpid()
        self.authorizer = authorizer or (lambda actor, epoch: False)
        self.transaction_authorizer = transaction_authorizer
        self.fault_hook = fault_hook
        self.download_slots = threading.BoundedSemaphore(2)
        self.receive_slots = threading.BoundedSemaphore(2)
        self.reprocess = threading.BoundedSemaphore(1)
        self.chunks_dir = cfg.files_dir / "chunks"
        self.chunks_dir.mkdir(parents=True, exist_ok=True)
        store.extra_key_references = self.key_references
        store.reference_providers = {"files_business": self.references}

    def _fault(self, name: str) -> None:
        if self.fault_hook is not None:
            self.fault_hook(name)

    def _slot(self, sem: threading.BoundedSemaphore, code: str) -> None:
        if not sem.acquire(blocking=False):
            raise ProtocolError(503, code)

    def acquire_receive_slot(self) -> None:
        self._slot(self.receive_slots, "receive_busy")

    def release_receive_slot(self) -> None:
        try:
            self.receive_slots.release()
        except ValueError:
            pass

    # -- utilities -----------------------------------------------------
    def _now(self) -> int:
        return int(self.clock())

    def _event(self, conn, event: str, *, request_id: str = "req-local", **kwargs) -> None:
        conn.execute(
            "INSERT INTO storage_events (ts_ms, request_id, event, object_id, reservation_id, "
            "state_from, state_to, bytes, result, error_code) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (self._now(), request_id, event, kwargs.get("object_id"), kwargs.get("reservation_id"),
             kwargs.get("state_from"), kwargs.get("state_to"), kwargs.get("bytes"),
             kwargs.get("result", "ok"), kwargs.get("error_code")),
        )

    def _upload(self, upload_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM uploads WHERE id = ?", (upload_id,))
        return {k: row[k] for k in row.keys()} if row else None

    def _file(self, file_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM files WHERE id = ?", (file_id,))
        return {k: row[k] for k in row.keys()} if row else None

    def _job(self, job_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM jobs WHERE id = ?", (job_id,))
        return {k: row[k] for k in row.keys()} if row else None

    @staticmethod
    def _owned(row: dict[str, Any] | None, principal) -> bool:
        return row is not None and row["owner_id"] == principal.data_owner_id

    def _ensure_authorization_in_conn(self, conn, owner_id: str, epoch: int) -> None:
        conn.execute(
            "INSERT OR IGNORE INTO authorization_epochs (owner_id, epoch, revoked_at_ms, created_at_ms) "
            "VALUES (?,?,NULL,?)",
            (owner_id, int(epoch), self._now()),
        )

    def _assert_authorized_in_conn(self, conn, owner_id: str, epoch: int) -> None:
        if self.transaction_authorizer is not None:
            if not self.transaction_authorizer(conn, owner_id, int(epoch), self._now()):
                raise ProtocolError(403, "authorization_revoked")
            return
        row = conn.execute(
            "SELECT revoked_at_ms FROM authorization_epochs WHERE owner_id=? AND epoch=?",
            (owner_id, int(epoch)),
        ).fetchone()
        if row is None or row["revoked_at_ms"] is not None:
            raise ProtocolError(403, "authorization_revoked")

    def revoke_authorization(self, owner_id: str, epoch: int, *, request_id: str = "req-revoke") -> None:
        def tx(conn):
            self._ensure_authorization_in_conn(conn, owner_id, epoch)
            conn.execute(
                "UPDATE authorization_epochs SET revoked_at_ms=? WHERE owner_id=? AND epoch=? "
                "AND revoked_at_ms IS NULL",
                (self._now(), owner_id, int(epoch)),
            )
            self._event(conn, "auth.revoked", request_id=request_id, result="ok")

        self.db.transaction(tx)

    def _expired(self, row: dict[str, Any]) -> bool:
        return row.get("expire_at_ms") is not None and self._now() >= int(row["expire_at_ms"])

    def references(self, object_id: str) -> int:
        row = self.db.query_one(
            "SELECT COUNT(*) c FROM files WHERE storage_object_id = ? AND state = 'visible'", (object_id,)
        )
        return int(row["c"])

    def key_references(self, key_id: int) -> int:
        row = self.db.query_one(
            "SELECT COUNT(*) c FROM chunks WHERE key_id = ? AND state IN ('writing','stored','failed')", (key_id,)
        )
        return int(row["c"])

    def _idem_row(self, conn, scope_key: str) -> dict[str, Any] | None:
        row = conn.execute("SELECT * FROM file_idempotency WHERE scope_key = ?", (scope_key,)).fetchone()
        return {k: row[k] for k in row.keys()} if row else None

    def _idem_scope(self, principal, method: str, target: str, key: str) -> str:
        if not isinstance(key, str) or not 1 <= len(key) <= IDEM_KEY_MAX:
            raise ProtocolError(400, "idempotency_key_invalid")
        return f"{principal.data_owner_id}|{method}|{target}|{key}"

    def _check_idem(self, conn, scope: str, fingerprint: str) -> tuple[int, dict] | None:
        row = self._idem_row(conn, scope)
        if row is None:
            return None
        if row["fingerprint"] != fingerprint:
            raise ProtocolError(409, "idempotency_conflict")
        if row["state"] == "expired" or self._now() >= int(row["expires_at_ms"]):
            raise ProtocolError(410, "idempotency_expired")
        return int(row["status"]), json.loads(row["result_json"])

    def _put_idem(self, conn, scope: str, principal, method: str, target: str,
                  fingerprint: str, status: int, result: dict) -> None:
        conn.execute(
            "INSERT INTO file_idempotency (scope_key, principal_id, method, target, fingerprint, state, "
            "status, result_json, created_at_ms, expires_at_ms) VALUES (?,?,?,?,?, 'completed', ?,?,?,?)",
            (scope, principal.data_owner_id, method, target, fingerprint, status, _canonical(result),
             self._now(), self._now() + IDEM_TTL_MS),
        )

    # -- uploads -------------------------------------------------------
    def create_upload(self, principal, body: dict, idem_key: str, request_id: str = "req-local",
                      owner_epoch: int = 0) -> dict:
        if not isinstance(body, dict):
            raise ProtocolError(422, "body_invalid")
        name, name_key = normalize_name(body.get("name"))
        size = body.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ProtocolError(422, "size_invalid")
        if size > MAX_FILE_BYTES:
            raise ProtocolError(413, "too_large")
        chunk_size = body.get("chunk_size", DEFAULT_CHUNK)
        if chunk_size not in CHUNK_SIZES:
            raise ProtocolError(422, "chunk_size_invalid")
        declared = body.get("sha256")
        if declared is not None:
            if not isinstance(declared, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", declared):
                raise ProtocolError(422, "sha256_invalid")
            declared = declared.lower()
        collision = body.get("collision_action")
        if collision not in (None, "keep_both", "replace"):
            raise ProtocolError(422, "collision_action_invalid")
        replace_id = body.get("replace_id")
        replace_version = body.get("replace_version")
        if collision == "replace":
            if body.get("replace_confirm") is not True or not isinstance(replace_id, str) or \
                    isinstance(replace_version, bool) or not isinstance(replace_version, int):
                raise ProtocolError(422, "replace_arguments_required")
        else:
            replace_id = None
            replace_version = None
        lengths = chunk_lengths(size, chunk_size)
        total_chunks = len(lengths)
        peak = peak_bytes(size, lengths, penc2.ciphertext_size)
        target = f"uploads"
        scope = self._idem_scope(principal, "POST", target, idem_key)
        fingerprint = _fingerprint({
            "name": name, "size": size, "sha256": declared, "chunk_size": chunk_size,
            "collision_action": collision, "replace_id": replace_id, "replace_version": replace_version,
        })
        upload_id = uuid.uuid4().hex
        now = self._now()
        expires = now + UPLOAD_IDLE_MS
        result = {
            "upload_id": upload_id, "state": "active", "chunk_size": chunk_size,
            "total_chunks": total_chunks, "expires_at_ms": expires,
            "peak_reserved_bytes": peak,
        }

        # Idempotent replay must not require fresh physical admission.
        row = self.db.query_one("SELECT * FROM file_idempotency WHERE scope_key = ?", (scope,))
        if row is not None:
            if row["fingerprint"] != fingerprint:
                raise ProtocolError(409, "idempotency_conflict")
            return json.loads(row["result_json"])

        def tx(conn, upload_id=upload_id):
            existing = self._check_idem(conn, scope, fingerprint)
            if existing is not None:
                return existing
            self._ensure_authorization_in_conn(conn, principal.data_owner_id, owner_epoch)
            active = conn.execute(
                "SELECT COUNT(*) c FROM uploads WHERE state IN ('active','finalizing')"
            ).fetchone()["c"]
            if active >= MAX_ACTIVE_UPLOADS:
                raise ProtocolError(503, "upload_capacity")
            conflict = conn.execute(
                "SELECT id, version FROM files WHERE owner_id=? AND name_key=? AND state='visible' "
                "AND (expire_at_ms IS NULL OR expire_at_ms > ?)",
                (principal.data_owner_id, name_key, now),
            ).fetchone()
            if collision == "replace":
                target_row = conn.execute(
                    "SELECT * FROM files WHERE id=? AND owner_id=? AND state='visible'",
                    (replace_id, principal.data_owner_id),
                ).fetchone()
                if target_row is None:
                    raise ProtocolError(404, "replace_target_not_found")
                if self._expired(dict(target_row)):
                    raise ProtocolError(410, "replace_target_expired")
                if int(target_row["version"]) != replace_version:
                    raise ProtocolError(409, "version_conflict")
                if target_row["name_key"] != name_key:
                    raise ProtocolError(409, "replace_name_mismatch")
            elif conflict is not None and collision is None:
                raise ProtocolError(409, "name_conflict")
            reservation = reserve_in_conn(
                conn, scope="files", size=peak, owner_type="upload", owner_id=upload_id,
                operation_key=f"upload:{upload_id}", request_id=request_id,
            )
            conn.execute(
                "INSERT INTO uploads (id, owner_id, owner_epoch, name, name_key, size, sha256_declared, "
                "chunk_size, total_chunks, collision_action, replace_file_id, replace_version, state, "
                "peak_bytes, reservation_id, created_at_ms, last_effective_activity_at_ms, expires_at_ms, "
                "updated_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'active', ?,?,?,?,?,?)",
                (upload_id, principal.data_owner_id, owner_epoch, name, name_key, size, declared, chunk_size, total_chunks,
                 collision, replace_id, replace_version, peak, reservation["id"], now, now, expires, now),
            )
            self._event(conn, "upload.created", request_id=request_id, reservation_id=reservation["id"],
                        state_to="active", bytes=peak)
            self._put_idem(conn, scope, principal, "POST", target, fingerprint, 201, result)
            return 201, result

        try:
            status, payload = self.store.coordinator.admit(peak, lambda: self.db.transaction(tx))
        except QuotaExceeded:
            raise ProtocolError(507, "quota_exceeded")
        except PhysicalSpaceError:
            raise ProtocolError(507, "physical_space")
        return payload

    def get_upload(self, principal, upload_id: str) -> dict:
        row = self._upload(upload_id)
        if not self._owned(row, principal):
            raise ProtocolError(404, "not_found")
        if row["state"] in ("active", "finalizing") and self._now() >= int(row["expires_at_ms"]):
            raise ProtocolError(410, "upload_expired")
        chunks = [
            {"n": r["idx"], "length": r["plaintext_len"], "sha256": r["sha256"]}
            for r in self.db.query_all(
                "SELECT idx, plaintext_len, sha256 FROM chunks WHERE upload_id=? AND state='stored' ORDER BY idx",
                (upload_id,),
            )
        ]
        job = self._job(row["job_id"]) if row.get("job_id") else None
        return {
            "upload_id": row["id"], "state": row["state"], "size": row["size"],
            "chunk_size": row["chunk_size"], "total_chunks": row["total_chunks"],
            "chunks": chunks, "expires_at_ms": row["expires_at_ms"],
            "peak_reserved_bytes": row["peak_bytes"],
            "job": {"id": job["id"], "state": job["state"]} if job else None,
            "file_id": row.get("file_id"),
        }

    # -- chunks --------------------------------------------------------
    def begin_chunk(self, principal, upload_id: str, idx: int, *, sha256_header: str,
                    request_id: str = "req-local") -> dict:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256_header or ""):
            raise ProtocolError(422, "sha256_invalid")
        row = self._upload(upload_id)
        if not self._owned(row, principal):
            raise ProtocolError(404, "not_found")
        now = self._now()
        if row["state"] in ("expiring", "expired") or now >= int(row["expires_at_ms"]):
            raise ProtocolError(410, "upload_expired")
        if row["state"] != "active":
            raise ProtocolError(409, "upload_not_active")
        total = int(row["total_chunks"])
        if idx < 0 or idx >= total:
            raise ProtocolError(416, "chunk_index_out_of_range")
        expected = self._chunk_len(row, idx)
        existing = self.db.query_one("SELECT * FROM chunks WHERE upload_id=? AND idx=?", (upload_id, idx))
        retry_existing = False
        if existing is not None:
            if existing["state"] == "stored":
                return {"existing": True, "chunk_id": f"{upload_id}:{idx}", "length": int(existing["plaintext_len"]),
                        "sha256": existing["sha256"],
                        "deadline_ms": self._now() + CHUNK_RECEIVE_DEADLINE_MS}
            if existing["state"] == "failed" and not self._chunk_residue(Path(existing["path"])):
                retry_existing = True
            else:
                raise ProtocolError(409, "chunk_in_progress")
        key_id = self.keys.active_key_id()
        master = self.keys.load(key_id)
        enc_id = os.urandom(16)
        binding = os.urandom(16)
        charge = alloc_bytes(penc2.ciphertext_size(expected))
        # The parent upload reservation already covers this share.  Do not run
        # full admission again: carving a child does not add a new commitment.
        decision = self.store.coordinator.recheck()
        if not decision.allowed:
            raise PhysicalSpaceError(f"chunk admission failed: {decision.reason}")
        try:
            child = self.db.transaction(lambda conn: self._begin_chunk_tx(
                conn, row, idx, expected, sha256_header.lower(), enc_id, binding, key_id, charge,
                request_id, retry_existing,
            ))
        except sqlite3.IntegrityError:
            raise ProtocolError(409, "chunk_in_progress")
        return {
            "existing": False, "upload_id": upload_id, "idx": idx, "length": expected,
            "sha256": sha256_header.lower(), "enc_id": enc_id, "binding_id": binding,
            "key_id": key_id, "master_key": master, "reservation_id": child["id"],
            "path": child["path"], "charge": charge,
            "deadline_ms": self._now() + CHUNK_RECEIVE_DEADLINE_MS,
        }

    def _begin_chunk_tx(self, conn, row, idx, expected, sha_header, enc_id, binding, key_id, charge,
                        request_id, retry_existing=False):
        upload = conn.execute("SELECT * FROM uploads WHERE id=? AND state='active'", (row["id"],)).fetchone()
        if upload is None:
            raise ProtocolError(409, "upload_not_active")
        child = carve_child_in_conn(
            conn, parent_id=row["reservation_id"], amount=charge, owner_type="chunk",
            owner_id=f"{row['id']}:{idx}", operation_key=f"chunk:{row['id']}:{idx}:{enc_id.hex()}",
            request_id=request_id,
        )
        path = self.chunks_dir / row["id"] / f"{idx}.penc"
        path.parent.mkdir(parents=True, exist_ok=True)
        if retry_existing:
            cur = conn.execute(
                "UPDATE chunks SET plaintext_len=?, cipher_bytes=?, charge_bytes=?, sha256=?, binding_id=?, "
                "enc_id=?, key_id=?, path=?, reservation_id=?, state='writing', updated_at_ms=? "
                "WHERE upload_id=? AND idx=? AND state='failed'",
                (expected, penc2.ciphertext_size(expected), charge, sha_header, binding, enc_id, key_id,
                 str(path), child["id"], self._now(), row["id"], idx),
            )
            if cur.rowcount != 1:
                raise ProtocolError(409, "chunk_in_progress")
        else:
            conn.execute(
                "INSERT INTO chunks (upload_id, idx, plaintext_len, cipher_bytes, charge_bytes, sha256, "
                "binding_id, enc_id, key_id, path, reservation_id, state, created_at_ms, updated_at_ms) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?, 'writing', ?,?)",
                (row["id"], idx, expected, penc2.ciphertext_size(expected), charge, sha_header,
                 binding, enc_id, key_id, str(path), child["id"], self._now(), self._now()),
            )
        conn.execute(
            "INSERT INTO encryption_attempts (enc_id, scope, key_id, object_id, state, created_at_ms) "
            "VALUES (?, 2, ?, ?, 'started', ?)",
            (enc_id, key_id, row["id"], self._now()),
        )
        conn.execute("UPDATE uploads SET updated_at_ms=? WHERE id=?", (self._now(), row["id"]))
        child["path"] = str(path)
        self._event(conn, "upload.chunk_begin", request_id=request_id, object_id=row["id"],
                    reservation_id=child["id"], state_to="writing", bytes=charge)
        return child

    def _chunk_len(self, upload: dict, idx: int) -> int:
        size = int(upload["size"])
        q = int(upload["chunk_size"])
        total = int(upload["total_chunks"])
        if idx == total - 1:
            return size - (total - 1) * q
        return q

    def chunk_path(self, upload_id: str, idx: int) -> Path:
        return self.chunks_dir / upload_id / f"{idx}.penc"

    def _chunk_paths(self, path: str | Path) -> list[Path]:
        base = Path(path)
        return [base, base.with_suffix(".tmp")]

    def _chunk_residue(self, path: Path) -> bool:
        for candidate in self._chunk_paths(path):
            if candidate.exists():
                return True
        row = self.db.query_one(
            "SELECT COUNT(*) c FROM storage_debts WHERE resolved_at_ms IS NULL "
            "AND path IN (?, ?)",
            (str(path), str(path.with_suffix(".tmp"))),
        )
        return bool(row["c"])

    def _add_chunk_debt(self, conn, chunk: dict, path: Path) -> None:
        try:
            size = path.stat().st_size if path.exists() else 0
        except OSError:
            size = 0
        conn.execute(
            "INSERT INTO storage_debts (id, object_id, kind, bytes, created_at_ms, reservation_id, path) "
            "VALUES (?,?, 'unlink_failed', ?, ?, ?, ?)",
            (uuid.uuid4().hex, chunk["upload_id"], size, self._now(),
             chunk.get("reservation_id"), str(path)),
        )

    def _resolve_chunk_debts(self, conn, path: Path) -> None:
        for candidate in self._chunk_paths(path):
            conn.execute("UPDATE storage_debts SET resolved_at_ms=? WHERE path=? AND resolved_at_ms IS NULL",
                         (self._now(), str(candidate)))

    def _delete_chunk_copies(self, path: Path) -> list[Path]:
        failed: list[Path] = []
        for candidate in self._chunk_paths(path):
            if not candidate.exists():
                continue
            try:
                self.store.fs.unlink(candidate)
            except OSError:
                failed.append(candidate)
        return failed

    def _finish_chunk_delete(self, chunk: dict, request_id: str) -> None:
        path = Path(chunk["path"])

        def tx(conn):
            self._resolve_chunk_debts(conn, path)
            if chunk["state"] == "stored":
                release_used_in_conn(conn, scope="files", size=int(chunk["charge_bytes"]),
                                     ref_key=f"chunk:{chunk['upload_id']}:{chunk['idx']}",
                                     request_id=request_id)
            else:
                conn.execute("UPDATE encryption_attempts SET state='failed', completed_at_ms=? "
                             "WHERE enc_id=? AND state != 'completed'",
                             (self._now(), chunk["enc_id"]))
                try:
                    cancel_child_to_parent_in_conn(conn, chunk["reservation_id"],
                                                   request_id=request_id, reason="upload_cleanup")
                except ReservationStateError:
                    pass
            upload = conn.execute("SELECT state, expires_at_ms FROM uploads WHERE id=?",
                                  (chunk["upload_id"],)).fetchone()
            retryable = (
                chunk["state"] != "stored"
                and upload is not None
                and upload["state"] == "active"
                and int(upload["expires_at_ms"]) > self._now()
            )
            conn.execute("UPDATE chunks SET state=?, updated_at_ms=? WHERE upload_id=? AND idx=?",
                         ("failed" if retryable else "deleted", self._now(),
                          chunk["upload_id"], chunk["idx"]))
            self._event(conn, "upload.chunk_deleted" if not retryable else "upload.chunk_cleanup_done",
                        request_id=request_id, object_id=chunk["upload_id"],
                        state_to="failed" if retryable else "deleted")

        self.db.transaction(tx)

    def finish_chunk(self, token: dict, data: bytes, *, request_id: str = "req-local") -> None:
        if token.get("existing"):
            if len(data) != int(token["length"]) or hashlib.sha256(data).hexdigest() != token["sha256"]:
                raise ProtocolError(409, "chunk_mismatch")
            return
        if self._now() > int(token["deadline_ms"]):
            self.abort_chunk(token, request_id=request_id)
            raise ProtocolError(410, "chunk_lease_expired")
        if len(data) != int(token["length"]):
            self.abort_chunk(token, request_id=request_id)
            raise ProtocolError(422, "chunk_length_mismatch")
        actual = hashlib.sha256(data).hexdigest()
        if actual != token["sha256"]:
            self.abort_chunk(token, request_id=request_id)
            raise ProtocolError(422, "chunk_sha_mismatch")
        path = Path(token["path"])
        temp = path.with_suffix(".tmp")
        try:
            cipher = penc2.encrypt_bytes(
                data, scope=2, binding_id=token["binding_id"], key_id=token["key_id"],
                master_key=token["master_key"], enc_id=token["enc_id"],
            )
            with self.store.fs.open_write(temp) as handle:
                handle.write(cipher)
                self.store.fs.fsync_file(handle)
            self.store.fs.rename_no_overwrite(temp, path)
            plain = self._decrypt_chunk({**token, "plaintext_len": token["length"], "cipher_bytes": len(cipher)})
            if plain != data or hashlib.sha256(plain).hexdigest() != actual:
                raise StorageError("chunk readback mismatch")
            self._fault("chunk_persisted")
        except BaseException:
            try:
                if temp.exists():
                    self.store.fs.unlink(temp)
                if path.exists():
                    self.store.fs.unlink(path)
            except OSError:
                pass
            self.abort_chunk(token, request_id=request_id)
            raise

        now = self._now()

        def tx(conn):
            upload = conn.execute("SELECT * FROM uploads WHERE id=? AND state='active'", (token["upload_id"],)).fetchone()
            if upload is None:
                raise ProtocolError(409, "upload_not_active")
            consume_in_conn(conn, token["reservation_id"], int(token["charge"]), request_id=request_id)
            conn.execute("UPDATE chunks SET state='stored', updated_at_ms=? WHERE upload_id=? AND idx=? AND state='writing'",
                         (now, token["upload_id"], token["idx"]))
            conn.execute(
                "UPDATE uploads SET last_effective_activity_at_ms=?, expires_at_ms=?, updated_at_ms=? WHERE id=?",
                (now, now + UPLOAD_IDLE_MS, now, token["upload_id"]),
            )
            conn.execute("UPDATE encryption_attempts SET state='completed', completed_at_ms=? WHERE enc_id=?",
                         (now, token["enc_id"]))
            self._event(conn, "upload.chunk_stored", request_id=request_id, object_id=token["upload_id"],
                        reservation_id=token["reservation_id"], state_to="stored", bytes=int(token["charge"]))

        try:
            self.db.transaction(tx)
        except BaseException:
            raise

    def abort_chunk(self, token: dict, *, request_id: str = "req-local") -> None:
        if token.get("existing"):
            return
        row = self.db.query_one("SELECT * FROM chunks WHERE upload_id=? AND idx=?",
                                (token["upload_id"], token["idx"]))
        if row is None or row["state"] in ("stored", "deleted"):
            return
        if token.get("enc_id") is not None and bytes(row["enc_id"]) != bytes(token["enc_id"]):
            # A late abort belongs to an older attempt; never delete the current one.
            return
        chunk = {k: row[k] for k in row.keys()}
        path = Path(chunk["path"])
        failed = self._delete_chunk_copies(path)
        if failed:
            def leave_pending(conn):
                for copy in failed:
                    self._add_chunk_debt(conn, chunk, copy)
                conn.execute("UPDATE chunks SET state='failed', updated_at_ms=? WHERE upload_id=? AND idx=?",
                             (self._now(), chunk["upload_id"], chunk["idx"]))
                conn.execute("UPDATE encryption_attempts SET state='failed', completed_at_ms=? "
                             "WHERE enc_id=? AND state != 'completed'",
                             (self._now(), chunk["enc_id"]))
                self._event(conn, "upload.chunk_aborted", request_id=request_id,
                            object_id=chunk["upload_id"], reservation_id=chunk["reservation_id"],
                            result="error", error_code="cleanup_pending")
            self.db.transaction(leave_pending)
            return

        def tx(conn):
            self._resolve_chunk_debts(conn, path)
            cancel_child_to_parent_in_conn(conn, chunk["reservation_id"], request_id=request_id,
                                           reason="chunk_aborted")
            conn.execute("UPDATE chunks SET state='failed', updated_at_ms=? WHERE upload_id=? AND idx=?",
                         (self._now(), chunk["upload_id"], chunk["idx"]))
            conn.execute("UPDATE encryption_attempts SET state='failed', completed_at_ms=? "
                         "WHERE enc_id=? AND state != 'completed'",
                         (self._now(), chunk["enc_id"]))
            self._event(conn, "upload.chunk_aborted", request_id=request_id,
                        object_id=chunk["upload_id"], reservation_id=chunk["reservation_id"],
                        result="error", error_code="aborted")

        self.db.transaction(tx)

    # -- complete / jobs ----------------------------------------------
    def complete_upload(self, principal, upload_id: str, idem_key: str,
                        request_id: str = "req-local", owner_epoch: int = 0) -> dict:
        row = self._upload(upload_id)
        if not self._owned(row, principal):
            raise ProtocolError(404, "not_found")
        target = f"uploads/{upload_id}/complete"
        scope = self._idem_scope(principal, "POST", target, idem_key)
        fingerprint = _fingerprint({"upload_id": upload_id})
        now = self._now()

        def tx(conn):
            existing = self._check_idem(conn, scope, fingerprint)
            if existing is not None:
                return existing
            self._ensure_authorization_in_conn(conn, principal.data_owner_id, owner_epoch)
            upload = conn.execute("SELECT * FROM uploads WHERE id=? AND owner_id=?",
                                  (upload_id, principal.data_owner_id)).fetchone()
            if upload is None:
                raise ProtocolError(404, "not_found")
            if upload["state"] in ("committed",):
                job = conn.execute("SELECT * FROM jobs WHERE upload_id=?", (upload_id,)).fetchone()
                return 202, {"job_id": job["id"], "state": job["state"], "file_id": upload["file_id"]}
            if upload["state"] in ("expiring", "expired") or now >= int(upload["expires_at_ms"]):
                raise ProtocolError(410, "upload_expired")
            if upload["state"] != "active":
                raise ProtocolError(409, "upload_not_active")
            chunks = conn.execute(
                "SELECT * FROM chunks WHERE upload_id=? AND state='stored' ORDER BY idx", (upload_id,)
            ).fetchall()
            if len(chunks) != int(upload["total_chunks"]) or any(int(c["plaintext_len"]) <= 0 for c in chunks):
                raise ProtocolError(409, "chunks_missing")
            queued = conn.execute(
                "SELECT COUNT(*) c FROM jobs WHERE state IN ('queued','running')"
            ).fetchone()["c"]
            if queued >= MAX_QUEUED_JOBS:
                raise ProtocolError(503, "job_queue_full")
            job_id = uuid.uuid4().hex
            conn.execute(
                "INSERT INTO jobs (id, upload_id, owner_id, owner_epoch, state, progress_bytes, total_bytes, "
                "created_at_ms, updated_at_ms) VALUES (?,?,?,?, 'queued', 0, ?, ?, ?)",
                (job_id, upload_id, principal.data_owner_id, owner_epoch, upload["size"], now, now),
            )
            conn.execute("UPDATE uploads SET state='finalizing', job_id=?, updated_at_ms=? WHERE id=?",
                         (job_id, now, upload_id))
            result = {"job_id": job_id, "state": "queued"}
            self._put_idem(conn, scope, principal, "POST", target, fingerprint, 202, result)
            self._event(conn, "upload.complete_queued", request_id=request_id, object_id=upload_id,
                        state_to="queued", bytes=int(upload["size"]))
            return 202, result

        try:
            _, payload = self.db.transaction(tx)
        except QuotaExceeded:
            raise ProtocolError(507, "quota_exceeded")
        return payload

    def get_job(self, principal, job_id: str) -> dict:
        row = self._job(job_id)
        if not self._owned(row, principal):
            raise ProtocolError(404, "not_found")
        return {
            "job_id": row["id"], "state": row["state"], "progress_bytes": row["progress_bytes"],
            "total_bytes": row["total_bytes"], "file_id": row.get("file_id"),
            "sha256": row.get("sha256"), "error": row.get("error_code"),
        }

    def _decrypt_chunk(self, chunk: dict) -> bytes:
        cipher = Path(chunk["path"]).read_bytes()
        plain = penc2.decrypt_bytes(
            cipher, key_for=self.keys.resolver(), expected_scope=2,
            expected_binding_id=chunk["binding_id"], max_plaintext=penc2.HUMAN_MAX_PLAINTEXT,
        )
        if len(plain) != int(chunk["plaintext_len"]):
            raise StorageError("chunk length mismatch")
        return plain

    def _verify_chunk_file(self, chunk: dict) -> bool:
        try:
            plain = self._decrypt_chunk(chunk)
        except Exception:  # noqa: BLE001
            return False
        return hashlib.sha256(plain).hexdigest() == chunk["sha256"]

    # -- files ---------------------------------------------------------
    def quota_status(self, principal) -> dict:
        row = self.db.query_one("SELECT quota_bytes, used_bytes, reserved_bytes FROM quota WHERE scope='files'")
        if row is None:
            raise ProtocolError(503, "quota_unavailable")
        used, reserved = int(row["used_bytes"]), int(row["reserved_bytes"])
        quota = int(row["quota_bytes"])
        return {
            "quota_bytes": quota, "used_bytes": used, "reserved_bytes": reserved,
            "remaining_bytes": max(0, quota - used - reserved),
        }

    def list_files(self, principal, limit: int | None, cursor: str | None) -> dict:
        if limit is None:
            limit = DEFAULT_LIST_LIMIT
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIST_LIMIT:
            raise ProtocolError(422, "limit_invalid")
        now = self._now()
        params: list[Any] = [principal.data_owner_id, now, now]
        where = ("owner_id=? AND state='visible' AND (expire_at_ms IS NULL OR expire_at_ms > ?) "
                 "AND (tombstoned_at_ms IS NULL OR tombstoned_at_ms > ?)")
        if cursor:
            try:
                at, last_id = cursor.split(":", 1)
                cursor_at = int(at)
            except (ValueError, TypeError):
                raise ProtocolError(422, "cursor_invalid")
            where += " AND (committed_at_ms < ? OR (committed_at_ms = ? AND id > ?))"
            params.extend([cursor_at, cursor_at, last_id])
        rows = self.db.query_all(
            f"SELECT * FROM files WHERE {where} ORDER BY committed_at_ms DESC, id ASC LIMIT ?",
            (*params, limit + 1),
        )
        items = []
        next_cursor = None
        for index, row in enumerate(rows):
            if index == limit:
                next_cursor = f"{rows[limit - 1]['committed_at_ms']}:{rows[limit - 1]['id']}"
                break
            items.append({
                "id": row["id"], "name": row["name"], "version": row["version"],
                "size": row["size"], "charge_bytes": self._file_charge(row),
                "is_special": bool(row["is_special"]),
                "expire_at_ms": row["expire_at_ms"], "committed_at_ms": row["committed_at_ms"],
                "sha256": row["sha256"],
            })
        return {"items": items, "next_cursor": next_cursor}

    def _file_charge(self, row) -> int:
        obj = self.db.query_one("SELECT charge_bytes FROM storage_objects WHERE id=?", (row["storage_object_id"],))
        return int(obj["charge_bytes"]) if obj else 0

    def get_file(self, principal, file_id: str) -> dict:
        row = self._file(file_id)
        if not self._owned(row, principal) or row["state"] != "visible":
            raise ProtocolError(404, "not_found")
        if self._expired(row):
            raise ProtocolError(410, "file_expired")
        return {
            "id": row["id"], "name": row["name"], "version": row["version"],
            "size": row["size"], "sha256": row["sha256"], "is_special": bool(row["is_special"]),
            "expire_at_ms": row["expire_at_ms"], "committed_at_ms": row["committed_at_ms"],
            "charge_bytes": self._file_charge(row),
        }

    def patch_file(self, principal, file_id: str, body: dict, idem_key: str,
                   request_id: str = "req-local") -> dict:
        if not isinstance(body, dict):
            raise ProtocolError(422, "body_invalid")
        expected = body.get("expected_version")
        if expected is None:
            raise ProtocolError(428, "version_required")
        if isinstance(expected, bool) or not isinstance(expected, int):
            raise ProtocolError(422, "version_invalid")
        changes: dict[str, Any] = {}
        if "name" in body:
            changes["name"], changes["name_key"] = normalize_name(body["name"])
        if "is_special" in body:
            if not isinstance(body["is_special"], bool):
                raise ProtocolError(422, "is_special_invalid")
            changes["is_special"] = 1 if body["is_special"] else 0
        if not changes:
            raise ProtocolError(422, "no_changes")
        target = f"files/{file_id}"
        scope = self._idem_scope(principal, "PATCH", target, idem_key)
        fingerprint = _fingerprint({"file_id": file_id, "expected_version": expected, **body})
        now = self._now()

        def tx(conn):
            existing = self._check_idem(conn, scope, fingerprint)
            if existing is not None:
                return existing
            row = conn.execute("SELECT * FROM files WHERE id=? AND owner_id=?",
                               (file_id, principal.data_owner_id)).fetchone()
            if row is None or row["state"] != "visible":
                raise ProtocolError(404, "not_found")
            if self._expired(dict(row)):
                raise ProtocolError(410, "file_expired")
            if int(row["version"]) != expected:
                raise ProtocolError(409, "version_conflict")
            name = changes.get("name", row["name"])
            name_key = changes.get("name_key", row["name_key"])
            if name_key != row["name_key"]:
                clash = conn.execute(
                    "SELECT id FROM files WHERE owner_id=? AND name_key=? AND id != ? AND state='visible' "
                    "AND (expire_at_ms IS NULL OR expire_at_ms > ?)",
                    (principal.data_owner_id, name_key, file_id, now),
                ).fetchone()
                if clash is not None:
                    raise ProtocolError(409, "name_conflict")
            is_special = changes.get("is_special", int(row["is_special"]))
            if is_special:
                expire = None
            else:
                expire = int(row["committed_at_ms"]) + RETENTION_MS
            version = int(row["version"]) + 1
            conn.execute(
                "UPDATE files SET name=?, name_key=?, is_special=?, expire_at_ms=?, version=?, updated_at_ms=? "
                "WHERE id=? AND version=?",
                (name, name_key, is_special, expire, version, now, file_id, expected),
            )
            obj = conn.execute("SELECT charge_bytes FROM storage_objects WHERE id=?",
                               (row["storage_object_id"],)).fetchone()
            result = {
                "id": file_id, "name": name, "version": version,
                "size": int(row["size"]), "sha256": row["sha256"], "is_special": bool(is_special),
                "expire_at_ms": expire, "committed_at_ms": int(row["committed_at_ms"]),
                "charge_bytes": int(obj["charge_bytes"]) if obj else 0,
            }
            self._put_idem(conn, scope, principal, "PATCH", target, fingerprint, 200, result)
            self._event(conn, "file.patched", request_id=request_id, state_to="visible")
            return 200, result

        return self.db.transaction(tx)[1]

    def delete_file(self, principal, file_id: str, idem_key: str,
                    request_id: str = "req-local") -> dict:
        target = f"files/{file_id}"
        scope = self._idem_scope(principal, "DELETE", target, idem_key)
        fingerprint = _fingerprint({"file_id": file_id})
        now = self._now()

        def tx(conn):
            existing = self._check_idem(conn, scope, fingerprint)
            if existing is not None:
                return existing
            row = conn.execute("SELECT * FROM files WHERE id=? AND owner_id=?",
                               (file_id, principal.data_owner_id)).fetchone()
            if row is None:
                raise ProtocolError(404, "not_found")
            if row["state"] in ("tombstoned", "deleted", "expired"):
                result = {"file_id": file_id, "state": "tombstoned"}
                self._put_idem(conn, scope, principal, "DELETE", target, fingerprint, 202, result)
                return 202, result
            conn.execute("UPDATE files SET state='tombstoned', tombstoned_at_ms=?, updated_at_ms=? WHERE id=?",
                         (now, now, file_id))
            self.store.mark_tombstoned_in_conn(conn, row["storage_object_id"], request_id=request_id)
            conn.execute(
                "INSERT INTO file_cleanup (id, kind, file_id, object_id, state, created_at_ms, updated_at_ms) "
                "VALUES (?, 'delete', ?, ?, 'pending', ?, ?)",
                (uuid.uuid4().hex, file_id, row["storage_object_id"], now, now),
            )
            result = {"file_id": file_id, "state": "tombstoned"}
            self._put_idem(conn, scope, principal, "DELETE", target, fingerprint, 202, result)
            self._event(conn, "file.tombstoned", request_id=request_id, state_to="tombstoned")
            return 202, result

        return self.db.transaction(tx)[1]

    def cancel_upload(self, principal, upload_id: str, idem_key: str,
                      request_id: str = "req-local") -> dict:
        row = self._upload(upload_id)
        if not self._owned(row, principal):
            raise ProtocolError(404, "not_found")
        target = f"uploads/{upload_id}"
        scope = self._idem_scope(principal, "DELETE", target, idem_key)
        fingerprint = _fingerprint({"upload_id": upload_id})
        now = self._now()

        def tx(conn):
            existing = self._check_idem(conn, scope, fingerprint)
            if existing is not None:
                return existing
            upload = conn.execute("SELECT * FROM uploads WHERE id=? AND owner_id=?",
                                  (upload_id, principal.data_owner_id)).fetchone()
            if upload is None:
                raise ProtocolError(404, "not_found")
            if upload["state"] == "committed":
                raise ProtocolError(409, "already_committed")
            if upload["state"] in ("cancelled", "expired"):
                result = {"upload_id": upload_id, "state": upload["state"]}
            else:
                conn.execute("UPDATE uploads SET state='cancelling', updated_at_ms=? WHERE id=?",
                             (now, upload_id))
                conn.execute(
                    "INSERT INTO file_cleanup (id, kind, upload_id, state, created_at_ms, updated_at_ms) "
                    "VALUES (?, 'upload', ?, 'pending', ?, ?)",
                    (uuid.uuid4().hex, upload_id, now, now),
                )
                result = {"upload_id": upload_id, "state": "cancelling"}
            self._put_idem(conn, scope, principal, "DELETE", target, fingerprint, 202, result)
            return 202, result

        return self.db.transaction(tx)[1]

    # -- download / zip ------------------------------------------------
    def _file_for_read(self, principal, file_id: str) -> dict:
        row = self._file(file_id)
        if not self._owned(row, principal):
            raise ProtocolError(404, "not_found")
        if row["state"] != "visible":
            raise ProtocolError(404, "not_found")
        if self._expired(row):
            raise ProtocolError(410, "file_expired")
        return row

    def plan_download(self, principal, file_id: str, range_header: str | None,
                      if_range: str | None, *, head: bool = False) -> DownloadPlan:
        row = self._file_for_read(principal, file_id)
        obj = self.store.object(row["storage_object_id"])
        if obj is None or obj["state"] != "published":
            raise ProtocolError(404, "not_found")
        etag = f'"{row["sha256"]}"'
        selected = parse_range_header(range_header, int(row["size"]))
        if selected is not None and if_range is not None:
            if if_range != etag:
                selected = None
        self._slot(self.download_slots, "download_busy")
        try:
            lease = self.store.acquire_lease(obj["id"])
            try:
                first_len = min(penc2.BLOCK_SIZE, int(row["size"]))
                self.store.stream_lease_range(lease["lease_id"], _Discard(), 0, first_len)
            except BaseException:
                self.store.release_lease(lease["lease_id"])
                raise
        except BaseException:
            self.download_slots.release()
            raise
        if selected is None:
            start = 0
            end = max(0, int(row["size"]) - 1)
            status = 200
        else:
            start, end = selected
            status = 206
        return DownloadPlan(
            file_id=row["id"], name=row["name"], size=int(row["size"]), sha256=row["sha256"],
            lease_id=lease["lease_id"], object_id=obj["id"], status=status,
            start=start, end=end, etag=etag,
        )

    def release_download(self, plan: DownloadPlan) -> None:
        try:
            self.store.release_lease(plan.lease_id)
        except Exception:  # noqa: BLE001 - best-effort release
            pass
        try:
            self.download_slots.release()
        except ValueError:
            pass

    def plan_zip(self, principal, ids: list[str]) -> ZipPlan:
        if not isinstance(ids, list) or not ids or len(ids) > MAX_ZIP_ITEMS:
            raise ProtocolError(422, "zip_ids_invalid")
        if len(set(ids)) != len(ids):
            raise ProtocolError(422, "zip_duplicate_ids")
        self._slot(self.reprocess, "reprocess_busy")
        self._slot(self.download_slots, "download_busy")
        rows = []
        total = 0
        for file_id in ids:
            if not isinstance(file_id, str):
                raise ProtocolError(422, "zip_ids_invalid")
            row = self._file_for_read(principal, file_id)
            obj = self.store.object(row["storage_object_id"])
            if obj is None or obj["state"] != "published":
                raise ProtocolError(404, "not_found")
            total += int(row["size"])
            if total > MAX_ZIP_BYTES:
                raise ProtocolError(422, "zip_too_large")
            rows.append(row)
        used: set[str] = set()
        entries: list[ZipEntry] = []
        leases = []
        try:
            for row in rows:
                obj = self.store.object(row["storage_object_id"])
                lease = self.store.acquire_lease(obj["id"])
                leases.append(lease["lease_id"])
                name = self._zip_name(row["name"], used)
                first_len = min(penc2.BLOCK_SIZE, int(row["size"]))
                self.store.stream_lease_range(lease["lease_id"], _Discard(), 0, first_len)
                entries.append(ZipEntry(name=name, size=int(row["size"]),
                                        lease_id=lease["lease_id"], object_id=obj["id"]))
        except BaseException:
            for lease_id in leases:
                try:
                    self.store.release_lease(lease_id)
                except Exception:
                    pass
            self._release_slots()
            raise
        return ZipPlan(entries=entries)

    @staticmethod
    def _zip_name(name: str, used: set[str]) -> str:
        candidate = Path(name).name or "file"
        if candidate in (".", "..") or "\x00" in candidate:
            candidate = "file"
        base = candidate
        index = 2
        while candidate in used:
            stem = Path(base).stem
            suffix = Path(base).suffix
            candidate = f"{stem} ({index}){suffix}"
            index += 1
        used.add(candidate)
        return candidate

    def release_zip(self, plan: ZipPlan) -> None:
        for entry in plan.entries:
            try:
                self.store.release_lease(entry.lease_id)
            except Exception:
                pass
        self._release_slots()

    def _release_slots(self) -> None:
        for sem in (self.reprocess, self.download_slots):
            try:
                sem.release()
            except ValueError:
                pass

    def stream_zip_entry(self, entry: ZipEntry, sink) -> None:
        self.store.stream_lease_range(entry.lease_id, sink, 0, entry.size)

    # -- background processing ----------------------------------------
    def process_next(self, request_id: str = "req-worker") -> bool:
        if not self.reprocess.acquire(blocking=False):
            return False
        try:
            job = self.db.query_one(
                "SELECT id FROM jobs WHERE state IN ('queued','prepared','committing') ORDER BY created_at_ms LIMIT 1"
            )
            if job is not None:
                self._process_job(job["id"], request_id)
                return True
            cleanup = self.db.query_one(
                "SELECT id FROM file_cleanup WHERE state IN ('pending','running','failed') ORDER BY created_at_ms LIMIT 1"
            )
            if cleanup is not None:
                self._process_cleanup(cleanup["id"], request_id)
                return True
            return False
        finally:
            self.reprocess.release()

    def _process_job(self, job_id: str, request_id: str) -> None:
        now = self._now()
        claimed = self.db.transaction(lambda conn: (
            conn.execute(
                "UPDATE jobs SET state='running', lease_instance=?, lease_pid=?, lease_deadline_ms=?, "
                "attempts=attempts+1, updated_at_ms=? WHERE id=? AND state IN ('queued','prepared','committing')",
                (self.instance_id, self.owner_pid, now + JOB_LEASE_MS, now, job_id),
            ),
            conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone(),
        ))[1]
        if claimed is None:
            return
        job = {k: claimed[k] for k in claimed.keys()}
        upload = self._upload(job["upload_id"])
        if upload is None:
            self._fail_job(job_id, "upload_missing")
            return
        if not self.authorizer(job["owner_id"], int(job["owner_epoch"])):
            self._fail_job(job_id, "authorization_invalid")
            return
        try:
            if job["state"] in ("queued", "running") or not upload.get("output_object_id"):
                self._prepare_job(job, upload, request_id)
                job = self._job(job_id) or job
                upload = self._upload(job["upload_id"])
            if job["state"] in ("prepared", "committing", "running") and upload.get("output_object_id"):
                self._commit_job(job, upload, request_id)
        except ProtocolError as exc:
            self._fail_job(job_id, exc.code)
        except (QuotaExceeded, PhysicalSpaceError):
            self._fail_job(job_id, "capacity")
        except (StorageError, penc2.Penc2Error, KeyStoreError, OSError):
            self._fail_job(job_id, "storage_failure")

    def _prepare_job(self, job: dict, upload: dict, request_id: str) -> None:
        chunks = [dict(row) for row in self.db.query_all(
            "SELECT * FROM chunks WHERE upload_id=? AND state='stored' ORDER BY idx", (job["upload_id"],)
        )]
        if len(chunks) != int(upload["total_chunks"]):
            raise ProtocolError(409, "chunks_missing")
        size = int(upload["size"])
        charge = alloc_bytes(penc2.ciphertext_size(size))
        output_res_id = upload.get("output_reservation_id")
        if output_res_id:
            existing_res = self.quota.get(output_res_id)
            if existing_res is None or existing_res["state"] not in ("reserved", "consumed"):
                raise ProtocolError(409, "output_reservation_lost")
            output_res = existing_res
        else:
            output_res = self.db.transaction(lambda conn: carve_child_in_conn(
                conn, parent_id=upload["reservation_id"], amount=charge, owner_type="output",
                owner_id=upload["id"], operation_key=f"output:{upload['id']}", request_id=request_id,
            ))
            self.db.transaction(lambda conn: conn.execute(
                "UPDATE uploads SET output_reservation_id=?, updated_at_ms=? WHERE id=?",
                (output_res["id"], self._now(), upload["id"]),
            ))
        object_id = uuid.uuid5(uuid.NAMESPACE_URL, f"pcloud-output:upload:{upload['id']}").hex
        existing_obj = self.store.object(object_id)
        if existing_obj is not None and existing_obj["state"] == "durable":
            self.db.transaction(lambda conn: (
                conn.execute("UPDATE jobs SET state='prepared', progress_bytes=?, sha256=?, updated_at_ms=? WHERE id=?",
                             (size, existing_obj["sha256"], self._now(), job["id"])),
                conn.execute("UPDATE uploads SET state='prepared', output_object_id=?, sha256_actual=?, updated_at_ms=? WHERE id=?",
                             (object_id, existing_obj["sha256"], self._now(), upload["id"])),
            ))
            return
        if existing_obj is not None:
            # A previous attempt left a non-durable output (writing/failed). Clean
            # its staging/final files and accounting; this job is not retried with
            # the same output identity.
            self.store.discard_prepared(object_id, output_res["id"], request_id=request_id)
            raise ProtocolError(409, "output_incomplete")
        binding = os.urandom(16)
        reader = _ChunkReader(self, upload["id"], chunks)
        obj = self.store.prepare_output(
            reader, size, binding_id=binding, reservation_id=output_res["id"],
            sha256_declared=upload["sha256_declared"], operation_key=f"upload:{upload['id']}",
        )
        self.db.transaction(lambda conn: (
            conn.execute("UPDATE jobs SET state='prepared', progress_bytes=?, sha256=?, updated_at_ms=? WHERE id=?",
                         (size, obj["sha256"], self._now(), job["id"])),
            conn.execute("UPDATE uploads SET state='prepared', output_object_id=?, sha256_actual=?, updated_at_ms=? WHERE id=?",
                         (obj["id"], obj["sha256"], self._now(), upload["id"])),
            self._event(conn, "job.prepared", request_id=request_id, object_id=obj["id"],
                        state_to="prepared", bytes=size),
        ))
        self._fault("job_prepared")

    def _commit_job(self, job: dict, upload: dict, request_id: str) -> None:
        object_id = upload.get("output_object_id")
        if not object_id:
            raise ProtocolError(409, "output_missing")
        obj = self.store.object(object_id)
        if obj is None or obj["state"] not in ("durable", "published"):
            raise ProtocolError(409, "output_not_prepared")
        if not self.authorizer(job["owner_id"], int(job["owner_epoch"])):
            raise ProtocolError(403, "authorization_invalid")
        if upload["state"] == "committed":
            return
        now = self._now()
        sha = obj["sha256"]
        size = int(upload["size"])

        def tx(conn):
            self._assert_authorized_in_conn(conn, upload["owner_id"], int(job["owner_epoch"]))
            current_upload = conn.execute("SELECT * FROM uploads WHERE id=?", (upload["id"],)).fetchone()
            if current_upload is None or current_upload["state"] != "prepared":
                if current_upload is not None and current_upload["state"] == "committed":
                    return
                raise ProtocolError(409, "upload_not_prepared")
            current_job = conn.execute("SELECT * FROM jobs WHERE id=?", (job["id"],)).fetchone()
            if current_job is None or current_job["state"] not in ("prepared", "committing", "running"):
                raise ProtocolError(409, "job_not_prepared")
            if upload["collision_action"] == "replace":
                target = conn.execute(
                    "SELECT * FROM files WHERE id=? AND owner_id=? AND state='visible'",
                    (upload["replace_file_id"], upload["owner_id"]),
                ).fetchone()
                if target is None or int(target["version"]) != int(upload["replace_version"]):
                    raise ProtocolError(409, "version_conflict")
                if self._now() >= int(target["expire_at_ms"]) if target["expire_at_ms"] is not None else False:
                    raise ProtocolError(410, "target_expired")
                file_id = target["id"]
                version = int(target["version"]) + 1
                old_object = target["storage_object_id"]
                self.store.publish_prepared_in_conn(conn, object_id, upload["output_reservation_id"], sha,
                                                    request_id=request_id)
                conn.execute(
                    "UPDATE files SET name=?, name_key=?, version=?, size=?, sha256=?, is_special=0, "
                    "state='visible', storage_object_id=?, committed_at_ms=?, expire_at_ms=?, "
                    "tombstoned_at_ms=NULL, updated_at_ms=? WHERE id=? AND version=?",
                    (upload["name"], upload["name_key"], version, size, sha, object_id, now,
                     now + RETENTION_MS, now, file_id, int(target["version"])),
                )
                self.store.mark_tombstoned_in_conn(conn, old_object, request_id=request_id)
                conn.execute(
                    "INSERT INTO file_cleanup (id, kind, object_id, state, created_at_ms, updated_at_ms) "
                    "VALUES (?, 'delete', ?, 'pending', ?, ?)",
                    (uuid.uuid4().hex, old_object, now, now),
                )
            else:
                name = upload["name"]
                name_key = upload["name_key"]
                clash = conn.execute(
                    "SELECT id FROM files WHERE owner_id=? AND name_key=? AND state='visible' "
                    "AND (expire_at_ms IS NULL OR expire_at_ms > ?)",
                    (upload["owner_id"], name_key, now),
                ).fetchone()
                if upload["collision_action"] == "keep_both" and clash is not None:
                    index = 2
                    while True:
                        candidate = f"{Path(name).stem} ({index}){Path(name).suffix}"
                        candidate_key = candidate.casefold()
                        found = conn.execute(
                            "SELECT id FROM files WHERE owner_id=? AND name_key=? AND state='visible' "
                            "AND (expire_at_ms IS NULL OR expire_at_ms > ?)",
                            (upload["owner_id"], candidate_key, now),
                        ).fetchone()
                        if found is None:
                            name, name_key = candidate, candidate_key
                            break
                        index += 1
                elif clash is not None:
                    raise ProtocolError(409, "name_conflict")
                file_id = uuid.uuid4().hex
                version = 1
                self.store.publish_prepared_in_conn(conn, object_id, upload["output_reservation_id"], sha,
                                                    request_id=request_id)
                conn.execute(
                    "INSERT INTO files (id, owner_id, name, name_key, version, size, sha256, is_special, "
                    "state, storage_object_id, created_at_ms, committed_at_ms, expire_at_ms, updated_at_ms) "
                    "VALUES (?,?,?,?,?,?,?,0,'visible',?,?,?,?,?)",
                    (file_id, upload["owner_id"], name, name_key, version, size, sha, object_id,
                     now, now, now + RETENTION_MS, now),
                )
            conn.execute(
                "UPDATE jobs SET state='committed', progress_bytes=?, file_id=?, sha256=?, finished_at_ms=?, "
                "updated_at_ms=?, lease_instance=NULL, lease_pid=NULL, lease_deadline_ms=NULL WHERE id=?",
                (size, file_id, sha, now, now, job["id"]),
            )
            conn.execute(
                "UPDATE uploads SET state='committed', file_id=?, sha256_actual=?, updated_at_ms=? WHERE id=?",
                (file_id, sha, now, upload["id"]),
            )
            conn.execute(
                "INSERT INTO file_cleanup (id, kind, upload_id, state, created_at_ms, updated_at_ms) "
                "VALUES (?, 'chunk', ?, 'pending', ?, ?)",
                (uuid.uuid4().hex, upload["id"], now, now),
            )
            self._event(conn, "job.committed", request_id=request_id, object_id=object_id,
                        state_to="committed", bytes=size)

        self._fault("job_before_commit")
        self.db.transaction(tx)
        self._fault("job_committed")

    def _fail_job(self, job_id: str, code: str) -> None:
        now = self._now()

        def tx(conn):
            job = conn.execute("SELECT * FROM jobs WHERE id=?", (job_id,)).fetchone()
            if job is None or job["state"] in ("committed", "failed", "cancelled"):
                return
            conn.execute(
                "UPDATE jobs SET state='failed', error_code=?, updated_at_ms=?, lease_instance=NULL, "
                "lease_pid=NULL, lease_deadline_ms=NULL WHERE id=?",
                (code, now, job_id),
            )
            conn.execute("UPDATE uploads SET state='failed', error_code=?, updated_at_ms=? WHERE id=?",
                         (code, now, job["upload_id"]))
            upload = conn.execute("SELECT output_object_id, output_reservation_id FROM uploads WHERE id=?",
                                  (job["upload_id"],)).fetchone()
            if upload is not None:
                conn.execute(
                    "INSERT INTO file_cleanup (id, kind, upload_id, object_id, state, created_at_ms, updated_at_ms) "
                    "VALUES (?, 'upload', ?, ?, 'pending', ?, ?)",
                    (uuid.uuid4().hex, job["upload_id"], upload["output_object_id"], now, now),
                )
            self._event(conn, "job.failed", state_to="failed", result="error", error_code=code)

        self.db.transaction(tx)

    # -- cleanup / recovery -------------------------------------------
    def _process_cleanup(self, cleanup_id: str, request_id: str) -> None:
        row = self.db.query_one("SELECT * FROM file_cleanup WHERE id=?", (cleanup_id,))
        if row is None:
            return
        self.db.execute("UPDATE file_cleanup SET state='running', attempts=attempts+1, updated_at_ms=? WHERE id=?",
                        (self._now(), cleanup_id))
        try:
            if row["kind"] == "chunk":
                self._cleanup_upload_chunks(row["upload_id"], request_id, cancel_upload=False)
            elif row["kind"] == "upload":
                self._cleanup_upload_chunks(row["upload_id"], request_id, cancel_upload=True)
            elif row["kind"] in ("delete", "expire"):
                self._cleanup_object(row["object_id"], row["file_id"], request_id)
            self.db.execute("UPDATE file_cleanup SET state='done', updated_at_ms=? WHERE id=?",
                            (self._now(), cleanup_id))
        except (ReclaimError, LeaseError, StorageError, OSError):
            self.db.execute("UPDATE file_cleanup SET state='pending', error_code='retry', updated_at_ms=? WHERE id=?",
                            (self._now(), cleanup_id))

    def _cleanup_upload_chunks(self, upload_id: str, request_id: str, *, cancel_upload: bool) -> None:
        chunks = [dict(r) for r in self.db.query_all(
            "SELECT * FROM chunks WHERE upload_id=? AND state IN ('stored','writing','failed')", (upload_id,)
        )]
        for chunk in chunks:
            failed = self._delete_chunk_copies(Path(chunk["path"]))
            if failed:
                def retain(conn, chunk=chunk, failed=failed):
                    for copy in failed:
                        self._add_chunk_debt(conn, chunk, copy)
                    # Keep the original state: a stored chunk still owns used bytes
                    # and must not be downgraded to failed/deleted before cleanup.
                self.db.transaction(retain)
                raise StorageError("chunk cleanup pending")
            self._finish_chunk_delete(chunk, request_id)
        upload = self._upload(upload_id)
        if upload is not None and upload.get("output_object_id"):
            obj = self.store.object(upload["output_object_id"])
            if obj is not None and obj["state"] in ("durable", "failed"):
                self.store.discard_prepared(obj["id"], upload.get("output_reservation_id") or "", request_id=request_id)
        elif upload is not None and upload.get("output_reservation_id"):
            def release_output(conn):
                try:
                    cancel_child_to_parent_in_conn(conn, upload["output_reservation_id"],
                                                   request_id=request_id, reason="failed_output")
                except StorageError:
                    pass
            self.db.transaction(release_output)
        if upload is not None:
            def finalize(conn):
                parent = conn.execute("SELECT state FROM reservations WHERE id=?",
                                      (upload["reservation_id"],)).fetchone()
                if parent is not None and parent["state"] == "reserved":
                    cancel_in_conn(conn, upload["reservation_id"], request_id=request_id, reason="upload_cleanup")
                if cancel_upload:
                    conn.execute("UPDATE uploads SET state='cancelled', updated_at_ms=? WHERE id=? AND state IN "
                                 "('cancelling','expiring','failed')", (self._now(), upload_id))
                    self._event(conn, "upload.cancelled", request_id=request_id, object_id=upload_id,
                                state_to="cancelled")
            self.db.transaction(finalize)

    def _cleanup_object(self, object_id: str | None, file_id: str | None, request_id: str) -> None:
        if object_id:
            obj = self.store.object(object_id)
            if obj is not None and obj["state"] in ("tombstoned", "reclaim_pending"):
                try:
                    self.store.reclaim(object_id, request_id=request_id)
                except ReclaimError:
                    raise
        if file_id:
            self.db.execute(
                "UPDATE files SET state='deleted', updated_at_ms=? WHERE id=? AND state IN ('tombstoned','expired')",
                (self._now(), file_id),
            )

    def expire_due(self) -> int:
        """Mark expired uploads/files with a fresh in-transaction CAS.

        A snapshot selected outside the transaction is only a candidate list; the
        transaction re-reads expiry/state so a chunk renewal, special-toggle or
        completed upload cannot be expired from a stale snapshot.
        """
        now = self._now()
        changed = 0
        candidates = [r["id"] for r in self.db.query_all(
            "SELECT id FROM uploads WHERE state='active' AND expires_at_ms <= ?", (now,)
        )]
        for upload_id in candidates:
            def tx(conn, upload_id=upload_id):
                current = conn.execute(
                    "SELECT state, expires_at_ms FROM uploads WHERE id=?", (upload_id,)
                ).fetchone()
                if current is None or current["state"] != "active" or int(current["expires_at_ms"]) > now:
                    return False
                cur = conn.execute(
                    "UPDATE uploads SET state='expiring', updated_at_ms=? "
                    "WHERE id=? AND state='active' AND expires_at_ms <= ?",
                    (now, upload_id, now),
                )
                if cur.rowcount != 1:
                    return False
                conn.execute(
                    "INSERT INTO file_cleanup (id, kind, upload_id, state, created_at_ms, updated_at_ms) "
                    "VALUES (?, 'upload', ?, 'pending', ?, ?)",
                    (uuid.uuid4().hex, upload_id, now, now),
                )
                return True
            if self.db.transaction(tx):
                changed += 1
        file_candidates = [r["id"] for r in self.db.query_all(
            "SELECT id FROM files WHERE state='visible' AND expire_at_ms IS NOT NULL AND expire_at_ms <= ?",
            (now,),
        )]
        for file_id in file_candidates:
            def tx(conn, file_id=file_id):
                current = conn.execute(
                    "SELECT state, expire_at_ms, storage_object_id FROM files WHERE id=?", (file_id,)
                ).fetchone()
                if current is None or current["state"] != "visible" or current["expire_at_ms"] is None \
                        or int(current["expire_at_ms"]) > now:
                    return False
                cur = conn.execute(
                    "UPDATE files SET state='expired', updated_at_ms=? "
                    "WHERE id=? AND state='visible' AND expire_at_ms IS NOT NULL AND expire_at_ms <= ?",
                    (now, file_id, now),
                )
                if cur.rowcount != 1:
                    return False
                self.store.mark_tombstoned_in_conn(conn, current["storage_object_id"])
                conn.execute(
                    "INSERT INTO file_cleanup (id, kind, file_id, object_id, state, created_at_ms, updated_at_ms) "
                    "VALUES (?, 'expire', ?, ?, 'pending', ?, ?)",
                    (uuid.uuid4().hex, file_id, current["storage_object_id"], now, now),
                )
                return True
            if self.db.transaction(tx):
                changed += 1
        return changed

    def recover(self, request_id: str = "req-recover") -> dict:
        now = self._now()
        summary = {"chunks": 0, "jobs": 0, "uploads": 0, "cleanup": 0}
        for chunk in [dict(r) for r in self.db.query_all(
            "SELECT c.*, u.state upload_state, u.expires_at_ms, u.reservation_id parent_reservation "
            "FROM chunks c JOIN uploads u ON u.id=c.upload_id WHERE c.state='writing'"
        )]:
            if self._verify_chunk_file(chunk) and chunk["upload_state"] == "active" and now < int(chunk["expires_at_ms"]):
                def confirm(conn, chunk=chunk):
                    try:
                        consume_in_conn(conn, chunk["reservation_id"], int(chunk["charge_bytes"]), request_id=request_id)
                    except StorageError:
                        pass
                    conn.execute("UPDATE chunks SET state='stored', updated_at_ms=? WHERE upload_id=? AND idx=? AND state='writing'",
                                 (now, chunk["upload_id"], chunk["idx"]))
                    self._event(conn, "upload.chunk_recovered", request_id=request_id,
                                object_id=chunk["upload_id"], state_to="stored")
                self.db.transaction(confirm)
            else:
                self.abort_chunk({
                    "upload_id": chunk["upload_id"], "idx": chunk["idx"],
                    "reservation_id": chunk["reservation_id"], "path": chunk["path"],
                    "existing": False, "charge": chunk["charge_bytes"],
                }, request_id=request_id)
            summary["chunks"] += 1
        for chunk in [dict(r) for r in self.db.query_all(
            "SELECT * FROM chunks WHERE state='failed'"
        )]:
            path = Path(chunk["path"])
            if not self._chunk_residue(path):
                continue
            failed = self._delete_chunk_copies(path)
            if failed:
                def retain(conn, chunk=chunk, failed=failed):
                    for copy in failed:
                        self._add_chunk_debt(conn, chunk, copy)
                    conn.execute("UPDATE chunks SET state='failed', updated_at_ms=? WHERE upload_id=? AND idx=?",
                                 (now, chunk["upload_id"], chunk["idx"]))
                self.db.transaction(retain)
            else:
                self._finish_chunk_delete(chunk, request_id)
            summary["chunks"] += 1
        for job in [dict(r) for r in self.db.query_all("SELECT * FROM jobs WHERE state='running'")]:
            if job["lease_pid"] is not None and _pid_state(int(job["lease_pid"])) == PID_DEAD:
                self.db.execute(
                    "UPDATE jobs SET state='queued', lease_instance=NULL, lease_pid=NULL, lease_deadline_ms=NULL, "
                    "updated_at_ms=? WHERE id=? AND state='running'", (now, job["id"]),
                )
                summary["jobs"] += 1
        for upload in [dict(r) for r in self.db.query_all(
            "SELECT * FROM uploads WHERE state='active' AND expires_at_ms <= ?", (now,)
        )]:
            self.db.execute("UPDATE uploads SET state='expiring', updated_at_ms=? WHERE id=?", (now, upload["id"]))
            self.db.execute(
                "INSERT INTO file_cleanup (id, kind, upload_id, state, created_at_ms, updated_at_ms) "
                "VALUES (?, 'upload', ?, 'pending', ?, ?)",
                (uuid.uuid4().hex, upload["id"], now, now),
            )
            summary["uploads"] += 1
        for file_row in [dict(r) for r in self.db.query_all(
            "SELECT * FROM files WHERE state='visible' AND expire_at_ms IS NOT NULL AND expire_at_ms <= ?",
            (now,),
        )]:
            self.db.transaction(lambda conn, file_row=file_row: (
                conn.execute("UPDATE files SET state='expired', updated_at_ms=? WHERE id=?",
                             (now, file_row["id"])),
                self.store.mark_tombstoned_in_conn(conn, file_row["storage_object_id"]),
                conn.execute(
                    "INSERT INTO file_cleanup (id, kind, file_id, object_id, state, created_at_ms, updated_at_ms) "
                    "VALUES (?, 'expire', ?, ?, 'pending', ?, ?)",
                    (uuid.uuid4().hex, file_row["id"], file_row["storage_object_id"], now, now),
                ),
            ))
        for cleanup in [dict(r) for r in self.db.query_all(
            "SELECT id FROM file_cleanup WHERE state IN ('pending','running','failed')"
        )]:
            self._process_cleanup(cleanup["id"], request_id)
            summary["cleanup"] += 1
        return summary

    def rss_observation(self) -> dict:
        try:
            import resource
            return {"maxrss": int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)}
        except Exception:  # noqa: BLE001
            return {"maxrss": None}
