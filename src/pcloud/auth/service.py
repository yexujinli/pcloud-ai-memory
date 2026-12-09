"""Argon2id credentials, server-side sessions and revocable authorization epochs.

Design boundaries:
- password hashes are Argon2id (19 MiB / t=2 / p=1) via argon2-cffi;
- password verification and hashing are serialized by a bounded single-slot gate;
- browser session tokens are random and only their SHA-256 digest is stored;
- every login creates its own session row and its own authorization epoch, so
  logging out one session cannot revoke another;
- publication checks the same files.db rows in the existing serial executor.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from ..config import REAUTH_WINDOW_MS, Config
from ..db.engine import Database
from .turnstile import TurnstileVerifier

PASSWORD_MEMORY_KIB = 19_456
PASSWORD_TIME_COST = 2
PASSWORD_PARALLELISM = 1
PASSWORD_MIN_BYTES = 12
PASSWORD_MAX_BYTES = 1024
SESSION_TTL_MS = 12 * 3_600_000
LOGIN_CHALLENGE_TTL_MS = 300_000
MAX_CHALLENGES = 256
MAX_SESSIONS = 128
LOGIN_BODY_LIMIT = 16 * 1024

GLOBAL_RATE_PER_MINUTE = 10
GLOBAL_RATE_BURST = 3
SOURCE_RATE_PER_MINUTE = 5
SOURCE_RATE_BURST = 2
CHALLENGE_RATE_PER_MINUTE = 30
CHALLENGE_RATE_BURST = 10
TRUSTED_SOURCE = False  # no proxy chain is trusted in this stage


class AuthFailure(Exception):
    def __init__(self, status: int, code: str, *, retry_after: int | None = None) -> None:
        super().__init__(code)
        self.status = status
        self.code = code
        self.retry_after = retry_after


@dataclass(frozen=True)
class Credential:
    owner_id: str
    password_hash: str
    password_version: int


@dataclass(frozen=True)
class Session:
    id: str
    owner_id: str
    epoch: int
    created_at_ms: int
    expires_at_ms: int
    revoked_at_ms: int | None
    password_version: int
    reauth_at_ms: int | None
    generation: int = 1


@dataclass(frozen=True)
class LoginResult:
    token: str
    csrf_token: str
    session: Session


def _now_ms() -> int:
    return int(time.time() * 1000)


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _validate_password(password: str) -> None:
    if not isinstance(password, str):
        raise AuthFailure(422, "password_invalid")
    raw = password.encode("utf-8")
    if len(raw) < PASSWORD_MIN_BYTES or len(raw) > PASSWORD_MAX_BYTES:
        raise AuthFailure(422, "password_length_invalid")
    if "\x00" in password or "\r" in password or "\n" in password:
        raise AuthFailure(422, "password_invalid")
    if not password.strip():
        raise AuthFailure(422, "password_invalid")


class BoundedHasher:
    """One active Argon2 operation, at most two waiters, 5 s start deadline."""

    def __init__(self, *, wait_timeout_s: float = 5.0) -> None:
        self._condition = threading.Condition()
        self._active = 0
        self._waiting = 0
        self._wait_timeout_s = wait_timeout_s
        self.total_runs = 0
        self.max_active = 0

    def run(self, fn):
        with self._condition:
            if self._active >= 1 and self._waiting >= 2:
                raise AuthFailure(503, "hash_busy", retry_after=1)
            self._waiting += 1
            deadline = time.monotonic() + self._wait_timeout_s
            try:
                while self._active >= 1:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise AuthFailure(503, "hash_busy", retry_after=1)
                    self._condition.wait(remaining)
                self._active = 1
                self.max_active = max(self.max_active, self._active)
            finally:
                self._waiting -= 1
        try:
            self.total_runs += 1
            return fn()
        finally:
            with self._condition:
                self._active = 0
                self._condition.notify_all()


class TokenBucket:
    def __init__(self, capacity: int, per_minute: int, *, clock=_now_ms) -> None:
        self.capacity = capacity
        self.rate_per_ms = per_minute / 60_000.0
        self.clock = clock
        self.tokens = float(capacity)
        self.updated = clock()

    def allow(self) -> tuple[bool, int]:
        now = self.clock()
        self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate_per_ms)
        self.updated = now
        if self.tokens < 1:
            missing = (1 - self.tokens) / self.rate_per_ms
            return False, max(1, int((missing + 999) // 1000))
        self.tokens -= 1
        return True, 0


class RateLimiter:
    def __init__(
        self,
        *,
        clock=_now_ms,
        trusted_source: bool = TRUSTED_SOURCE,
        global_per_minute: int = GLOBAL_RATE_PER_MINUTE,
        global_burst: int = GLOBAL_RATE_BURST,
        source_per_minute: int = SOURCE_RATE_PER_MINUTE,
        source_burst: int = SOURCE_RATE_BURST,
    ) -> None:
        self.clock = clock
        self.trusted_source = trusted_source
        self._source_per_minute = source_per_minute
        self._source_burst = source_burst
        self._global = TokenBucket(global_burst, global_per_minute, clock=clock)
        self._sources: dict[str, tuple[TokenBucket, int]] = {}
        self._lock = threading.Lock()

    def check(self, source: str) -> None:
        with self._lock:
            ok, retry = self._global.allow()
            if not ok:
                raise AuthFailure(429, "rate_limited", retry_after=retry)
            if not self.trusted_source:
                return
            now = self.clock()
            bucket, seen = self._sources.get(
                source,
                (TokenBucket(self._source_burst, self._source_per_minute, clock=self.clock), now),
            )
            self._sources[source] = (bucket, now)
            if len(self._sources) > 64:
                for key in [k for k, (_, ts) in self._sources.items() if now - ts > 3_600_000][:32]:
                    self._sources.pop(key, None)
            ok, retry = bucket.allow()
            if not ok:
                raise AuthFailure(429, "rate_limited", retry_after=retry)


class AuthService:
    OWNER_ID = "owner"

    def __init__(
        self,
        cfg: Config,
        db: Database,
        *,
        verifier: TurnstileVerifier | None,
        clock=_now_ms,
        trusted_source: bool = False,
        hasher: BoundedHasher | None = None,
    ) -> None:
        self.cfg = cfg
        self.db = db
        self.verifier = verifier
        self.clock = clock
        self.hasher = hasher or BoundedHasher()
        self.rate = RateLimiter(clock=clock, trusted_source=trusted_source)
        self.challenge_rate = RateLimiter(
            clock=clock,
            trusted_source=trusted_source,
            global_per_minute=CHALLENGE_RATE_PER_MINUTE,
            global_burst=CHALLENGE_RATE_BURST,
            source_per_minute=CHALLENGE_RATE_PER_MINUTE,
            source_burst=CHALLENGE_RATE_BURST,
        )
        self._argon = PasswordHasher(
            time_cost=PASSWORD_TIME_COST, memory_cost=PASSWORD_MEMORY_KIB,
            parallelism=PASSWORD_PARALLELISM, hash_len=32, salt_len=16,
        )

    # -- initialization -------------------------------------------------
    def initialized(self) -> bool:
        return self.db.query_one("SELECT 1 FROM auth_credentials WHERE owner_id=?", (self.OWNER_ID,)) is not None

    def credential(self) -> Credential | None:
        row = self.db.query_one("SELECT * FROM auth_credentials WHERE owner_id=?", (self.OWNER_ID,))
        if row is None:
            return None
        return Credential(row["owner_id"], row["password_hash"], int(row["password_version"]))

    def _generation(self) -> int:
        row = self.db.query_one("SELECT generation FROM auth_state WHERE owner_id=?", (self.OWNER_ID,))
        return int(row["generation"]) if row else 0

    def initialize_password(self, password: str) -> None:
        _validate_password(password)
        if self.initialized():
            raise AuthFailure(409, "already_initialized")
        encoded = self.hasher.run(lambda: self._argon.hash(password))
        now = self.clock()
        try:
            def tx(conn):
                conn.execute(
                    "INSERT INTO auth_credentials (owner_id, password_hash, password_version, initialized_at_ms, updated_at_ms) "
                    "VALUES (?,?,?,?,?)",
                    (self.OWNER_ID, encoded, 1, now, now),
                )
                conn.execute("INSERT INTO auth_state (owner_id, generation, updated_at_ms) VALUES (?,1,?)",
                             (self.OWNER_ID, now))
            self.db.transaction(tx)
        except sqlite3.IntegrityError:
            raise AuthFailure(409, "already_initialized")
        self._cleanup(now)

    def _verify_password(self, password: str, encoded: str) -> bool:
        try:
            return bool(self.hasher.run(lambda: self._argon.verify(encoded, password)))
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False

    # -- challenge / login ---------------------------------------------
    def create_challenge(self, source: str) -> dict[str, object]:
        self.challenge_rate.check(source)
        now = self.clock()
        self._cleanup(now)
        nonce = secrets.token_urlsafe(32)
        challenge_id = uuid.uuid4().hex
        self.db.transaction(lambda conn: conn.execute(
            "INSERT INTO auth_challenges (id, nonce_sha256, created_at_ms, expires_at_ms, source_hash) "
            "VALUES (?,?,?,?,?)",
            (challenge_id, _sha256_text(nonce), now, now + LOGIN_CHALLENGE_TTL_MS, _sha256_text(source)),
        ))
        count = self.db.query_one("SELECT COUNT(*) c FROM auth_challenges WHERE used_at_ms IS NULL")["c"]
        if count > MAX_CHALLENGES:
            self.db.execute(
                "DELETE FROM auth_challenges WHERE id IN (SELECT id FROM auth_challenges WHERE used_at_ms IS NULL "
                "ORDER BY created_at_ms LIMIT ?)", (count - MAX_CHALLENGES,),
            )
        return {"challenge_id": challenge_id, "nonce": nonce, "expires_at_ms": now + LOGIN_CHALLENGE_TTL_MS}

    def login(self, *, password: str, challenge_id: str, nonce: str, turnstile_token: str,
              source: str, now_ms: int | None = None) -> LoginResult:
        turnstile_required = self.cfg.turnstile_required
        if turnstile_required and self.verifier is None:
            raise AuthFailure(503, "turnstile_unconfigured")
        now = self.clock() if now_ms is None else now_ms
        self.rate.check(source)
        self._cleanup(now)
        challenge = self.db.query_one("SELECT * FROM auth_challenges WHERE id=?", (challenge_id,))
        if challenge is None or challenge["used_at_ms"] is not None or int(challenge["expires_at_ms"]) <= now:
            raise AuthFailure(401, "login_failed")
        if not hmac.compare_digest(challenge["nonce_sha256"], _sha256_text(nonce)):
            raise AuthFailure(401, "login_failed")
        cred = self.credential()
        if cred is None:
            raise AuthFailure(401, "login_failed")
        generation = self._generation()
        if generation <= 0:
            raise AuthFailure(401, "login_failed")
        if turnstile_required:
            if not turnstile_token or len(turnstile_token) > 2048:
                raise AuthFailure(401, "login_failed")
            result = self.verifier.verify(
                token=turnstile_token, remote_ip=source, nonce=nonce, now_ms=now,
            )
            if not result.success:
                raise AuthFailure(401, "turnstile_failed")
        if not self._verify_password(password, cred.password_hash):
            raise AuthFailure(401, "login_failed")
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        session_id = uuid.uuid4().hex
        epoch = secrets.randbits(62) + 1
        password_version = cred.password_version

        def tx(conn: sqlite3.Connection):
            commit_now = self.clock()
            used = conn.execute(
                "UPDATE auth_challenges SET used_at_ms=? WHERE id=? AND used_at_ms IS NULL AND expires_at_ms>?",
                (commit_now, challenge_id, commit_now),
            )
            if used.rowcount != 1:
                raise AuthFailure(401, "login_failed")
            if turnstile_required:
                try:
                    conn.execute(
                        "INSERT INTO turnstile_tokens (token_sha256, challenge_id, consumed_at_ms) VALUES (?,?,?)",
                        (_sha256_text(turnstile_token), challenge_id, commit_now),
                    )
                except sqlite3.IntegrityError:
                    raise AuthFailure(401, "turnstile_replayed")
            current = conn.execute(
                "SELECT password_version FROM auth_credentials WHERE owner_id=?", (self.OWNER_ID,)
            ).fetchone()
            state = conn.execute("SELECT generation FROM auth_state WHERE owner_id=?",
                                 (self.OWNER_ID,)).fetchone()
            if (current is None or int(current["password_version"]) != password_version
                    or state is None or int(state["generation"]) != generation):
                raise AuthFailure(401, "login_failed")
            expires = commit_now + SESSION_TTL_MS
            conn.execute(
                "INSERT INTO authorization_epochs (owner_id, epoch, revoked_at_ms, created_at_ms) VALUES (?,?,NULL,?)",
                (self.OWNER_ID, epoch, commit_now),
            )
            conn.execute(
                "INSERT INTO auth_sessions (id, owner_id, token_sha256, csrf_sha256, epoch, created_at_ms, "
                "expires_at_ms, revoked_at_ms, password_version, reauth_at_ms, source_hash, generation) "
                "VALUES (?,?,?,?,?,?,?,NULL,?,NULL,?,?)",
                (session_id, self.OWNER_ID, _sha256_text(token), _sha256_text(csrf), epoch, commit_now, expires,
                 password_version, _sha256_text(source), generation),
            )
            conn.execute(
                "INSERT INTO auth_csrf_tokens (session_id, token_sha256, created_at_ms) VALUES (?,?,?)",
                (session_id, _sha256_text(csrf), commit_now),
            )
            return LoginResult(token, csrf, Session(session_id, self.OWNER_ID, epoch, commit_now, expires, None,
                                                    password_version, None, generation))

        try:
            result_value = self.db.transaction(tx)
        except sqlite3.IntegrityError:
            raise AuthFailure(401, "login_failed")
        self._cleanup(result_value.session.created_at_ms)
        return result_value

    # -- session lookup / CSRF -----------------------------------------
    def session_by_token(self, token: str | None, *, now_ms: int | None = None) -> Session | None:
        if not token or len(token) > 128:
            return None
        now = self.clock() if now_ms is None else now_ms
        row = self.db.query_one("SELECT * FROM auth_sessions WHERE token_sha256=?", (_sha256_text(token),))
        if row is None:
            return None
        if row["revoked_at_ms"] is not None or int(row["expires_at_ms"]) <= now:
            return None
        cred = self.credential()
        state = self._generation()
        if (cred is None or int(row["password_version"]) != cred.password_version
                or int(row["generation"]) != state):
            return None
        return Session(row["id"], row["owner_id"], int(row["epoch"]), int(row["created_at_ms"]),
                       int(row["expires_at_ms"]), row["revoked_at_ms"], int(row["password_version"]),
                       row["reauth_at_ms"], int(row["generation"]))

    def rotate_csrf(self, session: Session) -> str:
        token = secrets.token_urlsafe(32)
        now = self.clock()

        def tx(conn):
            conn.execute("UPDATE auth_sessions SET csrf_sha256=? WHERE id=? AND revoked_at_ms IS NULL",
                         (_sha256_text(token), session.id))
            conn.execute("INSERT OR IGNORE INTO auth_csrf_tokens (session_id, token_sha256, created_at_ms) "
                         "VALUES (?,?,?)", (session.id, _sha256_text(token), now))
            conn.execute(
                "DELETE FROM auth_csrf_tokens WHERE session_id=? AND token_sha256 NOT IN "
                "(SELECT token_sha256 FROM auth_csrf_tokens WHERE session_id=? ORDER BY created_at_ms DESC LIMIT 4)",
                (session.id, session.id),
            )
        self.db.transaction(tx)
        return token

    def session_by_id(self, session_id: str | None) -> Session | None:
        if not session_id or len(session_id) > 64:
            return None
        now = self.clock()
        row = self.db.query_one("SELECT * FROM auth_sessions WHERE id=?", (session_id,))
        if row is None or row["revoked_at_ms"] is not None or int(row["expires_at_ms"]) <= now:
            return None
        cred = self.credential()
        if (cred is None or int(row["password_version"]) != cred.password_version
                or int(row["generation"]) != self._generation()):
            return None
        return Session(row["id"], row["owner_id"], int(row["epoch"]), int(row["created_at_ms"]),
                       int(row["expires_at_ms"]), row["revoked_at_ms"], int(row["password_version"]),
                       row["reauth_at_ms"], int(row["generation"]))

    def validate_csrf_by_id(self, session_id: str | None, token: str | None) -> bool:
        if not session_id or not token or len(token) > 128:
            return False
        digest = _sha256_text(token)
        row = self.db.query_one(
            "SELECT 1 FROM auth_sessions s WHERE s.id=? AND s.revoked_at_ms IS NULL AND s.expires_at_ms>? "
            "AND s.generation=(SELECT generation FROM auth_state WHERE owner_id=s.owner_id) "
            "AND (s.csrf_sha256=? OR EXISTS (SELECT 1 FROM auth_csrf_tokens t WHERE t.session_id=s.id AND t.token_sha256=?))",
            (session_id, self.clock(), digest, digest),
        )
        return row is not None

    def epoch_by_id(self, session_id: str | None) -> int:
        row = self.db.query_one("SELECT epoch FROM auth_sessions WHERE id=? AND revoked_at_ms IS NULL",
                                (session_id,))
        return int(row["epoch"]) if row else 0

    def validate_csrf(self, session: Session, token: str | None) -> bool:
        return self.validate_csrf_by_id(session.id, token)

    def is_authorized(self, owner_id: str, epoch: int) -> bool:
        return self.is_authorized_in_conn(None, owner_id, epoch, self.clock())

    def is_authorized_in_conn(self, conn, owner_id: str, epoch: int, now_ms: int) -> bool:
        """Full authorization predicate usable inside the files.db transaction."""
        now_ms = self.clock()
        sql = (
            "SELECT s.revoked_at_ms, s.expires_at_ms, s.password_version, s.generation, "
            "c.password_version AS current_version, st.generation AS current_generation, "
            "ae.revoked_at_ms AS epoch_revoked FROM auth_sessions s "
            "JOIN auth_credentials c ON c.owner_id=s.owner_id "
            "JOIN auth_state st ON st.owner_id=s.owner_id "
            "JOIN authorization_epochs ae ON ae.owner_id=s.owner_id AND ae.epoch=s.epoch "
            "WHERE s.owner_id=? AND s.epoch=?"
        )
        params = (owner_id, int(epoch))
        row = conn.execute(sql, params).fetchone() if conn is not None else self.db.query_one(sql, params)
        return bool(
            row and row["revoked_at_ms"] is None and row["epoch_revoked"] is None
            and int(row["expires_at_ms"]) > now_ms
            and int(row["password_version"]) == int(row["current_version"])
            and int(row["generation"]) == int(row["current_generation"])
        )

    # -- revocation / password / reauth --------------------------------
    def revoke_session(self, session_id: str) -> None:
        now = self.clock()
        def tx(conn):
            row = conn.execute("SELECT owner_id, epoch FROM auth_sessions WHERE id=?", (session_id,)).fetchone()
            if row is None:
                return
            conn.execute("UPDATE auth_sessions SET revoked_at_ms=? WHERE id=? AND revoked_at_ms IS NULL",
                         (now, session_id))
            conn.execute("UPDATE authorization_epochs SET revoked_at_ms=? WHERE owner_id=? AND epoch=?",
                         (now, row["owner_id"], row["epoch"]))
        self.db.transaction(tx)

    def revoke_all(self, owner_id: str) -> None:
        now = self.clock()
        def tx(conn):
            conn.execute("UPDATE auth_state SET generation=generation+1, updated_at_ms=? WHERE owner_id=?",
                         (now, owner_id))
            conn.execute("UPDATE auth_sessions SET revoked_at_ms=? WHERE owner_id=? AND revoked_at_ms IS NULL",
                         (now, owner_id))
            conn.execute("UPDATE authorization_epochs SET revoked_at_ms=? WHERE owner_id=? AND revoked_at_ms IS NULL",
                         (now, owner_id))
        self.db.transaction(tx)

    def change_password(self, session: Session, current_password: str, new_password: str,
                        *, source: str = "local") -> None:
        _validate_password(new_password)
        self.rate.check(source)
        cred = self.credential()
        if cred is None or not self._verify_password(current_password, cred.password_hash):
            raise AuthFailure(401, "current_password_invalid")
        self._replace_password(session, cred.password_version, new_password, require_reauth=False)

    def change_password_via_reauth(self, session: Session, new_password: str,
                                   *, source: str = "local") -> None:
        _validate_password(new_password)
        self.rate.check(source)
        if not self.reauth_valid(session):
            raise AuthFailure(403, "reauth_required")
        cred = self.credential()
        if cred is None:
            raise AuthFailure(401, "unauthenticated")
        self._replace_password(session, cred.password_version, new_password, require_reauth=True)

    def _replace_password(self, session: Session, expected_version: int, new_password: str,
                          *, require_reauth: bool) -> None:
        encoded = self.hasher.run(lambda: self._argon.hash(new_password))

        def tx(conn):
            now = self.clock()
            current = conn.execute(
                "SELECT password_version FROM auth_credentials WHERE owner_id=?", (self.OWNER_ID,)
            ).fetchone()
            state = conn.execute("SELECT generation FROM auth_state WHERE owner_id=?",
                                 (self.OWNER_ID,)).fetchone()
            row = conn.execute(
                "SELECT revoked_at_ms, expires_at_ms, generation, reauth_at_ms FROM auth_sessions WHERE id=?",
                (session.id,),
            ).fetchone()
            if (current is None or state is None or row is None
                    or int(current["password_version"]) != expected_version
                    or int(row["generation"]) != int(state["generation"])
                    or row["revoked_at_ms"] is not None
                    or int(row["expires_at_ms"]) <= now):
                raise AuthFailure(409, "credentials_changed")
            if require_reauth:
                if row["reauth_at_ms"] is None:
                    raise AuthFailure(403, "reauth_required")
                delta = now - int(row["reauth_at_ms"])
                if delta < 0 or delta > REAUTH_WINDOW_MS:
                    raise AuthFailure(403, "reauth_required")
            conn.execute("UPDATE auth_credentials SET password_hash=?, password_version=password_version+1, "
                         "updated_at_ms=? WHERE owner_id=?", (encoded, now, self.OWNER_ID))
            conn.execute("UPDATE auth_state SET generation=generation+1, updated_at_ms=? WHERE owner_id=?",
                         (now, self.OWNER_ID))
            conn.execute("UPDATE auth_sessions SET revoked_at_ms=? WHERE owner_id=? AND revoked_at_ms IS NULL",
                         (now, self.OWNER_ID))
            conn.execute("UPDATE authorization_epochs SET revoked_at_ms=? WHERE owner_id=? AND revoked_at_ms IS NULL",
                         (now, self.OWNER_ID))
        self.db.transaction(tx)

    def reauthenticate(self, session: Session, password: str, *, source: str = "local") -> int:
        self.rate.check(source)
        cred = self.credential()
        if cred is None or not self._verify_password(password, cred.password_hash):
            raise AuthFailure(401, "current_password_invalid")

        def tx(conn):
            now = self.clock()
            cur = conn.execute(
                "SELECT password_version, revoked_at_ms, expires_at_ms, generation FROM auth_sessions WHERE id=?",
                (session.id,),
            ).fetchone()
            state = conn.execute("SELECT generation FROM auth_state WHERE owner_id=?",
                                 (self.OWNER_ID,)).fetchone()
            current = conn.execute("SELECT password_version FROM auth_credentials WHERE owner_id=?",
                                   (self.OWNER_ID,)).fetchone()
            if (cur is None or current is None or state is None
                    or cur["revoked_at_ms"] is not None or int(cur["expires_at_ms"]) <= now
                    or int(cur["password_version"]) != int(current["password_version"])
                    or int(cur["generation"]) != int(state["generation"])):
                raise AuthFailure(401, "unauthenticated")
            conn.execute("UPDATE auth_sessions SET reauth_at_ms=? WHERE id=? AND revoked_at_ms IS NULL",
                         (now, session.id))
            return now
        return self.db.transaction(tx)

    def clear_reauth(self, session: Session) -> None:
        self.db.execute("UPDATE auth_sessions SET reauth_at_ms=NULL WHERE id=?", (session.id,))

    def reauth_valid(self, session: Session) -> bool:
        now = self.clock()
        row = self.db.query_one(
            "SELECT s.reauth_at_ms FROM auth_sessions s JOIN auth_state st ON st.owner_id=s.owner_id "
            "JOIN auth_credentials c ON c.owner_id=s.owner_id "
            "WHERE s.id=? AND s.revoked_at_ms IS NULL AND s.expires_at_ms>? "
            "AND s.generation=st.generation AND s.password_version=c.password_version",
            (session.id, now),
        )
        if not row or row["reauth_at_ms"] is None:
            return False
        delta = now - int(row["reauth_at_ms"])
        return 0 <= delta <= REAUTH_WINDOW_MS

    def active_sessions(self, owner_id: str) -> list[dict[str, object]]:
        now = self.clock()
        rows = self.db.query_all(
            "SELECT id, created_at_ms, expires_at_ms, reauth_at_ms FROM auth_sessions "
            "WHERE owner_id=? AND revoked_at_ms IS NULL AND expires_at_ms>? ORDER BY created_at_ms DESC",
            (owner_id, now),
        )
        return [{"session": row["id"][:8], "created_at_ms": row["created_at_ms"],
                 "expires_at_ms": row["expires_at_ms"], "reauth": row["reauth_at_ms"] is not None}
                for row in rows]

    def _cleanup(self, now: int) -> None:
        self.db.execute("DELETE FROM auth_challenges WHERE expires_at_ms <= ? OR (used_at_ms IS NOT NULL AND used_at_ms <= ?)",
                        (now, now - 3_600_000))
        self.db.execute("DELETE FROM turnstile_tokens WHERE consumed_at_ms <= ?", (now - 24 * 3_600_000,))
        self.db.execute("DELETE FROM auth_sessions WHERE expires_at_ms <= ? OR (revoked_at_ms IS NOT NULL AND revoked_at_ms <= ?)",
                        (now - 7 * 24 * 3_600_000, now - 7 * 24 * 3_600_000))

    # -- CSRF write security callback ----------------------------------
    def authorization_epoch(self, session: Session) -> int:
        return int(session.epoch)


__all__ = [
    "AuthFailure",
    "AuthService",
    "BoundedHasher",
    "Credential",
    "LOGIN_BODY_LIMIT",
    "LoginResult",
    "PASSWORD_MAX_BYTES",
    "PASSWORD_MEMORY_KIB",
    "PASSWORD_MIN_BYTES",
    "PASSWORD_PARALLELISM",
    "PASSWORD_TIME_COST",
    "RateLimiter",
    "SESSION_TTL_MS",
    "Session",
]
