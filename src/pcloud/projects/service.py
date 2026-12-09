"""CLOUD-01 M1: minimal private project layer on the existing files.db.

Reuses the project's single-writer database, PENC2 envelope encryption, KeyStore,
quota ledger and atomic file replacement. Adds project metadata, independently
revocable client identities, immutable versions, persistent events (allocated in
the same transaction as the version), cursor catch-up and receipts.

Scope of this first slice: whole-body publish up to MAX_PUBLISH_BYTES per
request. The chunked/resumable upload path for very large project files remains
a documented follow-up; it is not claimed as implemented here.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid
from pathlib import Path, PurePosixPath
from typing import Any

from ..crypto import penc2
from ..storage.quota import consume_in_conn

MAX_PUBLISH_BYTES = 32 * 1024 * 1024          # first-slice request bound (documented)
TOKEN_TTL_MS = 12 * 3600 * 1000
RESERVED_NAMES = {'CON', 'PRN', 'AUX', 'NUL', *(f'{n}{i}' for n in ('COM', 'LPT') for i in range(1, 10))}
SCOPES = {'read', 'write', 'subscribe', 'manage'}


class ProjectError(Exception):
    def __init__(self, status: int, code: str) -> None:
        super().__init__(code)
        self.status = status
        self.code = code


def now_ms() -> int:
    return int(time.time() * 1000)


def _row(row) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def normalize_path(value: str) -> tuple[str, str]:
    if not isinstance(value, str) or not value or len(value) > 400:
        raise ProjectError(422, 'invalid_path')
    raw = value.replace('\\', '/')
    if raw.startswith('/') or ':' in raw.split('/')[0]:
        raise ProjectError(422, 'invalid_path')
    parts = []
    for part in raw.split('/'):
        if part in ('', '.', '..'):
            raise ProjectError(422, 'invalid_path')
        if part.endswith((' ', '.')) or re.search(r'[\x00-\x1f<>:"|?*]', part):
            raise ProjectError(422, 'invalid_path')
        if part.split('.')[0].upper() in RESERVED_NAMES:
            raise ProjectError(422, 'invalid_path')
        parts.append(part)
    path = '/'.join(parts)
    return path, path.casefold()


class ProjectService:
    def __init__(self, cfg, db, quota, keys) -> None:
        self.cfg = cfg
        self.db = db
        self.quota = quota
        self.keys = keys
        self.root = Path(cfg.data_root) / 'projects'
        self.root.mkdir(parents=True, exist_ok=True)

    # -- identity -------------------------------------------------------
    def create_project(self, name: str, owner_id: str = 'local-owner', retention_days: int | None = None) -> dict:
        project_id = 'prj_' + secrets.token_hex(8)
        now = now_ms()

        def tx(conn):
            conn.execute('INSERT INTO projects(id, name, owner_id, state, quota_scope, retention_days, '
                         'created_at_ms, updated_at_ms) VALUES (?,?,?,?,?,?,?,?)',
                         (project_id, name, owner_id, 'active', 'files', retention_days, now, now))
            return {'project_id': project_id, 'name': name, 'owner_id': owner_id,
                    'quota_scope': 'files', 'retention_days': retention_days}

        return self.db.transaction(tx)

    def create_client(self, project_id: str, label: str, scopes: list[str]) -> dict:
        if not scopes or not set(scopes) <= SCOPES:
            raise ProjectError(422, 'invalid_scopes')
        secret = secrets.token_hex(32)
        client_id = 'cli_' + secrets.token_hex(8)
        now = now_ms()

        def tx(conn):
            project = conn.execute("SELECT id FROM projects WHERE id=? AND state='active'", (project_id,)).fetchone()
            if project is None:
                raise ProjectError(404, 'project_not_found')
            conn.execute('INSERT INTO project_clients(id, project_id, label, token_sha256, scopes, generation, '
                         'state, created_at_ms) VALUES (?,?,?,?,?,?,?,?)',
                         (client_id, project_id, label, _sha256(secret), ','.join(sorted(scopes)), 1, 'active', now))
            return {'client_id': client_id, 'project_id': project_id, 'label': label,
                    'scopes': sorted(scopes), 'client_secret': secret}

        return self.db.transaction(tx)

    def revoke_client(self, client_id: str) -> None:
        def tx(conn):
            row = conn.execute('SELECT id FROM project_clients WHERE id=?', (client_id,)).fetchone()
            if row is None:
                raise ProjectError(404, 'client_not_found')
            conn.execute("UPDATE project_clients SET state='revoked', revoked_at_ms=?, generation=generation+1 "
                         'WHERE id=?', (now_ms(), client_id))
            conn.execute('UPDATE project_client_tokens SET revoked_at_ms=? WHERE client_id=? AND revoked_at_ms IS NULL',
                         (now_ms(), client_id))

        self.db.transaction(tx)

    def issue_token(self, client_id: str, client_secret: str) -> dict:
        row = self.db.query_one('SELECT * FROM project_clients WHERE id=?', (client_id,))
        if row is None or row['state'] != 'active':
            raise ProjectError(401, 'unauthenticated')
        if not hmac.compare_digest(row['token_sha256'], _sha256(client_secret)):
            raise ProjectError(401, 'unauthenticated')
        project = self.db.query_one("SELECT id FROM projects WHERE id=? AND state='active'", (row['project_id'],))
        if project is None:
            raise ProjectError(401, 'unauthenticated')
        token = secrets.token_hex(32)
        expires = now_ms() + TOKEN_TTL_MS

        def tx(conn):
            conn.execute('INSERT INTO project_client_tokens(token_sha256, client_id, generation, created_at_ms, '
                         'expires_at_ms) VALUES (?,?,?,?,?)',
                         (_sha256(token), client_id, int(row['generation']), now_ms(), expires))
            return {'access_token': token, 'expires_at_ms': expires, 'client_id': client_id,
                    'project_id': row['project_id'], 'scopes': row['scopes'].split(',')}

        return self.db.transaction(tx)

    def authenticate(self, token: str) -> dict:
        if not token or len(token) > 200:
            raise ProjectError(401, 'unauthenticated')
        digest = _sha256(token)
        token_row = self.db.query_one('SELECT * FROM project_client_tokens WHERE token_sha256=?', (digest,))
        if token_row is None or token_row['revoked_at_ms'] is not None or int(token_row['expires_at_ms']) <= now_ms():
            raise ProjectError(401, 'unauthenticated')
        client = self.db.query_one('SELECT * FROM project_clients WHERE id=?', (token_row['client_id'],))
        if client is None or client['state'] != 'active' or int(client['generation']) != int(token_row['generation']):
            raise ProjectError(401, 'unauthenticated')
        project = self.db.query_one("SELECT * FROM projects WHERE id=? AND state='active'", (client['project_id'],))
        if project is None:
            raise ProjectError(401, 'unauthenticated')
        return {'client_id': client['id'], 'project_id': client['project_id'], 'label': client['label'],
                'scopes': set(client['scopes'].split(',')), 'generation': int(client['generation'])}

    def require(self, ctx: dict, scope: str) -> None:
        if scope not in ctx['scopes']:
            raise ProjectError(403, 'insufficient_scope')

    def project_public(self, project_id: str) -> dict:
        row = self.db.query_one("SELECT * FROM projects WHERE id=? AND state='active'", (project_id,))
        if row is None:
            raise ProjectError(404, 'project_not_found')
        return {'project_id': row['id'], 'name': row['name'], 'quota_scope': row['quota_scope'],
                'retention_days': row['retention_days'], 'state': row['state']}

    # -- publish --------------------------------------------------------
    def publish(self, ctx: dict, path: str, content: bytes, *, sha256: str | None = None,
                base_version: int | None = None, idempotency_key: str | None = None,
                media_type: str | None = None) -> dict:
        self.require(ctx, 'write')
        if not isinstance(content, (bytes, bytearray)):
            raise ProjectError(422, 'invalid_content')
        if len(content) == 0 or len(content) > MAX_PUBLISH_BYTES:
            raise ProjectError(413, 'content_size')
        digest = hashlib.sha256(content).hexdigest()
        if sha256 is not None and sha256 != digest:
            raise ProjectError(409, 'sha_mismatch')
        if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key) <= 128:
            raise ProjectError(422, 'idempotency_key_required')
        norm_path, path_key = normalize_path(path)
        request_sha = _sha256(json.dumps([ctx['project_id'], norm_path, digest, len(content), base_version],
                                         sort_keys=True))
        intent_id = _sha256(f"{ctx['client_id']}|{idempotency_key}")[:32]

        existing_intent = self.db.query_one('SELECT * FROM project_publish_intents WHERE id=?', (intent_id,))
        if existing_intent is not None:
            if existing_intent['state'] == 'committed':
                if existing_intent['request_sha256'] != request_sha:
                    raise ProjectError(409, 'idempotency_conflict')
                return json.loads(existing_intent['result_json'] or '{}')
            if existing_intent['request_sha256'] != request_sha:
                raise ProjectError(409, 'idempotency_conflict')

        file_row = self.db.query_one('SELECT * FROM project_files WHERE project_id=? AND path_key=?',
                                     (ctx['project_id'], path_key))
        if file_row is not None and base_version is None:
            raise ProjectError(409, 'base_version_required')
        if file_row is not None and base_version is not None and int(file_row['current_version'] or 0) != int(base_version):
            raise ProjectError(409, 'version_conflict')
        if file_row is None and base_version not in (None, 0):
            raise ProjectError(409, 'version_conflict')
        version = int(file_row['current_version'] or 0) + 1 if file_row is not None else 1
        file_id = file_row['id'] if file_row is not None else 'file_' + secrets.token_hex(8)
        version_id = 'ver_' + secrets.token_hex(8)

        reserve_bytes = penc2.ciphertext_size(len(content))
        # 跨存储发布意图：先登记 prepared，正文与版本/事件提交后改为 committed；
        # 崩溃只会留下可清理的 aborted 意图，不会出现“可见版本但没有事件”。
        def prepare(conn):
            now = now_ms()
            conn.execute('INSERT OR REPLACE INTO project_publish_intents(id, project_id, client_id, idempotency_key, '
                         'request_sha256, path, path_key, file_id, version_id, version, sha256, size, charge_bytes, '
                         'storage_path, state, result_json, created_at_ms, updated_at_ms) '
                         'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,\'prepared\',NULL,?,?)',
                         (intent_id, ctx['project_id'], ctx['client_id'], idempotency_key, request_sha, norm_path,
                          path_key, file_id, version_id, version, digest, len(content), reserve_bytes, None,
                          now, now))

        self.db.transaction(prepare)
        reservation = self.quota.reserve('files', reserve_bytes, owner_type='project',
                                         owner_id=ctx['project_id'], operation_key='project:' + intent_id)
        cipher = None
        storage_path = None
        committed = False
        try:
            key_id = self.keys.active_key_id()
            binding_id = os.urandom(16)
            enc_id = os.urandom(16)
            cipher = penc2.encrypt_bytes(content, scope=1, binding_id=binding_id, key_id=key_id,
                                        master_key=self.keys.load(key_id), enc_id=enc_id,
                                        max_plaintext=penc2.HUMAN_MAX_PLAINTEXT)
            storage_path = self.root / ctx['project_id'] / file_id / (version_id + '.bin')
            storage_path.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(storage_path, cipher)
            charge = len(cipher)
            now = now_ms()

            def tx(conn):
                current = conn.execute('SELECT * FROM project_files WHERE project_id=? AND path_key=?',
                                       (ctx['project_id'], path_key)).fetchone()
                if current is not None:
                    if base_version is None or int(current['current_version'] or 0) != int(base_version):
                        raise ProjectError(409, 'version_conflict')
                    conn.execute('UPDATE project_files SET current_version=?, current_version_id=?, updated_at_ms=? '
                                 'WHERE id=? AND current_version=?',
                                 (version, version_id, now, current['id'], int(current['current_version'] or 0)))
                else:
                    if base_version not in (None, 0):
                        raise ProjectError(409, 'version_conflict')
                    conn.execute('INSERT INTO project_files(id, project_id, path, path_key, media_type, state, '
                                 'current_version, current_version_id, created_at_ms, updated_at_ms) '
                                 'VALUES (?,?,?,?,?,?,?,?,?,?)',
                                 (file_id, ctx['project_id'], norm_path, path_key, media_type, 'visible',
                                  version, version_id, now, now))
                conn.execute('INSERT INTO project_versions(id, project_id, file_id, version, sha256, size, charge_bytes, '
                             'base_version, storage_path, binding_id, enc_id, key_id, source_client_id, state, '
                             'published_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                             (version_id, ctx['project_id'], file_id, version, digest, len(content), charge,
                              base_version, str(storage_path), binding_id, enc_id, key_id, ctx['client_id'],
                              'published', now))
                seq = int(conn.execute('SELECT COALESCE(MAX(seq),0) FROM project_events WHERE project_id=?',
                                       (ctx['project_id'],)).fetchone()[0]) + 1
                event_id = 'evt_' + secrets.token_hex(10)
                conn.execute('INSERT INTO project_events(id, project_id, seq, type, file_id, version_id, path, version, '
                             'size, sha256, source_client_id, created_at_ms) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                             (event_id, ctx['project_id'], seq, 'file.published', file_id, version_id, norm_path,
                              version, len(content), digest, ctx['client_id'], now))
                conn.execute('INSERT OR REPLACE INTO project_publish_intents(id, project_id, client_id, '
                             'idempotency_key, request_sha256, path, path_key, file_id, version_id, version, sha256, '
                             'size, charge_bytes, storage_path, state, result_json, created_at_ms, updated_at_ms) '
                             'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                             (intent_id, ctx['project_id'], ctx['client_id'], idempotency_key, request_sha, norm_path,
                              path_key, file_id, version_id, version, digest, len(content), charge, str(storage_path),
                              'committed', None, now, now))
                consume_in_conn(conn, reservation['id'], charge)
                result = {'project_id': ctx['project_id'], 'file_id': file_id, 'version_id': version_id,
                          'version': version, 'sha256': digest, 'size': len(content), 'seq': seq,
                          'event_id': event_id, 'path': norm_path}
                conn.execute('UPDATE project_publish_intents SET result_json=? WHERE id=?',
                             (json.dumps(result, ensure_ascii=False), intent_id))
                return result

            result = self.db.transaction(tx)
            committed = True
            return result
        except Exception:
            if not committed:
                try:
                    self.quota.cancel(reservation['id'], reason='publish_failed')
                except Exception:
                    pass
            if storage_path is not None:
                storage_path.unlink(missing_ok=True)
            try:
                def abort(conn):
                    conn.execute("UPDATE project_publish_intents SET state='aborted', updated_at_ms=? WHERE id=?",
                                 (now_ms(), intent_id))
                self.db.transaction(abort)
            except Exception:
                pass
            raise

    # -- reads ----------------------------------------------------------
    def list_files(self, ctx: dict) -> list[dict]:
        self.require(ctx, 'read')
        rows = self.db.query_all("SELECT * FROM project_files WHERE project_id=? AND state='visible' ORDER BY path",
                                 (ctx['project_id'],))
        return [{'file_id': r['id'], 'path': r['path'], 'current_version': r['current_version'],
                 'current_version_id': r['current_version_id'], 'media_type': r['media_type']} for r in rows]

    def read_content(self, ctx: dict, file_id: str, version_id: str | None = None) -> tuple[bytes, dict]:
        self.require(ctx, 'read')
        file_row = self.db.query_one('SELECT * FROM project_files WHERE id=? AND project_id=?',
                                     (file_id, ctx['project_id']))
        if file_row is None or file_row['state'] != 'visible':
            raise ProjectError(404, 'file_not_found')
        target = version_id or file_row['current_version_id']
        version_row = self.db.query_one('SELECT * FROM project_versions WHERE id=? AND file_id=?',
                                        (target, file_id))
        if version_row is None:
            raise ProjectError(404, 'version_not_found')
        path = Path(version_row['storage_path'])
        if not path.is_relative_to(self.root) or not path.is_file():
            raise ProjectError(410, 'content_unavailable')
        cipher = path.read_bytes()
        plain = penc2.decrypt_bytes(cipher, key_for=self.keys.resolver(), expected_scope=1,
                                    expected_binding_id=version_row['binding_id'],
                                    max_plaintext=penc2.HUMAN_MAX_PLAINTEXT)
        if hashlib.sha256(plain).hexdigest() != version_row['sha256'] or len(plain) != int(version_row['size']):
            raise ProjectError(503, 'content_corrupt')
        return plain, {'file_id': file_id, 'version_id': target, 'version': version_row['version'],
                       'sha256': version_row['sha256'], 'size': version_row['size'],
                       'path': file_row['path'], 'published_at_ms': version_row['published_at_ms']}

    def events_after(self, ctx: dict, after: int, limit: int = 50) -> dict:
        self.require(ctx, 'subscribe')
        if not isinstance(after, int) or after < 0:
            raise ProjectError(422, 'invalid_cursor')
        oldest = self.db.query_one('SELECT MIN(seq) AS seq FROM project_events WHERE project_id=?',
                                   (ctx['project_id'],))['seq']
        if after and oldest is not None and after < int(oldest) - 1:
            raise ProjectError(410, 'cursor_expired')
        rows = self.db.query_all('SELECT * FROM project_events WHERE project_id=? AND seq>? ORDER BY seq LIMIT ?',
                                 (ctx['project_id'], after, limit))
        events = [{'event_id': r['id'], 'seq': r['seq'], 'type': r['type'], 'file_id': r['file_id'],
                   'version_id': r['version_id'], 'path': r['path'], 'version': r['version'],
                   'size': r['size'], 'sha256': r['sha256'], 'created_at_ms': r['created_at_ms']} for r in rows]
        return {'events': events, 'next_after': events[-1]['seq'] if events else after,
                'retained_from': int(oldest) if oldest is not None else None}

    def add_receipt(self, ctx: dict, event_id: str, status: str, error_code: str | None = None) -> dict:
        self.require(ctx, 'subscribe')
        if status not in {'received', 'downloaded', 'context_prepared', 'processed', 'failed'}:
            raise ProjectError(422, 'invalid_status')
        event = self.db.query_one('SELECT id FROM project_events WHERE id=? AND project_id=?',
                                  (event_id, ctx['project_id']))
        if event is None:
            raise ProjectError(404, 'event_not_found')
        receipt_id = 'rcp_' + secrets.token_hex(8)
        try:
            def tx(conn):
                conn.execute('INSERT INTO project_receipts(id, project_id, client_id, event_id, status, error_code, at_ms) '
                             'VALUES (?,?,?,?,?,?,?)',
                             (receipt_id, ctx['project_id'], ctx['client_id'], event_id, status, error_code, now_ms()))
                return {'receipt_id': receipt_id, 'status': status}
            return self.db.transaction(tx)
        except Exception:
            row = self.db.query_one('SELECT id FROM project_receipts WHERE client_id=? AND event_id=? AND status=?',
                                    (ctx['client_id'], event_id, status))
            return {'receipt_id': row['id'] if row else None, 'status': status, 'dedup': True}

    # -- recovery -------------------------------------------------------
    def recover(self) -> dict:
        rows = self.db.query_all("SELECT * FROM project_publish_intents WHERE state='prepared'")
        removed = 0
        for row in rows:
            if row['storage_path']:
                path = Path(row['storage_path'])
                if path.is_relative_to(self.root):
                    try:
                        path.unlink(missing_ok=True)
                        removed += 1
                    except OSError:
                        pass
            self.db.transaction(lambda conn, intent_id=row['id']: conn.execute(
                "UPDATE project_publish_intents SET state='aborted', updated_at_ms=? WHERE id=? AND state='prepared'",
                (now_ms(), intent_id)))
        return {'aborted_intents': len(rows), 'removed_files': removed}


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + '.tmp')
    with open(tmp, 'wb') as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


__all__ = ['MAX_PUBLISH_BYTES', 'ProjectError', 'ProjectService', 'normalize_path']
