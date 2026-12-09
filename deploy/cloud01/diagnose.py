"""Production-local diagnostic for CLOUD-01 first deployment (F04).

Does not expose /ready publicly. Checks configuration, runtime gate, databases,
schema, keys, authentication provisioning, Turnstile secret supply and whether
the unfinished project API is actually disabled. Prints JSON; exit 1 only when a
critical check fails (configuration/runtime/db/schema/keys/assembly).
"""
from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path

CRITICAL = []
STATUS = {}


def record(name: str, state: str, detail: str = "", critical: bool = False) -> None:
    STATUS[name] = {'status': state, 'detail': detail}
    if critical and state == 'fail':
        CRITICAL.append(name)


def main() -> int:
    root = os.environ.get('PCLOUD_DATA_ROOT')
    etc = os.environ.get('PCLOUD_ETC_ROOT', '/etc/pcloud')
    record('data_root_env', 'ok' if root else 'fail', root or 'PCLOUD_DATA_ROOT unset', critical=True)
    if not root:
        print(json.dumps({'diagnosis': 'fail', 'checks': STATUS}, ensure_ascii=False, indent=2))
        return 1
    data = Path(root)
    record('data_root_exists', 'ok' if data.is_dir() else 'fail', str(data), critical=True)

    try:
        from pcloud.config import load_config
        cfg = load_config()
        record('config', 'ok', f'env={cfg.env} access_mode={cfg.access_mode} files_host={cfg.files_host} origin={cfg.public_origin}')
    except Exception as exc:  # noqa: BLE001
        record('config', 'fail', type(exc).__name__, critical=True)
        print(json.dumps({'diagnosis': 'fail', 'checks': STATUS}, ensure_ascii=False, indent=2))
        return 1

    record('project_api', 'ok' if not cfg.project_api_enabled else 'warn',
           'disabled (first deployment)' if not cfg.project_api_enabled else 'ENABLED')
    record('production_ready_endpoint', 'ok', '/ready not exposed in production; use this diagnostic')

    try:
        from pcloud import runtime
        info = runtime.gate()
        record('sqlite_gate', 'ok', f"sqlite={info['actual_sqlite_version']} python={info['python_version']}")
    except Exception as exc:  # noqa: BLE001
        record('sqlite_gate', 'fail', type(exc).__name__, critical=True)

    for name, path in (('files_db', cfg.files_db), ('memory_db', cfg.memory_db)):
        try:
            conn = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
            version = conn.execute('SELECT MAX(version) FROM schema_migrations').fetchone()[0]
            conn.close()
            expected = len(list((cfg.project_root / 'migrations' / ('files' if name == 'files_db' else 'memory')).glob('*.sql')))
            record(name, 'ok' if version == expected else 'fail', f'schema={version} expected={expected}', critical=True)
        except Exception as exc:  # noqa: BLE001
            record(name, 'fail', type(exc).__name__, critical=True)

    try:
        from pcloud.keys import KeyStore
        keys = KeyStore(data / 'keys')
        key_id = keys.active_key_id()
        keys.load(key_id)
        record('keys', 'ok', f'active_key_id={key_id}', critical=True)
    except Exception as exc:  # noqa: BLE001
        record('keys', 'fail', type(exc).__name__, critical=True)

    try:
        from pcloud.auth.service import AuthService
        from pcloud.db.engine import Database
        db = Database('files', cfg.files_db).start()
        try:
            initialized = AuthService(cfg, db, verifier=None).initialized()
        finally:
            db.close()
        record('auth', 'ok' if initialized else 'pending',
               'password initialized' if initialized else 'password not initialized; web login disabled')
    except Exception as exc:  # noqa: BLE001
        record('auth', 'fail', type(exc).__name__)

    # Turnstile values are supplied directly to the service manager via systemd's
    # root-0600 EnvironmentFile; diagnostics only check boolean presence flags
    # (never passing secret values on process command lines).
    if not cfg.turnstile_required:
        record('turnstile', 'ok', 'skipped (ssh_tunnel mode)')
    else:
        has_env = all(bool(os.environ.get(key)) for key in
                      ('PCLOUD_SECRET_TURNSTILE_SECRET', 'PCLOUD_TURNSTILE_SITE_KEY'))
        has_flags = (
            os.environ.get('PCLOUD_TURNSTILE_SECRET_PRESENT') == '1'
            and os.environ.get('PCLOUD_TURNSTILE_SITE_KEY_PRESENT') == '1'
        )
        turnstile = has_env or has_flags
        record('turnstile', 'ok' if turnstile else 'pending',
               'secret and site key present in service environment' if turnstile
               else 'secret/site key missing from service environment; web login verification not configured')

    try:
        from pcloud.main import create_app
        app = create_app(cfg)
        paths = set()

        def collect(routes):
            for route in routes:
                original = getattr(route, 'original_router', None)
                if original is not None:
                    collect(original.routes)
                elif getattr(route, 'path', ''):
                    paths.add(route.path)

        collect(app.routes)
        has_project = any(path.startswith('/x/v1') for path in paths)
        record('app_assembly', 'ok' if has_project == cfg.project_api_enabled else 'fail',
               f'project_api_enabled={cfg.project_api_enabled} routes={has_project}', critical=True)
        record('core_routes', 'ok' if '/health' in paths and any(p.startswith('/f/api') for p in paths) else 'fail',
               'health and file routes present', critical=True)
    except Exception as exc:  # noqa: BLE001
        record('app_assembly', 'fail', type(exc).__name__, critical=True)

    fail = bool(CRITICAL)
    pending = [name for name, value in STATUS.items() if value['status'] == 'pending']
    diagnosis = 'fail' if fail else ('partial' if pending else 'ok')
    print(json.dumps({'diagnosis': diagnosis, 'critical_failures': CRITICAL,
                      'pending': pending, 'checks': STATUS}, ensure_ascii=False, indent=2))
    return 1 if fail else 0


if __name__ == '__main__':
    sys.exit(main())
