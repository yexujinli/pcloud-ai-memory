"""CLOUD-01 project bootstrap CLI (local operator, no HTTP admin surface).

Creates the private project and independent client credentials on an explicit
data root, or revokes/creates one client later. Secrets are printed exactly once.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from ..config import ensure_local_dirs, load_config
from ..db.engine import Database
from ..db.migrations import run_migrations
from ..keys import KeyStore
from ..storage.quota import QuotaService
from .service import ProjectService


def _open(root: str):
    os.environ['PCLOUD_DATA_ROOT'] = root
    os.environ.setdefault('PCLOUD_ENV', 'development')
    cfg = load_config({'PCLOUD_ENV': os.environ['PCLOUD_ENV'], 'PCLOUD_DATA_ROOT': root})
    ensure_local_dirs(cfg)
    db = Database('files', cfg.files_db)
    db.start()
    run_migrations(db, cfg.project_root / 'migrations' / 'files')
    keys = KeyStore(cfg.data_root / 'keys')
    if not keys.key_path(1).exists():
        if not os.environ.get('CLOUD01_ALLOW_KEY_INIT'):
            raise SystemExit(json.dumps({'error': 'key_missing',
                                         'detail': 'provision keys/ or set CLOUD01_ALLOW_KEY_INIT=1 for a new test root'}))
        keys.ensure_test_key(1)
    keys.load(keys.active_key_id())
    service = ProjectService(cfg, db, QuotaService(db), keys)
    return cfg, db, service


def cmd_init(args) -> int:
    cfg, db, service = _open(args.root)
    try:
        project = service.create_project(args.project_name, retention_days=args.retention_days)
        clients = []
        for label in [item.strip() for item in args.clients.split(',') if item.strip()]:
            clients.append(service.create_client(project['project_id'], label, ['read', 'write', 'subscribe']))
        print(json.dumps({'root': str(cfg.data_root), 'project': project, 'clients': clients}, ensure_ascii=False))
        return 0
    finally:
        db.close()


def cmd_client(args) -> int:
    cfg, db, service = _open(args.root)
    try:
        value = service.create_client(args.project, args.label,
                                      [item.strip() for item in args.scopes.split(',') if item.strip()])
        print(json.dumps(value, ensure_ascii=False))
        return 0
    finally:
        db.close()


def cmd_revoke(args) -> int:
    cfg, db, service = _open(args.root)
    try:
        service.revoke_client(args.client)
        print(json.dumps({'revoked': args.client}))
        return 0
    finally:
        db.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    init = sub.add_parser('init')
    init.add_argument('--root', required=True)
    init.add_argument('--project-name', default='cloud01-test-project')
    init.add_argument('--clients', default='dsh,codex')
    init.add_argument('--retention-days', type=int, default=None)
    init.set_defaults(func=cmd_init)
    client = sub.add_parser('client')
    client.add_argument('--root', required=True)
    client.add_argument('--project', required=True)
    client.add_argument('--label', required=True)
    client.add_argument('--scopes', default='read,write,subscribe')
    client.set_defaults(func=cmd_client)
    revoke = sub.add_parser('revoke')
    revoke.add_argument('--root', required=True)
    revoke.add_argument('--client', required=True)
    revoke.set_defaults(func=cmd_revoke)
    args = parser.parse_args()
    return args.func(args)


if __name__ == '__main__':
    sys.exit(main())
