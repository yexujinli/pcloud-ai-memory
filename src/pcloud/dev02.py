"""DEV-02 local CLI: test keys, synthetic demo, recovery, vectors, permissions.

No business HTTP endpoints are added. Fault injection exists only in this local
CLI (``crash-write`` runs a throw-away process that exits after rename).
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sqlite3
import sys
import uuid
from pathlib import Path

from . import runtime
from .crypto import penc2
from .db.engine import Database
from .db.migrations import run_migrations
from .keys import KeyStore, KeyStateError
from .config import load_config
from .storage.ai_store import AiStore
from .storage.files_store import FilesStore
from .storage.fs import FileOps
from .storage.physical import LocalDiskAdapter, PhysicalAdmission, PhysicalCoordinator
from .storage.quota import QuotaService


class _CrashAfterRename(FileOps):
    def rename_no_overwrite(self, source: Path, destination: Path) -> None:
        super().rename_no_overwrite(source, destination)
        os._exit(42)


def _config(args):
    environ = dict(os.environ)
    if args.data_root:
        environ["PCLOUD_DATA_ROOT"] = args.data_root
    return load_config(environ)


_RECOVER_ON_OPEN = True
_READ_ONLY_MODE = False


def _services(cfg, fs: FileOps | None = None, auto_recover: bool | None = None, fault_hook=None):
    # Hard gate before any database or directory side effect (review D2-R08).
    runtime.gate()
    recover = _RECOVER_ON_OPEN if auto_recover is None else auto_recover
    read_only = _READ_ONLY_MODE
    files_db = None
    memory_db = None
    store = None
    try:
        files_db = Database("files", cfg.files_db).start()
        memory_db = Database("ai", cfg.memory_db).start()
        run_migrations(files_db, cfg.project_root / "migrations" / "files")
        run_migrations(memory_db, cfg.project_root / "migrations" / "memory")
        keys = KeyStore(cfg.data_root / "keys")
        admission = PhysicalAdmission(LocalDiskAdapter(), cfg.data_root)
        files_quota = QuotaService(files_db)
        ai_quota = QuotaService(memory_db)
        coordinator = PhysicalCoordinator(
            admission,
            lambda: files_quota.pending_commitments() + ai_quota.pending_commitments(),
        )
        store = FilesStore(
            files_db,
            files_quota,
            keys,
            admission,
            cfg.data_root / "files",
            fs=fs or FileOps(),
            coordinator=coordinator,
            read_only=read_only,
            fault_hook=fault_hook,
        )
        if recover:
            store.reconcile_leases()
            store.recover()  # recovery gate: no new writes are accepted before this
        ai = AiStore(memory_db, ai_quota, keys, coordinator=coordinator, read_only=read_only)
        return {
            "cfg": cfg,
            "files_db": files_db,
            "memory_db": memory_db,
            "keys": keys,
            "files_quota": files_quota,
            "ai_quota": ai_quota,
            "store": store,
            "ai": ai,
        }
    except BaseException as exc:
        close_errors: list[str] = []
        if store is not None:
            try:
                store.close()
            except BaseException as close_exc:  # noqa: BLE001 - reported with primary failure
                close_errors.append(f"store: {type(close_exc).__name__}: {close_exc}")
        for db in (files_db, memory_db):
            if db is not None:
                try:
                    db.close()
                except BaseException as close_exc:  # noqa: BLE001 - reported with primary failure
                    close_errors.append(f"{type(close_exc).__name__}: {close_exc}")
        if close_errors:
            raise RuntimeError(f"{type(exc).__name__}: {exc}; cleanup failed: {'; '.join(close_errors)}") from exc
        raise


def _close(services) -> None:
    errors: list[str] = []
    store = services.get("store")
    if store is not None:
        try:
            store.close()
        except BaseException as exc:  # noqa: BLE001 - collected
            errors.append(f"store: {type(exc).__name__}: {exc}")
    for name in ("files_db", "memory_db"):
        try:
            services[name].close()
        except BaseException as exc:  # noqa: BLE001 - collected
            errors.append(f"{name}: {type(exc).__name__}: {exc}")
    if errors:
        raise RuntimeError("; ".join(errors))


def _key_used(cfg, key_id: int) -> bool | None:
    """True when the key id is referenced by existing data; None when unverifiable."""
    for path in (cfg.files_db, cfg.memory_db):
        if not path.exists():
            continue
        try:
            conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)
        except sqlite3.Error:
            return None
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            checks = []
            if "encryption_attempts" in tables:
                checks.append(("encryption_attempts", "key_id"))
            if "storage_objects" in tables:
                checks.append(("storage_objects", "key_id"))
            if "ai_blobs" in tables:
                checks.append(("ai_blobs", "key_id"))
            for table, column in checks:
                count = conn.execute(f"SELECT COUNT(*) FROM {table} WHERE {column} = ?", (key_id,)).fetchone()[0]
                if count:
                    return True
        except sqlite3.Error:
            return None
        finally:
            conn.close()
    return False


def cmd_init_keys(args) -> int:
    cfg = _config(args)
    runtime.gate()
    used = _key_used(cfg, args.key_id)
    if used is None:
        print(json.dumps({"ok": False, "error": "KeyStateError",
                          "message": "cannot verify key references; refusing to create"}, ensure_ascii=False))
        return 2
    if used:
        print(json.dumps({"ok": False, "error": "KeyStateError",
                          "message": f"key_id {args.key_id} is referenced by existing data; refusing to regenerate"},
                         ensure_ascii=False))
        return 2
    keys = KeyStore(cfg.data_root / "keys")
    try:
        created = keys.ensure_test_key(args.key_id)
    except KeyStateError as exc:
        print(json.dumps({"ok": False, "error": "KeyStateError", "message": str(exc)}, ensure_ascii=False))
        return 2
    report = {
        "ok": True,
        "created": created,
        "key_ids": keys.list_ids(),
        "active_key_id": keys.active_key_id(),
        "acl": keys.acl_report(),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_demo(args) -> int:
    cfg = _config(args)
    services = _services(cfg)
    try:
        payload = bytes((i * 37 + 11) % 256 for i in range(args.size))
        obj = services["store"].write_object(io.BytesIO(payload), len(payload), binding_id=os.urandom(16), request_id="demo")
        read = services["store"].read_plaintext(obj["id"])
        ai_meta = services["ai"].put_blob(b"demo ai payload", kind="version", binding_id=os.urandom(16), request_id="demo")
        ai_plain = services["ai"].get_blob(ai_meta["id"])
        services["store"].tombstone(obj["id"], request_id="demo")
        services["store"].reclaim(obj["id"], request_id="demo")
        services["ai"].tombstone_internal(ai_meta["id"])
        services["ai"].reclaim_internal(ai_meta["id"])
        summary = {
            "ok": True,
            "object": {
                "id": obj["id"],
                "plaintext_size": obj["plaintext_size"],
                "cipher_bytes": obj["cipher_bytes"],
                "state_after_reclaim": services["store"].object(obj["id"])["state"],
                "roundtrip": read["plaintext"] == payload,
            },
            "ai_blob": {"id": ai_meta["id"], "roundtrip": ai_plain == b"demo ai payload"},
            "quota": {
                "files": services["files_quota"].quota_row("files"),
                "ai": services["ai_quota"].quota_row("ai"),
            },
            "keys": {"active_key_id": services["keys"].active_key_id()},
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    finally:
        _close(services)


def cmd_crash_write(args) -> int:
    cfg = _config(args)
    services = _services(cfg, fs=_CrashAfterRename())
    try:
        services["store"].write_object(
            io.BytesIO(b"crash-after-rename"), len(b"crash-after-rename"),
            binding_id=os.urandom(16), request_id="crash",
        )
        return 0
    finally:
        _close(services)


def cmd_recover(args) -> int:
    cfg = _config(args)
    services = _services(cfg, auto_recover=False)
    try:
        summary = {"recover": services["store"].recover(), "gc": services["store"].gc()}
        print(json.dumps(summary, ensure_ascii=False, indent=2, default=str))
        return 0
    finally:
        _close(services)


def cmd_gc(args) -> int:
    cfg = _config(args)
    services = _services(cfg, auto_recover=False)
    try:
        print(json.dumps(services["store"].gc(), ensure_ascii=False, indent=2, default=str))
        return 0
    finally:
        _close(services)


def cmd_cleanup_quarantine(args) -> int:
    cfg = _config(args)
    services = _services(cfg, auto_recover=False)
    try:
        print(json.dumps(services["store"].cleanup_quarantine(allow_unknown=args.allow_unknown),
                         ensure_ascii=False, indent=2, default=str))
        return 0
    finally:
        _close(services)


def cmd_read_object(args) -> int:
    cfg = _config(args)
    services = _services(cfg)
    try:
        result = services["store"].read_plaintext(args.object_id)
        print(json.dumps({
            "ok": True,
            "object_id": args.object_id,
            "plaintext_size": len(result["plaintext"]),
            "sha256_verified": True,
        }, ensure_ascii=False))
        return 0
    finally:
        _close(services)


def cmd_crash_reencrypt(args) -> int:
    cfg = _config(args)
    exits = {"before": 42, "after": 43, "registered": 44, "temp": 45}
    exit_code = exits[args.phase]
    hooks = {
        "before": "reenc_before_switch",
        "after": "reenc_after_switch",
        "registered": "reenc_registered",
        "temp": "reenc_temp_written",
    }

    def hook(name: str, data):
        if name == hooks[args.phase]:
            os._exit(exit_code)

    services = _services(cfg, auto_recover=False, fault_hook=hook)
    try:
        store = services["store"]
        keys = services["keys"]
        keys.ensure_test_key(2)
        if args.object_id:
            object_id = args.object_id
        else:
            keys.set_active(1)
            obj = store.write_object(
                io.BytesIO(b"crash-reencrypt-target"), len(b"crash-reencrypt-target"),
                binding_id=b"B" * 16, operation_key="crash-reencrypt-target",
                plaintext_sha256=__import__("hashlib").sha256(b"crash-reencrypt-target").hexdigest(),
            )
            object_id = obj["id"]
        keys.set_active(2)
        store.reencrypt_object(object_id, new_key_id=2, operation_key=f"crash-{args.phase}")
        return 0
    finally:
        _close(services)


def cmd_tombstone(args) -> int:
    cfg = _config(args)
    services = _services(cfg)
    try:
        print(json.dumps(services["store"].tombstone(args.object_id), ensure_ascii=False, indent=2, default=str))
        return 0
    finally:
        _close(services)


def cmd_reclaim(args) -> int:
    cfg = _config(args)
    services = _services(cfg)
    try:
        print(json.dumps(services["store"].reclaim(args.object_id), ensure_ascii=False, indent=2, default=str))
        return 0
    finally:
        _close(services)


def cmd_status(args) -> int:
    cfg = _config(args)
    services = _services(cfg)
    try:
        report = {
            "files_quota": services["files_quota"].quota_row("files"),
            "ai_quota": services["ai_quota"].quota_row("ai"),
            "objects": [
                {k: o[k] for k in ("id", "state", "plaintext_size", "cipher_bytes", "charge_bytes")}
                for o in services["store"].list_objects()
            ],
            "ai_blobs": services["ai"].list_blobs(),
            "keys": services["keys"].list_ids(),
        }
        print(json.dumps(report, ensure_ascii=False, indent=2, default=str))
        return 0
    finally:
        _close(services)


def cmd_permissions(args) -> int:
    cfg = _config(args)
    keys = KeyStore(cfg.data_root / "keys")
    report = {
        "keys_acl": keys.acl_report(),
        "data_root": str(cfg.data_root),
        "linux_contract": "POSIX 700 dirs / 600 key files; Windows ACL is best-effort only",
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


def cmd_vectors(args) -> int:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    test_key = bytes(range(32))
    enc_id = bytes.fromhex("00112233445566778899aabbccddeeff")
    binding = bytes.fromhex("ffeeddccbbaa99887766554433221100")
    output = {
        "kind": "public TEST vector; never a runtime key",
        "fixed_context_note": "samples below intentionally reuse one enc_id/context for byte comparison only; they are not a normal encryption lifecycle",
        "master_key_hex": test_key.hex(),
        "enc_id_hex": enc_id.hex(),
        "binding_id_hex": binding.hex(),
        "key_id": 1,
        "scope": 1,
        "scope_name": "human_final",
        "info_hex": (b"pcloud/enc/v2/" + bytes([1]) + (1).to_bytes(4, "big")).hex(),
        "block_size": penc2.BLOCK_SIZE,
        "samples": [],
        "lifecycle_samples": [],
    }
    for size in (0, 1, 5):
        plaintext = bytes((i * 5 + 1) % 256 for i in range(size))
        blob = penc2.encrypt_bytes(
            plaintext,
            scope=1,
            binding_id=binding,
            key_id=1,
            master_key=test_key,
            enc_id=enc_id,
        )
        info = b"pcloud/enc/v2/" + bytes([1]) + (1).to_bytes(4, "big")
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=enc_id, info=info).derive(test_key)
        output["samples"].append(
            {
                "plaintext_size": size,
                "plaintext_hex": plaintext.hex(),
                "derived_key_hex": derived.hex(),
                "header_hex": blob[:80].hex(),
                "header_tag_hex": blob[80:96].hex(),
                "cipher_hex": blob[96:].hex(),
                "ciphertext_size": len(blob),
            }
        )

    for index, size in enumerate((0, 1, 5)):
        lifecycle_enc = bytes([0xC0 + index]) * 16
        plaintext = bytes((i * 11 + index) % 256 for i in range(size))
        blob = penc2.encrypt_bytes(
            plaintext, scope=1, binding_id=binding, key_id=1,
            master_key=test_key, enc_id=lifecycle_enc,
        )
        info = b"pcloud/enc/v2/" + bytes([1]) + (1).to_bytes(4, "big")
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=lifecycle_enc, info=info).derive(test_key)
        output["lifecycle_samples"].append(
            {
                "enc_id_hex": lifecycle_enc.hex(),
                "plaintext_size": size,
                "plaintext_hex": plaintext.hex(),
                "derived_key_hex": derived.hex(),
                "header_hex": blob[:80].hex(),
                "header_tag_hex": blob[80:96].hex(),
                "cipher_hex": blob[96:].hex(),
                "ciphertext_size": len(blob),
            }
        )
    target = Path(args.output) if args.output else Path("docs/evidence/dev02/penc2_vectors.json")
    if not target.is_absolute():
        target = cfg_root() / target
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "path": str(target)}, ensure_ascii=False))
    return 0


def cfg_root() -> Path:
    from .config import PROJECT_ROOT

    return PROJECT_ROOT


def main(argv: list[str] | None = None) -> int:
    global _RECOVER_ON_OPEN
    parser = argparse.ArgumentParser(description="pcloud DEV-02 local storage CLI (synthetic data)")
    parser.add_argument("--data-root", help="override PCLOUD_DATA_ROOT")
    parser.add_argument("--no-recover", action="store_true",
                        help="open without running startup recovery (inspection only; writes are still gated in real use)")
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init-keys")
    init.add_argument("--key-id", type=int, default=1)
    init.set_defaults(func=cmd_init_keys)

    demo = sub.add_parser("demo")
    demo.add_argument("--size", type=int, default=4096)
    demo.set_defaults(func=cmd_demo)

    crash = sub.add_parser("crash-write")
    crash.add_argument("--size", type=int, default=64)
    crash.set_defaults(func=cmd_crash_write)

    recover = sub.add_parser("recover")
    recover.set_defaults(func=cmd_recover)

    gc = sub.add_parser("gc")
    gc.set_defaults(func=cmd_gc)

    cleanup = sub.add_parser("cleanup-quarantine")
    cleanup.add_argument("--allow-unknown", action="store_true")
    cleanup.set_defaults(func=cmd_cleanup_quarantine)

    status = sub.add_parser("status")
    status.set_defaults(func=cmd_status)

    read = sub.add_parser("read-object")
    read.add_argument("--id", dest="object_id", required=True)
    read.set_defaults(func=cmd_read_object)

    crash_reenc = sub.add_parser("crash-reencrypt")
    crash_reenc.add_argument("--phase", choices=["before", "after", "registered", "temp"], required=True)
    crash_reenc.add_argument("--object-id", dest="object_id")
    crash_reenc.set_defaults(func=cmd_crash_reencrypt)

    tombstone = sub.add_parser("tombstone")
    tombstone.add_argument("--id", dest="object_id", required=True)
    tombstone.set_defaults(func=cmd_tombstone)

    reclaim = sub.add_parser("reclaim")
    reclaim.add_argument("--id", dest="object_id", required=True)
    reclaim.set_defaults(func=cmd_reclaim)

    permissions = sub.add_parser("permissions")
    permissions.set_defaults(func=cmd_permissions)

    vectors = sub.add_parser("vectors")
    vectors.add_argument("--output")
    vectors.set_defaults(func=cmd_vectors)

    args = parser.parse_args(argv)
    if args.no_recover and args.command != "status":
        parser.error("--no-recover is inspection-only and only valid with the status command")
    _RECOVER_ON_OPEN = not args.no_recover
    _READ_ONLY_MODE = args.no_recover
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
