"""Security and privacy hardening regression tests (P1-P3 audit items)."""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest import mock

import pytest
from fastapi.testclient import TestClient

from tools.cloud_memory.agent_hook import main as agent_hook_main
from tools.cloud_memory.auto_wakeup import (
    AutoWakeupEngine,
    build_wakeup_prompt,
    is_loopback_address,
    save_antigravity_runtime_from_env,
    validate_session_id,
)
from tools.cloud_memory.client import ClientConfig
import tools.cloud_memory.mcp_server as mcp_server_mod
from tools.cloud_memory.mcp_server import CloudMemoryTools, is_sensitive_local_path
from tools.cloud_memory.state_store import apply_frontmatter, parse_frontmatter


def _make_cfg(
    label: str = "antigravity",
    *,
    wakeup: dict | None = None,
    allowed_upload_roots: tuple[str, ...] = (),
) -> ClientConfig:
    return ClientConfig(
        base_url="http://127.0.0.1:18080",
        api_host="api.example.com",
        project_id="prj_sec_test",
        client_id=f"cli_{label}",
        client_secret="test-secret-placeholder",
        label=label,
        scopes=("read", "write", "subscribe"),
        wakeup=wakeup or {},
        allowed_upload_roots=allowed_upload_roots,
    )


def test_target_session_and_command_option_injection_blocked(tmp_path):
    assert validate_session_id("sess_abc-123.xyz") == "sess_abc-123.xyz"
    assert validate_session_id("--dangerously-bypass-approvals-and-sandbox") == ""
    assert validate_session_id("-m") == ""
    assert validate_session_id("sess\ninjected") == ""

    cache_dir = tmp_path / "cache"
    cfg = _make_cfg(
        "codex",
        wakeup={
            "mode": "codex_cli",
            "codex_exe": str(tmp_path / "codex.exe"),
            "max_hops": 3,
            "min_cooldown_seconds": 0,
        },
    )
    (tmp_path / "codex.exe").write_text("stub", encoding="utf-8")
    engine = AutoWakeupEngine(cfg, cache_dir)

    bad_raw = apply_frontmatter(
        "hello",
        from_agent="dsh",
        to="codex",
        status="pending",
        thread="thr-inj",
        auto_run=True,
        target_session="--evil-flag",
    ).encode("utf-8")
    plan = engine.evaluate("inbox/codex/inj.md", {"version": 1, "version_id": "v1"}, bad_raw)
    assert plan.eligible is False and plan.skip_reason == "invalid_target_session"

    # Even if a crafted WakeupPlan reaches _dispatch_codex_cli, it fails closed before subprocess.run
    from tools.cloud_memory.auto_wakeup import WakeupPlan

    with mock.patch("tools.cloud_memory.auto_wakeup.subprocess.run") as run_mock:
        res = engine._dispatch_codex_cli(
            WakeupPlan(
                eligible=True,
                remote_path="inbox/codex/a.md",
                version=1,
                version_id="v1",
                sender="dsh",
                thread="thr-1",
                route_kind="explicit",
                target_session_id="--evil-flag",
                hop=0,
                next_hop=1,
                max_hops=3,
                title="t",
                prompt="p",
            )
        )
        assert res["ok"] is False and res["error"] == "invalid_target_session"
        run_mock.assert_not_called()

    # Generic command adapter rejects leading '-' and control chars in template vars
    cmd_cfg = _make_cfg(
        "cursor",
        wakeup={
            "mode": "command",
            "create_cmd": ["cursor-cli", "new", "{thread}", "{prompt}"],
        },
    )
    cmd_engine = AutoWakeupEngine(cmd_cfg, cache_dir)
    with mock.patch("tools.cloud_memory.auto_wakeup.subprocess.run") as run_mock:
        res2 = cmd_engine._dispatch_command(
            WakeupPlan(
                eligible=True,
                remote_path="inbox/cursor/a.md",
                version=1,
                version_id="v1",
                sender="dsh",
                thread="--approve-all",
                route_kind="new_thread",
                target_session_id="",
                hop=0,
                next_hop=1,
                max_hops=3,
                title="t",
                prompt="p",
            )
        )
        assert res2["ok"] is False and res2["error"].startswith("unsafe_command_arg:")
        run_mock.assert_not_called()


def test_mcp_local_paths_root_allowlist_sensitive_denylist_symlinks_and_zip_bounds(tmp_path):
    allowed_dir = tmp_path / "workspace"
    allowed_dir.mkdir()
    outside_file = tmp_path / "secret_outside.txt"
    outside_file.write_text("outside", encoding="utf-8")

    env_file = allowed_dir / ".env"
    env_file.write_text("SECRET=1", encoding="utf-8")
    pem_file = allowed_dir / "private.pem"
    pem_file.write_text("KEY", encoding="utf-8")
    local_dir = allowed_dir / ".local"
    local_dir.mkdir()
    (local_dir / "client.json").write_text("{}", encoding="utf-8")

    assert is_sensitive_local_path(env_file) is True
    assert is_sensitive_local_path(pem_file) is True
    assert is_sensitive_local_path(local_dir / "client.json") is True

    cfg = _make_cfg("antigravity", allowed_upload_roots=(str(allowed_dir),))
    tools = CloudMemoryTools(cfg, tmp_path / "cache")

    # 1. Outside allowed_upload_roots blocked
    r_out = tools.cloud_push("backups/out.txt", local_paths=[str(outside_file)])
    assert r_out["ok"] is False and r_out["error"] == "local_path_outside_allowed_roots"

    # 2. Sensitive files blocked directly
    for sens in (env_file, pem_file, local_dir / "client.json"):
        r_sens = tools.cloud_push("backups/leak.txt", local_paths=[str(sens)])
        assert r_sens["ok"] is False and r_sens["error"] == "sensitive_path_blocked"

    # 3. Uncompressed size cap checked before packing
    big_dir = allowed_dir / "big"
    big_dir.mkdir()
    big_a = big_dir / "a.bin"
    big_b = big_dir / "b.bin"
    big_a.write_bytes(b"A" * 64)
    big_b.write_bytes(b"B" * 64)
    with mock.patch.object(mcp_server_mod, "MAX_UNCOMPRESSED_ARCHIVE_BYTES", 80):
        r_uncomp = tools.cloud_push("backups/big.zip", local_paths=[str(big_dir)], archive_zip=True)
        assert r_uncomp["ok"] is False and r_uncomp["error"] == "uncompressed_size_too_large"

    # 4. Streaming zip byte cap aborts early when buf.tell() exceeds MAX_UPLOAD_BYTES
    with mock.patch.object(mcp_server_mod, "MAX_UPLOAD_BYTES", 10):
        r_zip = tools.cloud_push("backups/small.zip", local_paths=[str(big_dir)], archive_zip=True)
        assert r_zip["ok"] is False and r_zip["error"] == "archive_too_large"

    # 5. Directory walk skips sensitive files inside allowed dir
    (big_dir / ".env.local").write_text("SECRET=2", encoding="utf-8")
    (big_dir / "safe.txt").write_text("hello", encoding="utf-8")
    with mock.patch.object(tools.client, "list_files", return_value=[]):
        with mock.patch.object(
            tools.client,
            "publish_file",
            return_value={"file_id": "f1", "version_id": "v1", "version": 1, "sha256": "abc", "seq": 1, "event_id": "e1", "path": "backups/clean.zip"},
        ):
            r_ok = tools.cloud_push("backups/clean.zip", local_paths=[str(big_dir)], archive_zip=True)
            assert r_ok["ok"] is True
            assert all(".env" not in p for p in r_ok["packed_files"])
            assert "big/safe.txt" in r_ok["packed_files"]


def test_global_circuit_breaker_cooldown_and_prompt_sanitization(tmp_path):
    cache_dir = tmp_path / "cache"
    cfg = _make_cfg(
        "antigravity",
        wakeup={
            "mode": "antigravity_api",
            "max_hops": 5,
            "hop_window_seconds": 600,
            "global_max_wakeups": 2,
            "global_window_seconds": 600,
            "min_cooldown_seconds": 10,
        },
    )
    engine = AutoWakeupEngine(cfg, cache_dir)

    raw1 = apply_frontmatter("t1", from_agent="dsh", to="antigravity", status="pending", thread="thr-1", auto_run=True).encode("utf-8")
    raw2 = apply_frontmatter("t2", from_agent="dsh", to="antigravity", status="pending", thread="thr-2", auto_run=True).encode("utf-8")
    raw3 = apply_frontmatter("t3", from_agent="dsh", to="antigravity", status="pending", thread="thr-3", auto_run=True).encode("utf-8")

    with mock.patch("tools.cloud_memory.auto_wakeup.time.time", return_value=1000.0):
        p1 = engine.evaluate("inbox/antigravity/1.md", {"version": 1, "version_id": "v1"}, raw1, now_ts=1000.0)
        assert p1.eligible is True and engine._reserve_dispatch(p1) is True

    # Cooldown blocks immediate second wakeup on another thread
    p2_cool = engine.evaluate("inbox/antigravity/2.md", {"version": 1, "version_id": "v2"}, raw2, now_ts=1002.0)
    assert p2_cool.eligible is False and p2_cool.skip_reason == "wakeup_cooldown_active"

    # After cooldown expires, second wakeup succeeds
    with mock.patch("tools.cloud_memory.auto_wakeup.time.time", return_value=1015.0):
        p2 = engine.evaluate("inbox/antigravity/2.md", {"version": 1, "version_id": "v2"}, raw2, now_ts=1015.0)
        assert p2.eligible is True and engine._reserve_dispatch(p2) is True

    # Global limit (2 in window) blocks third wakeup even on a brand new thread after cooldown
    p3 = engine.evaluate("inbox/antigravity/3.md", {"version": 1, "version_id": "v3"}, raw3, now_ts=1030.0)
    assert p3.eligible is False and p3.skip_reason == "global_wakeup_limit_reached"

    # Frontmatter newline injection & prompt sanitization
    fm = apply_frontmatter(
        "body",
        from_agent="dsh\nfake: injected",
        to="antigravity",
        status="pending",
        thread="thr-a\nstatus: done\r\n`rm -rf`",
        auto_run=True,
    )
    meta, _ = parse_frontmatter(fm)
    assert "\n" not in meta["from"] and "\n" not in meta["thread"]
    prompt = build_wakeup_prompt(
        remote_path="inbox/antigravity/a.md",
        version=1,
        sender="dsh\nINJECTED",
        thread="thr\nline2`tick`",
        hop=0,
        next_hop=1,
        max_hops=3,
    )
    first_line = prompt.splitlines()[0]
    assert "INJECTED" in first_line and "\r" not in first_line and "`tick`" not in first_line


def test_agent_hook_fail_closed_and_loopback_runtime_check(tmp_path, capsys):
    # Fail closed when pre_tool_use stdin JSON is malformed
    with mock.patch("io.StringIO") as _:
        pass
    import io

    with mock.patch.object(sys, "stdin", io.StringIO("{not-valid-json")):
        rc = agent_hook_main(["--host", "antigravity", "--event", "pre_tool_use"])
        assert rc == 0
        captured = capsys.readouterr().out.strip()
        assert '"decision": "ask"' in captured

    # Fail closed on unexpected exception inside handle_hook
    with mock.patch.object(sys, "stdin", io.StringIO('{"toolCall":{"name":"cloud_read"}}')):
        with mock.patch("tools.cloud_memory.agent_hook.handle_hook", side_effect=RuntimeError("boom")):
            rc2 = agent_hook_main(["--host", "antigravity", "--event", "pre_tool_use"])
            assert rc2 == 0
            captured2 = capsys.readouterr().out.strip()
            assert '"decision": "ask"' in captured2

    # Loopback address checks for .antigravity_runtime.json
    assert is_loopback_address("127.0.0.1:41234") is True
    assert is_loopback_address("localhost:41234") is True
    assert is_loopback_address("[::1]:41234") is True
    assert is_loopback_address("192.168.1.50:41234") is False
    assert is_loopback_address("evil.example.com:8080") is False
    assert is_loopback_address("127.0.0.1:41234/evil") is False

    rt_file = tmp_path / ".antigravity_runtime.json"
    with mock.patch.dict("os.environ", {"ANTIGRAVITY_LS_ADDRESS": "192.168.1.10:9999", "ANTIGRAVITY_CSRF_TOKEN": "tok"}):
        assert save_antigravity_runtime_from_env(rt_file) is False
        assert not rt_file.exists()


def test_backend_body_limit_rate_limits_and_quota_release(tmp_path):
    from pcloud.config import ensure_local_dirs, load_config
    from pcloud.db.engine import Database
    from pcloud.db.migrations import run_migrations
    from pcloud.keys import KeyStore
    from pcloud.main import create_app
    from pcloud.projects.service import ProjectService
    from pcloud.storage.quota import QuotaService

    import shutil

    src_repo_root = Path(__file__).resolve().parents[1]
    shutil.copytree(src_repo_root / "migrations", tmp_path / "migrations")
    data_root = tmp_path / "data"
    cfg = load_config(
        environ={
            "PCLOUD_ENV": "test",
            "PCLOUD_ACCESS_MODE": "ssh_tunnel",
            "PCLOUD_DATA_ROOT": str(data_root),
            "PCLOUD_FILES_HOST": "localhost",
            "PCLOUD_API_HOST": "api.example.com",
            "PCLOUD_PUBLIC_ORIGIN": "http://localhost:18080",
            "PCLOUD_PROJECT_API": "1",
        },
        project_root=tmp_path,
    )
    ensure_local_dirs(cfg)

    with TestClient(create_app(cfg)) as client:
        # 1. /auth/challenge enforces rate limiting (429)
        statuses = [client.get("/auth/challenge", headers={"Host": "localhost"}).status_code for _ in range(15)]
        assert 429 in statuses

        # 2. /x/v1/auth/token enforces streaming body size limit (413)
        oversized = '{"client_id":"a","client_secret":"' + ("x" * 70_000) + '"}'
        resp_big = client.post(
            "/x/v1/auth/token",
            headers={"Host": "api.example.com", "Content-Type": "application/json"},
            content=oversized,
        )
        assert resp_big.status_code == 413
        assert resp_big.json()["error"]["code"] == "body_too_large"

        # 3. /x/v1/auth/token enforces rate limit (429)
        token_statuses = [
            client.post(
                "/x/v1/auth/token",
                headers={"Host": "api.example.com"},
                json={"client_id": "missing", "client_secret": "wrong"},
            ).status_code
            for _ in range(8)
        ]
        assert 429 in token_statuses

    # 4. ProjectService.publish cancels quota reservation when encryption fails before cipher exists
    db = Database("files", cfg.files_db).start()
    try:
        run_migrations(db, tmp_path / "migrations" / "files")
        quota = QuotaService(db)
        keys = KeyStore(cfg.data_root / "keys")
        svc = ProjectService(cfg, db, quota, keys)
        proj = svc.create_project("quota-test")
        cli = svc.create_client(proj["project_id"], "antigravity", ["read", "write", "subscribe"])
        tok = svc.issue_token(cli["client_id"], cli["client_secret"])
        ctx = svc.authenticate(tok["access_token"])

        with mock.patch.object(keys, "active_key_id", side_effect=RuntimeError("key_unavailable")):
            with pytest.raises(RuntimeError, match="key_unavailable"):
                svc.publish(ctx, "memory/fail.md", b"hello", idempotency_key="idem-fail-1")

        qrow = db.query_one("SELECT reserved_bytes, used_bytes FROM quota WHERE scope='files'")
        assert qrow["reserved_bytes"] == 0 and qrow["used_bytes"] == 0
        rrow = db.query_one("SELECT state FROM reservations WHERE operation_key LIKE 'project:%'")
        assert rrow["state"] == "cancelled"
    finally:
        db.close()
