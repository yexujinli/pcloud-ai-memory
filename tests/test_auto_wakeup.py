"""Tests for universal SSE auto-wakeup, 3-level thread routing, safety valves, and multi-host adapters."""
from __future__ import annotations

import http.server
import json
import subprocess
import threading
import time
from pathlib import Path
from unittest import mock

from tools.cloud_memory.auto_wakeup import (
    AutoWakeupEngine,
    load_thread_routes,
    resolve_antigravity_endpoint,
    save_antigravity_runtime_from_env,
    save_thread_route,
)
from tools.cloud_memory.client import ClientConfig, atomic_write_bytes, atomic_write_json
from tools.cloud_memory.mcp_server import CloudMemoryTools, validate_cloud_path
from tools.cloud_memory.sse_sync import SseSyncRunner
from tools.cloud_memory.state_store import apply_frontmatter, mark_local_read, parse_frontmatter


def _make_cfg(label: str, *, wakeup: dict | None = None, base_url: str = "http://127.0.0.1:18080") -> ClientConfig:
    return ClientConfig(
        base_url=base_url,
        api_host="api.example.com",
        project_id="prj_test",
        client_id=f"cli_{label}",
        client_secret="test-secret-never-leak",
        label=label,
        scopes=("read", "write", "subscribe"),
        wakeup=wakeup or {},
    )


def test_wakeup_safety_valves_and_circuit_breaker(tmp_path):
    cache_dir = tmp_path / "cache"
    cfg = _make_cfg("antigravity", wakeup={"mode": "antigravity_api", "max_hops": 3, "hop_window_seconds": 600})
    engine = AutoWakeupEngine(cfg, cache_dir)
    rec = {"path": "inbox/antigravity/task.md", "version": 1, "version_id": "ver_1"}

    # 1. Without auto_run: true -> passive reminder only, never wakes
    plain = apply_frontmatter("please check", from_agent="dsh", to="antigravity", status="pending", thread="thr-1").encode("utf-8")
    p_plain = engine.evaluate("inbox/antigravity/task.md", rec, plain)
    assert p_plain.eligible is False and p_plain.skip_reason == "auto_run_not_enabled"

    # 2. Self-originated -> blocked
    self_msg = apply_frontmatter("self", from_agent="antigravity", to="antigravity", status="pending", thread="thr-1", auto_run=True).encode("utf-8")
    assert engine.evaluate("inbox/antigravity/task.md", rec, self_msg).skip_reason == "self_originated"

    # 3. Done status -> blocked
    done_msg = apply_frontmatter("done", from_agent="dsh", to="antigravity", status="done", thread="thr-1", auto_run=True).encode("utf-8")
    assert engine.evaluate("inbox/antigravity/task.md", rec, done_msg).skip_reason == "already_done"

    # 4. Hop limit reached (hop >= max_hops) -> blocked
    exhausted = apply_frontmatter("loop", from_agent="dsh", to="antigravity", status="pending", thread="thr-1", auto_run=True, hop=3).encode("utf-8")
    assert engine.evaluate("inbox/antigravity/task.md", rec, exhausted).skip_reason == "hop_limit_reached"

    # 5. Valid auto_run -> eligible (new_thread)
    valid = apply_frontmatter("run this", from_agent="dsh", to="antigravity", status="pending", thread="thr-1", auto_run=True, hop=0).encode("utf-8")
    plan = engine.evaluate("inbox/antigravity/task.md", rec, valid)
    assert plan.eligible is True
    assert plan.route_kind == "new_thread"
    assert plan.next_hop == 1 and plan.max_hops == 3
    assert "thr-1" in plan.title and "inbox/antigravity/task.md" in plan.prompt

    # 6. Locally read -> blocked
    mark_local_read(cache_dir, "antigravity", "inbox/antigravity/task.md", version_id="ver_1", version=1)
    assert engine.evaluate("inbox/antigravity/task.md", rec, valid).skip_reason == "already_read"


def test_wakeup_rolling_window_and_version_dedup(tmp_path):
    cache_dir = tmp_path / "cache"
    cfg = _make_cfg(
        "codex",
        wakeup={"mode": "codex_cli", "max_hops": 2, "hop_window_seconds": 600, "min_cooldown_seconds": 0},
    )
    engine = AutoWakeupEngine(cfg, cache_dir)

    raw = apply_frontmatter("step", from_agent="antigravity", to="codex", status="pending", thread="thr-roll", auto_run=True, hop=0).encode("utf-8")
    rec1 = {"path": "inbox/codex/t.md", "version": 1, "version_id": "ver_1"}
    plan1 = engine.evaluate("inbox/codex/t.md", rec1, raw)
    assert plan1.eligible is True
    assert engine._reserve_dispatch(plan1) is True

    # Same version cannot be reserved twice
    assert engine.evaluate("inbox/codex/t.md", rec1, raw).skip_reason == "already_dispatched"

    # Second version OK (under max_hops=2)
    rec2 = {"path": "inbox/codex/t.md", "version": 2, "version_id": "ver_2"}
    plan2 = engine.evaluate("inbox/codex/t.md", rec2, raw)
    assert plan2.eligible is True
    assert engine._reserve_dispatch(plan2) is True

    # Third version within rolling window opens circuit breaker even if hop=0
    rec3 = {"path": "inbox/codex/t.md", "version": 3, "version_id": "ver_3"}
    assert engine.evaluate("inbox/codex/t.md", rec3, raw).skip_reason == "rolling_hop_limit_reached"


def test_antigravity_adapter_and_3_level_routing(tmp_path):
    received_calls: list[dict] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received_calls.append({"path": self.path, "csrf": self.headers.get("x-antigravity-csrf-token"), "body": body})
            resp = json.dumps({"conversation": {"id": f"conv_{len(received_calls)}"}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    runtime_file = tmp_path / ".antigravity_runtime.json"
    cache_dir = tmp_path / "cache"
    try:
        addr = f"127.0.0.1:{srv.server_address[1]}"
        with mock.patch.dict("os.environ", {"ANTIGRAVITY_LS_ADDRESS": addr, "ANTIGRAVITY_CSRF_TOKEN": "csrf-xyz", "ANTIGRAVITY_PROJECT_ID": "prj_ide"}):
            assert save_antigravity_runtime_from_env(runtime_file) is True

        # Even without env vars, resolve_antigravity_endpoint reads saved runtime file
        with mock.patch.dict("os.environ", {}, clear=True):
            assert resolve_antigravity_endpoint(runtime_file) == (addr, "csrf-xyz", "prj_ide")

            cfg = _make_cfg(
                "antigravity",
                wakeup={"mode": "antigravity_api", "model": "flash", "max_hops": 3, "min_cooldown_seconds": 0},
            )
            engine = AutoWakeupEngine(cfg, cache_dir, antigravity_runtime_path=runtime_file)

            msg1 = apply_frontmatter("task 1", from_agent="dsh", to="antigravity", status="pending", thread="thr-ag", auto_run=True).encode("utf-8")
            res1 = engine.handle_live_file(
                "inbox/antigravity/m1.md",
                {"path": "inbox/antigravity/m1.md", "version": 1, "version_id": "ver_a1"},
                msg1,
                async_dispatch=False,
            )
            assert res1["triggered"] is True and res1["route_kind"] == "new_thread"
            assert res1["result"]["ok"] is True and res1["result"]["session_id"] == "conv_1"

            routes = load_thread_routes(cache_dir, "antigravity")
            assert routes["thr-ag"]["session_id"] == "conv_1"

            # Next hop on same thread detects existing_thread and embeds prior session ID in prompt
            msg2 = apply_frontmatter("task 2", from_agent="dsh", to="antigravity", status="pending", thread="thr-ag", auto_run=True, hop=1).encode("utf-8")
            res2 = engine.handle_live_file(
                "inbox/antigravity/m1.md",
                {"path": "inbox/antigravity/m1.md", "version": 2, "version_id": "ver_a2"},
                msg2,
                async_dispatch=False,
            )
            assert res2["triggered"] is True and res2["route_kind"] == "existing_thread"
            assert "conv_1" in received_calls[1]["body"]["prompt"][0]["text"]
            assert received_calls[0]["csrf"] == "csrf-xyz"
            assert received_calls[0]["body"]["projectId"] == "prj_ide"

            # Level 1: Explicit target_session
            msg_exp = apply_frontmatter("explicit", from_agent="dsh", to="antigravity", status="pending", thread="thr-other", auto_run=True, target_session="conv_manual").encode("utf-8")
            plan_exp = engine.evaluate("inbox/antigravity/m2.md", {"version": 1, "version_id": "ver_exp"}, msg_exp)
            assert plan_exp.eligible is True and plan_exp.route_kind == "explicit" and plan_exp.target_session_id == "conv_manual"
    finally:
        srv.shutdown()
        srv.server_close()


def test_codex_cli_and_generic_command_adapters(tmp_path):
    cache_dir = tmp_path / "cache"
    fake_exe = tmp_path / "codex.exe"
    fake_exe.write_text("stub", encoding="utf-8")

    cfg = _make_cfg(
        "codex",
        wakeup={
            "mode": "codex_cli",
            "codex_exe": str(fake_exe),
            "workdir": str(tmp_path),
            "max_hops": 3,
            "min_cooldown_seconds": 0,
        },
    )
    engine = AutoWakeupEngine(cfg, cache_dir)
    invoked: list[list[str]] = []

    def fake_run(cmd, **kwargs):
        invoked.append(list(cmd))
        if len(invoked) == 1:
            return subprocess.CompletedProcess(cmd, 0, stdout='{"type":"thread.started","thread_id":"codex_thr_99"}\n', stderr="")
        if len(invoked) == 2:
            # Verify resume uses existing session id
            return subprocess.CompletedProcess(cmd, 0, stdout='{"type":"turn.completed"}\n', stderr="")
        # 3rd call: simulate failed resume -> fallback to new session
        if "resume" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not found")
        return subprocess.CompletedProcess(cmd, 0, stdout='{"type":"thread.started","thread_id":"codex_thr_fallback"}\n', stderr="")

    with mock.patch("tools.cloud_memory.auto_wakeup.subprocess.run", side_effect=fake_run):
        m1 = apply_frontmatter("go", from_agent="antigravity", to="codex", status="pending", thread="thr-c1", auto_run=True).encode("utf-8")
        r1 = engine.handle_live_file("inbox/codex/c1.md", {"version": 1, "version_id": "vc1"}, m1, async_dispatch=False)
        assert r1["result"]["ok"] is True and r1["result"]["session_id"] == "codex_thr_99"
        assert "--dangerously-bypass-approvals-and-sandbox" not in invoked[0]
        assert "--approve-for-me" not in invoked[0]

        m2 = apply_frontmatter("go2", from_agent="dsh", to="codex", status="pending", thread="thr-c1", auto_run=True, hop=1).encode("utf-8")
        r2 = engine.handle_live_file("inbox/codex/c1.md", {"version": 2, "version_id": "vc2"}, m2, async_dispatch=False)
        assert r2["route_kind"] == "existing_thread"
        assert invoked[1][1:7] == ["exec", "resume", "--json", "--skip-git-repo-check", "--", "codex_thr_99"]

        save_thread_route(cache_dir, "codex", "thr-stale", "old_missing_id")
        m3 = apply_frontmatter("go3", from_agent="dsh", to="codex", status="pending", thread="thr-stale", auto_run=True).encode("utf-8")
        r3 = engine.handle_live_file("inbox/codex/c2.md", {"version": 1, "version_id": "vc3"}, m3, async_dispatch=False)
        assert r3["result"]["session_id"] == "codex_thr_fallback"
        assert len(invoked) == 4  # resume attempted, then fell back to exec

    # Generic command adapter for any future MCP host (e.g., cursor / claude-code)
    generic_cfg = _make_cfg(
        "cursor",
        wakeup={
            "mode": "command",
            "workdir": str(tmp_path),
            "create_cmd": ["cursor-cli", "new", "--title", "{title}", "--prompt", "{prompt}"],
            "resume_cmd": ["cursor-cli", "resume", "{session_id}", "{prompt}"],
            "max_hops": 3,
            "min_cooldown_seconds": 0,
        },
    )
    generic_engine = AutoWakeupEngine(generic_cfg, cache_dir)
    cmd_calls: list[list[str]] = []

    def fake_cmd_run(cmd, **kwargs):
        cmd_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"session_id":"cur_001"}\n', stderr="")

    with mock.patch("tools.cloud_memory.auto_wakeup.subprocess.run", side_effect=fake_cmd_run):
        gm1 = apply_frontmatter("hi cursor", from_agent="dsh", to="cursor", status="pending", thread="thr-cur", auto_run=True).encode("utf-8")
        gr1 = generic_engine.handle_live_file("inbox/cursor/g1.md", {"version": 1, "version_id": "vg1"}, gm1, async_dispatch=False)
        assert gr1["result"]["ok"] is True and gr1["result"]["session_id"] == "cur_001"
        assert cmd_calls[0][:3] == ["cursor-cli", "new", "--title"]

        gm2 = apply_frontmatter("hi again", from_agent="dsh", to="cursor", status="pending", thread="thr-cur", auto_run=True, hop=1).encode("utf-8")
        gr2 = generic_engine.handle_live_file("inbox/cursor/g1.md", {"version": 2, "version_id": "vg2"}, gm2, async_dispatch=False)
        assert gr2["route_kind"] == "existing_thread"
        assert cmd_calls[1][:3] == ["cursor-cli", "resume", "cur_001"]


def test_sse_catch_up_never_wakes_only_live_sse_wakes(tmp_path):
    raw_content = apply_frontmatter("auto task", from_agent="dsh", to="antigravity", status="pending", thread="thr-live", auto_run=True).encode("utf-8")
    import hashlib
    sha = hashlib.sha256(raw_content).hexdigest()

    events = [
        {
            "event_id": "evt_1",
            "seq": 1,
            "type": "file.published",
            "file_id": "file_1",
            "version_id": "ver_1",
            "path": "inbox/antigravity/hist.md",
            "version": 1,
            "size": len(raw_content),
            "sha256": sha,
            "created_at_ms": 1700000000000,
        },
        {
            "event_id": "evt_2",
            "seq": 2,
            "type": "file.published",
            "file_id": "file_2",
            "version_id": "ver_2",
            "path": "inbox/antigravity/live.md",
            "version": 1,
            "size": len(raw_content),
            "sha256": sha,
            "created_at_ms": 1700000001000,
        },
    ]

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            return

        def _json(self, code: int, obj: dict) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length > 0:
                self.rfile.read(length)
            if self.path == "/x/v1/auth/token":
                self._json(200, {"access_token": "tok", "expires_at_ms": int(time.time() * 1000) + 3600_000, "client_id": "cli_antigravity", "project_id": "prj_test", "scopes": ["read", "subscribe"]})
                return
            if self.path == "/x/v1/receipts":
                self._json(202, {"receipt_id": "rcp", "status": "ok"})
                return
            self._json(404, {})

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/x/v1/projects/prj_test/events?"):
                self._json(200, {"events": [events[0]], "next_after": 1, "retained_from": 1})
                return
            if self.path.endswith("/content"):
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(raw_content)))
                self.send_header("X-Project-Sha256", sha)
                self.send_header("X-Project-Version", "1")
                self.send_header("X-Project-Version-Id", "ver_1")
                self.end_headers()
                self.wfile.write(raw_content)
                return
            self._json(404, {})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = _make_cfg("antigravity", base_url=f"http://127.0.0.1:{srv.server_address[1]}", wakeup={"mode": "antigravity_api"})
        runner = SseSyncRunner(cfg, tmp_path / "cache", quiet=True)
        calls: list[str] = []
        with mock.patch.object(runner.wakeup, "handle_live_file", side_effect=lambda p, *_a, **_kw: calls.append(p) or {"triggered": True}):
            assert runner.catch_up() == 1
            assert calls == []  # Historical catch-up MUST NOT wake
            runner.handle_event(events[1], live=True)
            assert calls == ["inbox/antigravity/live.md"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_cloud_push_auto_run_frontmatter_and_dynamic_inbox_labels(tmp_path):
    norm, err = validate_cloud_path("inbox/cursor/task.md", allowed_inbox_labels={"codex", "antigravity", "dsh", "cursor"})
    assert err is None and norm == "inbox/cursor/task.md"

    _, err_bad = validate_cloud_path("inbox/unknown/task.md", allowed_inbox_labels={"codex", "antigravity", "dsh"})
    assert err_bad is not None and err_bad["error"] == "invalid_cloud_path"

    fm = apply_frontmatter(
        "handoff body",
        from_agent="antigravity",
        to="dsh",
        status="pending",
        thread="thr-fm",
        auto_run=True,
        hop=1,
        max_hops=4,
        target_session="sess-42",
    )
    meta, body = parse_frontmatter(fm)
    assert meta["auto_run"] == "true"
    assert meta["hop"] == "1"
    assert meta["max_hops"] == "4"
    assert meta["target_session"] == "sess-42"
    assert body.strip() == "handoff body"


def test_mcp_tools_cloud_push_auto_run_and_agent_hook(tmp_path):
    import base64
    from tools.cloud_memory.agent_hook import handle_hook
    from tools.cloud_memory.mcp_server import _FALLBACK_TOOL_DEFS

    published: list[dict] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:  # noqa: A002
            return

        def _json(self, code: int, obj: dict) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads((self.rfile.read(length) if length else b"{}").decode("utf-8"))
            if self.path == "/x/v1/auth/token":
                self._json(200, {"access_token": "tok", "expires_at_ms": int(time.time() * 1000) + 3600_000, "client_id": "cli_antigravity", "project_id": "prj_test", "scopes": ["read", "write", "subscribe"]})
                return
            if self.path == "/x/v1/projects/prj_test/files/versions":
                published.append(body)
                self._json(201, {"project_id": "prj_test", "file_id": "file_1", "version_id": "ver_1", "version": 1, "sha256": body["sha256"], "seq": 1, "event_id": "evt_1", "path": body["path"]})
                return
            self._json(404, {})

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/x/v1/projects/prj_test/files":
                self._json(200, {"files": []})
                return
            self._json(404, {})

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        assert [d["name"] for d in _FALLBACK_TOOL_DEFS] == ["cloud_read", "cloud_push"]
        cfg = _make_cfg("antigravity", base_url=f"http://127.0.0.1:{srv.server_address[1]}", wakeup={"mode": "antigravity_api"})
        tools = CloudMemoryTools(cfg, tmp_path / "cache")
        ov = tools.cloud_read(source="cache")
        assert ov["identity"]["wakeup_mode"] == "antigravity_api"

        res = tools.cloud_push(
            "inbox/dsh/auto-task.md",
            content="please run next step",
            to="dsh",
            thread="thr-e2e",
            auto_run=True,
            hop=0,
            max_hops=3,
        )
        assert res["ok"] is True and len(published) == 1
        meta, _ = parse_frontmatter(base64.b64decode(published[0]["content_b64"]).decode("utf-8"))
        assert meta["from"] == "antigravity"
        assert meta["to"] == "dsh"
        assert meta["auto_run"] == "true"
        assert meta["hop"] == "0"
        assert meta["max_hops"] == "3"

        allow_out, _ = handle_hook(
            host="antigravity",
            event="pre_tool_use",
            payload={"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "cloud-memory", "ToolName": "cloud_read", "Arguments": {}}}},
        )
        assert allow_out == {"decision": "allow"}
        ask_out, _ = handle_hook(
            host="antigravity",
            event="pre_tool_use",
            payload={"toolCall": {"name": "call_mcp_tool", "args": {"ServerName": "cloud-memory", "ToolName": "cloud_push", "Arguments": {"path": "inbox/dsh/a.md", "content": "x"}}}},
        )
        assert ask_out["decision"] == "ask"
    finally:
        srv.shutdown()
        srv.server_close()
