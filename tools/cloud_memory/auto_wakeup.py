"""Universal SSE auto-wakeup & 3-level thread-to-session router for all MCP hosts.

Architecture:
- 3-level conversation window routing (`thread_routes_<label>.json`):
  1. Explicit `target_session` in frontmatter (or `wakeup.fixed_session_id` in client config).
  2. Existing `thread` already bound to a conversation/session ID -> route back to the SAME window.
  3. New `thread` -> create a brand-new dedicated conversation window titled `[云端交接] <thread>`
     and record `thread -> session_id` in `thread_routes_<label>.json`.

- 3 mandatory safety valves (anti-loop, anti-token-burn, approval-preserving):
  1. Explicit `auto_run: true` required in frontmatter (normal notices stay passive reminders).
  2. Anti-ping-pong circuit breaker: `hop < max_hops` (default 3, hard ceiling 10), rolling
     10-minute per-thread hop window, per-`(path, version_id)` one-shot dedup, live-SSE-only
     (never fires on historical catch-up), and never wakes on self-writes (`from == label`).
  3. Approval gates stay strictly enforced across all hosts (never passes bypass flags).

- Universal host adapters (selected via `client.json`'s `wakeup.mode`):
  - `antigravity_api`: Antigravity local `ConversationService/CreateConversation` (HTTP+JSON).
  - `codex_cli`: OpenAI Codex `codex.exe exec` / `codex.exe exec resume <session_id>`.
  - `dsh_plugin`: Handled natively in-process by `dsh-cloud-memory-gate.mjs` via `sessionController`.
  - `command`: Generic argv-list adapter for ANY future MCP client (zero code changes).
  - `disabled`: Explicit opt-out.
"""
from __future__ import annotations

import datetime
import glob
import ipaddress
import json
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from tools.cloud_memory.client import (
    DEV_ROOT,
    ClientConfig,
    _NO_PROXY_OPENER,
    atomic_write_json,
)
from tools.cloud_memory.state_store import (
    _DONE_STATUSES,
    _safe_label,
    is_locally_read,
    parse_frontmatter,
)

DEFAULT_MAX_HOPS = 3
HARD_MAX_HOPS = 10
DEFAULT_HOP_WINDOW_SECONDS = 600
DEFAULT_GLOBAL_MAX_WAKEUPS = 10
HARD_GLOBAL_MAX_WAKEUPS = 50
DEFAULT_GLOBAL_WINDOW_SECONDS = 600
DEFAULT_MIN_COOLDOWN_SECONDS = 5
MAX_DISPATCHED_RECORDS = 512
ANTIGRAVITY_RUNTIME_FILE = DEV_ROOT / ".local" / "cloud-client" / ".antigravity_runtime.json"
_SAFE_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def validate_session_id(val: Any) -> str:
    """Validate an external session/conversation ID against option-injection & control chars."""
    s = str(val or "").strip()
    if not s or not _SAFE_SESSION_ID_RE.fullmatch(s):
        return ""
    return s


def _sanitize_inline(val: Any, max_len: int = 120) -> str:
    """Normalize untrusted metadata into single-line text without backticks or control chars."""
    s = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(val or ""))
    s = s.replace("`", "'")
    s = re.sub(r" +", " ", s).strip()
    if len(s) > max_len:
        s = s[:max_len].rstrip()
    return s


def is_loopback_address(addr: str) -> bool:
    """Return True iff `addr` is `host:port` pointing strictly to a loopback host."""
    raw = str(addr or "").strip()
    if not raw or any(ch.isspace() or ord(ch) < 32 for ch in raw):
        return False
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
    except Exception:
        return False
    if (
        parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        return False
    try:
        port = parsed.port
    except ValueError:
        return False
    host = parsed.hostname
    if not host or port is None or not (1 <= port <= 65535):
        return False
    if host.casefold() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_bool_true(val: Any) -> bool:
    if isinstance(val, bool):
        return val
    return str(val or "").strip().casefold() in {"true", "1", "yes", "on"}


def _parse_int(val: Any, default: int) -> int:
    try:
        return int(str(val).strip())
    except Exception:
        return default


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        parsed = json.loads(path.read_text(encoding="utf-8"))
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def thread_routes_path(cache_dir: Path, label: str) -> Path:
    return cache_dir / f"thread_routes_{_safe_label(label)}.json"


def wakeup_state_path(cache_dir: Path, label: str) -> Path:
    return cache_dir / f"wakeup_state_{_safe_label(label)}.json"


def load_thread_routes(cache_dir: Path, label: str) -> dict[str, dict[str, Any]]:
    raw = _load_json_dict(thread_routes_path(cache_dir, label))
    return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)}


def save_thread_route(
    cache_dir: Path,
    label: str,
    thread: str,
    session_id: str,
    *,
    host_mode: str = "",
    last_path: str = "",
    title: str = "",
) -> None:
    clean_thread = _sanitize_inline(thread, 120)
    clean_sid = validate_session_id(session_id)
    if not clean_thread or not clean_sid:
        return
    routes = load_thread_routes(cache_dir, label)
    routes[clean_thread] = {
        "session_id": clean_sid,
        "host_mode": host_mode,
        "last_path": last_path,
        "title": title or f"[云端交接] {clean_thread}",
        "updated_at": _utc_now_iso(),
    }
    atomic_write_json(thread_routes_path(cache_dir, label), routes)


def save_antigravity_runtime_from_env(runtime_path: Path = ANTIGRAVITY_RUNTIME_FILE) -> bool:
    """Persist Antigravity's documented local LS address/token when running inside an Antigravity hook.

    Stored only inside gitignored `.local/cloud-client/` with 0o600 permissions,
    never logged, printed, or uploaded. Refuses non-loopback addresses.
    """
    addr = str(os.environ.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
    token = str(os.environ.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
    if not addr or not token or not is_loopback_address(addr):
        return False
    project_id = str(os.environ.get("ANTIGRAVITY_PROJECT_ID") or "").strip()
    existing = _load_json_dict(runtime_path)
    if (
        existing.get("address") == addr
        and existing.get("csrf_token") == token
        and existing.get("project_id", "") == project_id
    ):
        return True
    try:
        atomic_write_json(
            runtime_path,
            {
                "address": addr,
                "csrf_token": token,
                "project_id": project_id,
                "updated_at": _utc_now_iso(),
            },
            mode=0o600,
        )
        return True
    except Exception:
        return False


def resolve_antigravity_endpoint(
    runtime_path: Path = ANTIGRAVITY_RUNTIME_FILE,
) -> tuple[str, str, str]:
    """Return `(address, csrf_token, project_id)` from env first, then local runtime cache."""
    addr = str(os.environ.get("ANTIGRAVITY_LS_ADDRESS") or "").strip()
    token = str(os.environ.get("ANTIGRAVITY_CSRF_TOKEN") or "").strip()
    project_id = str(os.environ.get("ANTIGRAVITY_PROJECT_ID") or "").strip()
    if addr and token:
        return addr, token, project_id
    saved = _load_json_dict(runtime_path)
    return (
        str(saved.get("address") or "").strip(),
        str(saved.get("csrf_token") or "").strip(),
        str(saved.get("project_id") or "").strip(),
    )


def discover_codex_exe(configured: str = "") -> str:
    if configured and Path(configured).is_file():
        return str(Path(configured))
    found = shutil.which("codex") or shutil.which("codex.exe")
    if found:
        return found
    if os.name == "nt":
        pattern = r"C:\Program Files\WindowsApps\OpenAI.Codex_*\app\resources\codex.exe"
        matches = sorted(glob.glob(pattern), reverse=True)
        for cand in matches:
            if Path(cand).is_file():
                return cand
    return ""


@dataclass(frozen=True)
class WakeupPlan:
    eligible: bool
    skip_reason: str = ""
    remote_path: str = ""
    version: int = 0
    version_id: str = ""
    sender: str = ""
    thread: str = ""
    route_kind: str = ""  # "explicit" | "existing_thread" | "new_thread"
    target_session_id: str = ""
    hop: int = 0
    next_hop: int = 1
    max_hops: int = DEFAULT_MAX_HOPS
    title: str = ""
    prompt: str = ""


def build_wakeup_prompt(
    *,
    remote_path: str,
    version: int,
    sender: str,
    thread: str,
    hop: int,
    next_hop: int,
    max_hops: int,
    prior_session_id: str = "",
) -> str:
    safe_sender = _sanitize_inline(sender, 64) or "其他客户端"
    safe_path = _sanitize_inline(remote_path, 200)
    safe_thread = _sanitize_inline(thread, 120) or safe_path
    safe_prior = validate_session_id(prior_session_id)
    lines = [
        f"[云端交接自动唤醒] 收到来自 {safe_sender} 的云端交接单：`{safe_path}` (v{version}，thread=`{safe_thread}`，第 {next_hop}/{max_hops} 跳)。",
        f"1. 请先调用 `cloud_read(path=\"{safe_path}\")` 读取完整交接内容，并按其中要求执行。",
    ]
    if safe_prior:
        lines.append(f"2. 该线程此前对应的会话 ID：`{safe_prior}`（如需延续上下文请结合 `cloud_read` 中的云端记录）。")
    if next_hop >= max_hops:
        lines.append(
            f"3. 注意防循环上限：本线程已达最大自动跳数（{next_hop}/{max_hops}）；如需回写云端，请不要再开启 `auto_run=True`。"
        )
    else:
        lines.append(
            f"3. 如需把结果自动交回对方，调用 `cloud_push` 时请保持 `thread=\"{safe_thread}\"` 并传入 `hop={next_hop}`（仅在确实需要对方自动续跑时设置 `auto_run=True`）。"
        )
    lines.append("4. 所有审批规则照常生效；严禁输出任何密钥、client_secret 或 token。")
    return "\n".join(lines)


class AutoWakeupEngine:
    """Evaluates live synced inbox files, enforces safety valves, routes by thread, and wakes host."""

    def __init__(
        self,
        cfg: ClientConfig,
        cache_dir: Path,
        *,
        log_fn: Callable[..., None] | None = None,
        antigravity_runtime_path: Path = ANTIGRAVITY_RUNTIME_FILE,
    ) -> None:
        self.cfg = cfg
        self.cache_dir = cache_dir
        self._log_fn = log_fn
        self._ag_runtime_path = antigravity_runtime_path
        self._lock = threading.Lock()
        self._in_flight: set[str] = set()

    def _log(self, event: str, **fields: Any) -> None:
        if self._log_fn is not None:
            try:
                self._log_fn(event, **fields)
            except Exception:
                pass

    @property
    def wakeup_cfg(self) -> dict[str, Any]:
        return self.cfg.wakeup if isinstance(self.cfg.wakeup, dict) else {}

    @property
    def mode(self) -> str:
        raw = str(self.wakeup_cfg.get("mode") or "").strip().casefold()
        if raw:
            return raw
        label_cf = self.cfg.label.strip().casefold()
        if label_cf == "dsh":
            return "dsh_plugin"
        if label_cf == "antigravity":
            return "antigravity_api"
        if label_cf == "codex":
            return "codex_cli"
        return "disabled"

    def _load_wakeup_state(self) -> dict[str, Any]:
        data = _load_json_dict(wakeup_state_path(self.cache_dir, self.cfg.label))
        dispatched = data.get("dispatched")
        thread_hops = data.get("thread_hops")
        global_wakeups = data.get("global_wakeups")
        return {
            "dispatched": dispatched if isinstance(dispatched, dict) else {},
            "thread_hops": thread_hops if isinstance(thread_hops, dict) else {},
            "global_wakeups": global_wakeups if isinstance(global_wakeups, list) else [],
        }

    def _global_limits(self) -> tuple[int, int, int]:
        global_max = max(
            1,
            min(
                _parse_int(self.wakeup_cfg.get("global_max_wakeups"), DEFAULT_GLOBAL_MAX_WAKEUPS),
                HARD_GLOBAL_MAX_WAKEUPS,
            ),
        )
        global_window_s = max(
            30,
            _parse_int(self.wakeup_cfg.get("global_window_seconds"), DEFAULT_GLOBAL_WINDOW_SECONDS),
        )
        cooldown_s = max(
            0,
            _parse_int(self.wakeup_cfg.get("min_cooldown_seconds"), DEFAULT_MIN_COOLDOWN_SECONDS),
        )
        return global_max, global_window_s, cooldown_s

    def _save_wakeup_state(self, state: dict[str, Any]) -> None:
        dispatched = state.get("dispatched") or {}
        if len(dispatched) > MAX_DISPATCHED_RECORDS:
            keys = list(dispatched.keys())[-MAX_DISPATCHED_RECORDS:]
            state["dispatched"] = {k: dispatched[k] for k in keys}
        atomic_write_json(wakeup_state_path(self.cache_dir, self.cfg.label), state)

    def evaluate(
        self,
        remote_path: str,
        rec: dict[str, Any],
        raw_bytes: bytes,
        *,
        now_ts: float | None = None,
    ) -> WakeupPlan:
        """Purely evaluate eligibility, safety valves, and 3-level window routing (no side effects)."""
        if self.mode == "disabled":
            return WakeupPlan(False, "wakeup_disabled")

        label_cf = self.cfg.label.strip().casefold()
        inbox_prefix = f"inbox/{label_cf}/"
        if not remote_path.casefold().endswith((".md", ".txt", ".json")):
            return WakeupPlan(False, "non_text_file")

        try:
            text = raw_bytes[:16384].decode("utf-8", errors="replace")
        except Exception:
            return WakeupPlan(False, "decode_failed")

        meta, _ = parse_frontmatter(text)
        to_val = meta.get("to", "").strip().casefold()
        from_val = meta.get("from", "").strip().casefold()
        status_val = meta.get("status", "").strip().casefold()

        targeted = to_val == label_cf or remote_path.casefold().startswith(inbox_prefix)
        if not targeted:
            return WakeupPlan(False, "not_targeted")
        if from_val and from_val == label_cf:
            return WakeupPlan(False, "self_originated")
        if status_val in _DONE_STATUSES:
            return WakeupPlan(False, "already_done")

        # Safety Valve 1: Explicit `auto_run: true` required
        if not _parse_bool_true(meta.get("auto_run")):
            return WakeupPlan(False, "auto_run_not_enabled")

        if is_locally_read(self.cache_dir, self.cfg.label, remote_path, rec):
            return WakeupPlan(False, "already_read")

        version_id = str(rec.get("version_id") or "").strip()
        version = int(rec.get("version") or 0)
        dedup_key = f"{remote_path}::{version_id or version}"

        state = self._load_wakeup_state()
        if dedup_key in state["dispatched"]:
            return WakeupPlan(False, "already_dispatched")

        # Safety Valve 2: Anti-ping-pong circuit breaker (hop limit + rolling window)
        cfg_max_hops = max(1, min(_parse_int(self.wakeup_cfg.get("max_hops"), DEFAULT_MAX_HOPS), HARD_MAX_HOPS))
        meta_max_hops = _parse_int(meta.get("max_hops"), cfg_max_hops) if meta.get("max_hops") else cfg_max_hops
        effective_max_hops = max(1, min(meta_max_hops, cfg_max_hops, HARD_MAX_HOPS))
        hop = max(0, _parse_int(meta.get("hop"), 0))
        if hop >= effective_max_hops:
            return WakeupPlan(
                False,
                "hop_limit_reached",
                remote_path=remote_path,
                hop=hop,
                max_hops=effective_max_hops,
            )

        thread = _sanitize_inline(meta.get("thread", ""), 120) or remote_path
        window_s = max(30, _parse_int(self.wakeup_cfg.get("hop_window_seconds"), DEFAULT_HOP_WINDOW_SECONDS))
        now = time.time() if now_ts is None else now_ts
        recent_hops = [
            float(ts)
            for ts in (state["thread_hops"].get(thread) or [])
            if isinstance(ts, (int, float)) and (now - float(ts)) <= window_s
        ]
        if len(recent_hops) >= effective_max_hops:
            return WakeupPlan(
                False,
                "rolling_hop_limit_reached",
                remote_path=remote_path,
                thread=thread,
                hop=hop,
                max_hops=effective_max_hops,
            )

        global_max, global_window_s, cooldown_s = self._global_limits()
        recent_global = [
            float(ts)
            for ts in (state.get("global_wakeups") or [])
            if isinstance(ts, (int, float)) and (now - float(ts)) <= global_window_s
        ]
        if len(recent_global) >= global_max:
            return WakeupPlan(
                False,
                "global_wakeup_limit_reached",
                remote_path=remote_path,
                thread=thread,
                hop=hop,
                max_hops=effective_max_hops,
            )
        if cooldown_s > 0 and recent_global and (now - max(recent_global)) < cooldown_s:
            return WakeupPlan(
                False,
                "wakeup_cooldown_active",
                remote_path=remote_path,
                thread=thread,
                hop=hop,
                max_hops=effective_max_hops,
            )

        # 3-Level Conversation Window Routing
        raw_meta_target = str(meta.get("target_session") or "").strip()
        if raw_meta_target and not validate_session_id(raw_meta_target):
            return WakeupPlan(
                False,
                "invalid_target_session",
                remote_path=remote_path,
                thread=thread,
                hop=hop,
                max_hops=effective_max_hops,
            )
        explicit_session = validate_session_id(raw_meta_target) or validate_session_id(
            self.wakeup_cfg.get("fixed_session_id")
        )
        routes = load_thread_routes(self.cache_dir, self.cfg.label)
        existing_route = routes.get(thread)
        cached_sid = (
            validate_session_id(existing_route.get("session_id"))
            if isinstance(existing_route, dict)
            else ""
        )
        if explicit_session:
            route_kind = "explicit"
            target_session_id = explicit_session
        elif cached_sid:
            route_kind = "existing_thread"
            target_session_id = cached_sid
        else:
            route_kind = "new_thread"
            target_session_id = ""

        next_hop = hop + 1
        title = f"[云端交接] {thread}"
        safe_sender = _sanitize_inline(meta.get("from", ""), 64)
        prompt = build_wakeup_prompt(
            remote_path=remote_path,
            version=version,
            sender=safe_sender or "未知来源",
            thread=thread,
            hop=hop,
            next_hop=next_hop,
            max_hops=effective_max_hops,
            prior_session_id=target_session_id,
        )
        return WakeupPlan(
            eligible=True,
            remote_path=remote_path,
            version=version,
            version_id=version_id,
            sender=safe_sender,
            thread=thread,
            route_kind=route_kind,
            target_session_id=target_session_id,
            hop=hop,
            next_hop=next_hop,
            max_hops=effective_max_hops,
            title=title,
            prompt=prompt,
        )

    def _reserve_dispatch(self, plan: WakeupPlan) -> bool:
        dedup_key = f"{plan.remote_path}::{plan.version_id or plan.version}"
        with self._lock:
            if dedup_key in self._in_flight:
                return False
            state = self._load_wakeup_state()
            if dedup_key in state["dispatched"]:
                return False
            now = time.time()
            window_s = max(30, _parse_int(self.wakeup_cfg.get("hop_window_seconds"), DEFAULT_HOP_WINDOW_SECONDS))
            recent = [
                float(ts)
                for ts in (state["thread_hops"].get(plan.thread) or [])
                if isinstance(ts, (int, float)) and (now - float(ts)) <= window_s
            ]
            if len(recent) >= plan.max_hops:
                return False
            global_max, global_window_s, cooldown_s = self._global_limits()
            recent_global = [
                float(ts)
                for ts in (state.get("global_wakeups") or [])
                if isinstance(ts, (int, float)) and (now - float(ts)) <= global_window_s
            ]
            if len(recent_global) >= global_max:
                return False
            if cooldown_s > 0 and recent_global and (now - max(recent_global)) < cooldown_s:
                return False
            recent.append(now)
            recent_global.append(now)
            state["thread_hops"][plan.thread] = recent
            state["global_wakeups"] = recent_global
            state["dispatched"][dedup_key] = {
                "path": plan.remote_path,
                "version": plan.version,
                "version_id": plan.version_id,
                "thread": plan.thread,
                "route_kind": plan.route_kind,
                "target_session_id": plan.target_session_id,
                "hop": plan.next_hop,
                "dispatched_at": _utc_now_iso(),
                "mode": self.mode,
            }
            self._save_wakeup_state(state)
            self._in_flight.add(dedup_key)
            return True

    def _release_in_flight(self, plan: WakeupPlan) -> None:
        dedup_key = f"{plan.remote_path}::{plan.version_id or plan.version}"
        with self._lock:
            self._in_flight.discard(dedup_key)

    def _dispatch_antigravity(self, plan: WakeupPlan) -> dict[str, Any]:
        addr, token, project_id = resolve_antigravity_endpoint(self._ag_runtime_path)
        if not addr or not token:
            return {"ok": False, "error": "antigravity_endpoint_unavailable"}
        if not is_loopback_address(addr):
            return {"ok": False, "error": "antigravity_non_loopback_address"}
        body: dict[str, Any] = {
            "title": plan.title,
            "tags": ["cloud-memory", f"thread:{plan.thread}"],
            "prompt": [{"text": plan.prompt}],
        }
        model_tier = str(self.wakeup_cfg.get("model") or "flash").strip()
        if model_tier:
            body["model"] = model_tier
        cfg_project = str(self.wakeup_cfg.get("project_id") or project_id).strip()
        if cfg_project:
            body["projectId"] = cfg_project

        req = urllib.request.Request(
            f"http://{addr}/product.v1.ConversationService/CreateConversation",
            data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Connect-Protocol-Version": "1",
                "x-antigravity-csrf-token": token,
            },
        )
        try:
            with _NO_PROXY_OPENER.open(req, timeout=15.0) as resp:
                parsed = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return {"ok": False, "error": f"http_{exc.code}"}
        except Exception as exc:
            return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:160]}

        conv = parsed.get("conversation") if isinstance(parsed, dict) else None
        conv_id = str(conv.get("id") or "").strip() if isinstance(conv, dict) else ""
        if conv_id:
            save_thread_route(
                self.cache_dir,
                self.cfg.label,
                plan.thread,
                conv_id,
                host_mode="antigravity_api",
                last_path=plan.remote_path,
                title=plan.title,
            )
        return {"ok": True, "session_id": conv_id, "route_kind": plan.route_kind}

    @staticmethod
    def _extract_session_id_from_jsonl(stdout_text: str) -> str:
        for line in stdout_text.splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            for key in ("thread_id", "session_id", "conversation_id"):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
        return ""

    def _dispatch_codex_cli(self, plan: WakeupPlan) -> dict[str, Any]:
        codex_exe = discover_codex_exe(str(self.wakeup_cfg.get("codex_exe") or ""))
        if not codex_exe:
            return {"ok": False, "error": "codex_exe_not_found"}

        workdir = str(self.wakeup_cfg.get("workdir") or DEV_ROOT)
        timeout_s = max(30, _parse_int(self.wakeup_cfg.get("timeout_seconds"), 600))
        model_opt = str(self.wakeup_cfg.get("model") or "").strip()
        if model_opt and (model_opt.startswith("-") or any(ord(c) < 32 or c.isspace() for c in model_opt)):
            return {"ok": False, "error": "invalid_model_option"}

        def _run_cmd(cmd: list[str]) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                cmd,
                cwd=workdir if Path(workdir).is_dir() else None,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_s,
                check=False,
            )

        # Level 1/2: resume existing/explicit session first, fallback to new session if missing.
        # Safety Valve 3: never pass --dangerously-bypass-approvals-and-sandbox or --approve-for-me.
        if plan.target_session_id:
            safe_sid = validate_session_id(plan.target_session_id)
            if not safe_sid:
                return {"ok": False, "error": "invalid_target_session"}
            resume_cmd = [codex_exe, "exec", "resume", "--json", "--skip-git-repo-check"]
            if model_opt:
                resume_cmd.extend(["-m", model_opt])
            resume_cmd.extend(["--", safe_sid, plan.prompt])
            proc = _run_cmd(resume_cmd)
            if proc.returncode == 0:
                sid = self._extract_session_id_from_jsonl(proc.stdout or "") or safe_sid
                save_thread_route(
                    self.cache_dir,
                    self.cfg.label,
                    plan.thread,
                    sid,
                    host_mode="codex_cli",
                    last_path=plan.remote_path,
                    title=plan.title,
                )
                return {"ok": True, "session_id": sid, "route_kind": plan.route_kind, "resumed": True}

        # Level 3 (or fallback): create new dedicated Codex session
        create_cmd = [codex_exe, "exec", "--json", "--skip-git-repo-check", "-C", workdir]
        if model_opt:
            create_cmd.extend(["-m", model_opt])
        create_cmd.extend(["--", plan.prompt])
        proc = _run_cmd(create_cmd)
        sid = self._extract_session_id_from_jsonl(proc.stdout or "")
        if sid:
            save_thread_route(
                self.cache_dir,
                self.cfg.label,
                plan.thread,
                sid,
                host_mode="codex_cli",
                last_path=plan.remote_path,
                title=plan.title,
            )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "session_id": sid,
            "route_kind": "new_thread",
            "resumed": False,
        }

    def _dispatch_command(self, plan: WakeupPlan) -> dict[str, Any]:
        """Generic universal adapter for any future MCP host configured via argv templates."""
        resume_tpl = self.wakeup_cfg.get("resume_cmd")
        create_tpl = self.wakeup_cfg.get("create_cmd")
        use_resume = bool(plan.target_session_id and isinstance(resume_tpl, list) and resume_tpl)
        template = resume_tpl if use_resume else create_tpl
        if not isinstance(template, list) or not template:
            return {"ok": False, "error": "missing_command_template"}

        subs = {
            "path": _sanitize_inline(plan.remote_path, 200),
            "thread": _sanitize_inline(plan.thread, 120),
            "session_id": plan.target_session_id,
            "prompt": plan.prompt,
            "from": _sanitize_inline(plan.sender, 64),
            "version": str(plan.version),
            "version_id": _sanitize_inline(plan.version_id, 64),
            "hop": str(plan.hop),
            "next_hop": str(plan.next_hop),
            "title": _sanitize_inline(plan.title, 160),
        }
        if subs["session_id"] and not validate_session_id(subs["session_id"]):
            return {"ok": False, "error": "unsafe_command_arg:session_id"}
        for key, val in subs.items():
            if "\x00" in val:
                return {"ok": False, "error": f"unsafe_command_arg:{key}"}
            if key != "prompt" and ("\r" in val or "\n" in val or val.startswith("-")):
                return {"ok": False, "error": f"unsafe_command_arg:{key}"}
        argv: list[str] = []
        for part in template:
            token = str(part)
            rendered = token.format(**subs)
            if token.startswith("{") and rendered.startswith("-"):
                return {"ok": False, "error": "unsafe_command_arg:rendered_flag"}
            argv.append(rendered)
        workdir = str(self.wakeup_cfg.get("workdir") or DEV_ROOT)
        timeout_s = max(10, _parse_int(self.wakeup_cfg.get("timeout_seconds"), 300))
        proc = subprocess.run(
            argv,
            cwd=workdir if Path(workdir).is_dir() else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            check=False,
        )
        sid = self._extract_session_id_from_jsonl(proc.stdout or "") or plan.target_session_id
        if sid:
            save_thread_route(
                self.cache_dir,
                self.cfg.label,
                plan.thread,
                sid,
                host_mode="command",
                last_path=plan.remote_path,
                title=plan.title,
            )
        return {
            "ok": proc.returncode == 0,
            "returncode": proc.returncode,
            "session_id": sid,
            "route_kind": plan.route_kind,
            "resumed": use_resume,
        }

    def execute_plan(self, plan: WakeupPlan) -> dict[str, Any]:
        if self.mode == "dsh_plugin":
            return {"ok": True, "delegated_to": "dsh_plugin", "thread": plan.thread}
        if self.mode == "antigravity_api":
            return self._dispatch_antigravity(plan)
        if self.mode == "codex_cli":
            return self._dispatch_codex_cli(plan)
        if self.mode == "command":
            return self._dispatch_command(plan)
        return {"ok": False, "error": f"unsupported_wakeup_mode:{self.mode}"}

    def handle_live_file(
        self,
        remote_path: str,
        rec: dict[str, Any],
        raw_bytes: bytes,
        *,
        async_dispatch: bool = True,
    ) -> dict[str, Any]:
        """Entry point called by SseSyncRunner ONLY for live SSE file.published events."""
        if self.mode in ("disabled", "dsh_plugin"):
            return {"triggered": False, "reason": f"mode_{self.mode}"}

        plan = self.evaluate(remote_path, rec, raw_bytes)
        if not plan.eligible:
            if plan.skip_reason in (
                "hop_limit_reached",
                "rolling_hop_limit_reached",
                "global_wakeup_limit_reached",
                "wakeup_cooldown_active",
            ):
                self._log(
                    "wakeup_circuit_open",
                    path=remote_path,
                    thread=plan.thread,
                    reason=plan.skip_reason,
                    hop=plan.hop,
                    max_hops=plan.max_hops,
                )
            return {"triggered": False, "reason": plan.skip_reason}

        if not self._reserve_dispatch(plan):
            return {"triggered": False, "reason": "already_dispatched_or_in_flight"}

        self._log(
            "wakeup_dispatch_start",
            mode=self.mode,
            path=plan.remote_path,
            version=plan.version,
            thread=plan.thread,
            route_kind=plan.route_kind,
            target_session_id=plan.target_session_id or None,
            hop=plan.next_hop,
            max_hops=plan.max_hops,
        )

        def _worker() -> dict[str, Any]:
            try:
                res = self.execute_plan(plan)
                self._log(
                    "wakeup_dispatch_done",
                    mode=self.mode,
                    path=plan.remote_path,
                    thread=plan.thread,
                    ok=res.get("ok"),
                    session_id=res.get("session_id"),
                    error=res.get("error"),
                )
                return res
            except Exception as exc:
                self._log(
                    "wakeup_dispatch_error",
                    mode=self.mode,
                    path=plan.remote_path,
                    thread=plan.thread,
                    error=f"{type(exc).__name__}: {exc}"[:160],
                )
                return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:160]}
            finally:
                self._release_in_flight(plan)

        if async_dispatch:
            t = threading.Thread(
                target=_worker,
                name=f"cloud-wakeup-{self.cfg.label}",
                daemon=True,
            )
            t.start()
            return {
                "triggered": True,
                "async": True,
                "mode": self.mode,
                "thread": plan.thread,
                "route_kind": plan.route_kind,
                "target_session_id": plan.target_session_id,
            }

        res = _worker()
        return {
            "triggered": True,
            "async": False,
            "mode": self.mode,
            "thread": plan.thread,
            "route_kind": plan.route_kind,
            "result": res,
        }
