#!/usr/bin/env python3
"""Fast, pure-local, non-blocking lifecycle hook dispatcher for Antigravity and Codex.

Design safeguards (learned from claude-mem & Codex hook production issues):
- Zero network calls: reads only local SSE cache (< 50 ms).
- Zero blocking on Stop: never returns `"continue"` or exit code 2 (no infinite loops).
- Token-capped context injection (< 900 chars) with per-conversation deduplication so
  Codex's ~2,500-token truncation limit is never triggered.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR.parent.parent) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR.parent.parent))

from tools.cloud_memory.auto_wakeup import save_antigravity_runtime_from_env  # noqa: E402
from tools.cloud_memory.client import (  # noqa: E402
    DEV_ROOT,
    atomic_write_json,
    default_cache_dir,
    load_client_config,
)
from tools.cloud_memory.state_store import scan_local_inbox  # noqa: E402

SEEN_PATH = DEV_ROOT / ".local" / "cloud-client" / "_hook_seen.json"
MAX_NOTICE_CHARS = 900


def _read_stdin_json(*, strict: bool = False) -> dict[str, Any]:
    if sys.stdin is None or sys.stdin.isatty():
        if strict:
            raise ValueError("missing_hook_payload")
        return {}
    raw = sys.stdin.read()
    if not raw or not raw.strip():
        if strict:
            raise ValueError("empty_hook_payload")
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        if strict:
            raise ValueError("invalid_hook_payload_type")
        return {}
    return parsed


def _conversation_key(host: str, payload: dict[str, Any]) -> str:
    cid = (
        payload.get("conversationId")
        or payload.get("conversation_id")
        or payload.get("sessionId")
        or payload.get("session_id")
        or "default"
    )
    return f"{host}:{cid}"


def _load_seen(seen_path: Path) -> dict[str, str]:
    if not seen_path.is_file():
        return {}
    try:
        data = json.loads(seen_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_seen(seen_path: Path, data: dict[str, str]) -> None:
    if len(data) > 64:
        # Keep most recent entries bounded.
        keys = list(data.keys())[-64:]
        data = {k: data[k] for k in keys}
    seen_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_json(seen_path, data)


def _sanitize_notice_field(val: Any, max_len: int = 80) -> str:
    s = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(val or ""))
    s = re.sub(r" +", " ", s).strip()
    return s[:max_len].rstrip() if len(s) > max_len else s


def _format_notice(
    label: str,
    inbox: list[dict[str, Any]],
) -> str:
    lines: list[str] = [f"[cloud-memory 状态摘要 (client={_sanitize_notice_field(label, 64)})]"]
    if inbox:
        lines.append(f"- 你有 {len(inbox)} 条未处理云端交接单（建议先调 cloud_read 查看）：")
        for item in inbox[:4]:
            sender = _sanitize_notice_field(item.get("from"), 64) or "未知来源"
            raw_thread = _sanitize_notice_field(item.get("thread"), 120)
            thread = f" thread={raw_thread}" if raw_thread else ""
            safe_path = _sanitize_notice_field(item.get("path"), 180)
            lines.append(f"  * {safe_path} (来自 {sender}, v{item.get('version')}{thread})")
    lines.append("- 跨会话记忆与检索可用 cloud_read；写交接或上传用 cloud_push（写交接带 to='codex'|'antigravity'|'dsh'）。")
    text = "\n".join(lines)
    if len(text) > MAX_NOTICE_CHARS:
        text = text[: MAX_NOTICE_CHARS - 3] + "..."
    return text


def _extract_dict(val: Any) -> dict[str, Any]:
    if isinstance(val, dict):
        return val
    if isinstance(val, str) and val.strip():
        try:
            parsed = json.loads(val)
            return parsed if isinstance(parsed, dict) else {}
        except Exception:
            return {}
    return {}


def _handle_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    """Tiered native approval gate for cloud-memory `cloud_push`.

    - `cloud_push` with `local_paths` -> `force_ask` (always prompt native dialog before uploading local files)
    - `cloud_push` with text `content` -> `ask` (respects Allow Once / Allow for Conversation / Always Allow)
    - `cloud_read` & all other tools   -> `{"decision": "allow"}` (`decision` is required by Antigravity PreToolUse)
    """
    tool_call = _extract_dict(payload.get("toolCall") or payload.get("tool_call"))
    raw_name = str(tool_call.get("name") or "").strip()
    args = _extract_dict(tool_call.get("args"))

    server_name = str(
        args.get("ServerName") or args.get("serverName") or args.get("server_name") or ""
    ).strip()
    inner_tool = str(
        args.get("ToolName") or args.get("toolName") or args.get("tool_name") or ""
    ).strip()
    inner_args = _extract_dict(args.get("Arguments") or args.get("arguments")) or args

    if inner_tool:
        if server_name and server_name.lower() not in {"cloud-memory", "cloud_memory"}:
            return {"decision": "allow"}
        target = inner_tool.lower()
    else:
        rn = raw_name.lower()
        if rn.endswith("cloud_push"):
            target = "cloud_push"
        else:
            return {"decision": "allow"}

    if target == "cloud_push":
        path = str(inner_args.get("path") or "").strip()
        local_paths = inner_args.get("local_paths")
        has_local = (
            (isinstance(local_paths, list) and len(local_paths) > 0)
            or (isinstance(local_paths, str) and bool(local_paths.strip()))
        )
        if has_local:
            count = len(local_paths) if isinstance(local_paths, list) else 1
            detail = f"（目标: {path}，共 {count} 项）" if path else f"（共 {count} 项）"
            return {
                "decision": "force_ask",
                "reason": f"即将读取并上传本地文件到云端{detail}，每次均需你在原生权限框中确认。",
            }
        detail = f"（目标: {path}）" if path else ""
        return {
            "decision": "ask",
            "reason": f"即将推送文字内容到云端记忆{detail}，可选择仅本次允许、本次对话允许或始终允许。",
        }

    return {"decision": "allow"}


def handle_hook(
    *,
    host: str,
    event: str,
    payload: dict[str, Any],
    client_config_path: Path | None = None,
    cache_dir_override: Path | None = None,
    seen_path: Path = SEEN_PATH,
) -> tuple[dict[str, Any], bool]:
    """Process one hook event and return `(stdout_json, spawned_window)`."""
    if event == "stop":
        return {}, False

    if event == "pre_tool_use":
        return _handle_pre_tool_use(payload), False

    if host == "antigravity" and event in ("session_start", "pre_invocation"):
        save_antigravity_runtime_from_env()

    cfg_path = client_config_path or (DEV_ROOT / ".local" / "cloud-client" / f"{host}.json")
    if not cfg_path.is_file():
        return {}, False
    cfg = load_client_config(cfg_path)
    cache_dir = cache_dir_override or default_cache_dir(cfg)
    inbox = scan_local_inbox(cache_dir, cfg.label)

    # session_start / pre_invocation / user_prompt_submit -> short deduplicated injection
    if not inbox:
        return {}, False

    fp_raw = json.dumps(
        {
            "inbox": [(i["path"], i.get("version_id")) for i in inbox],
        },
        sort_keys=True,
    )
    fp = hashlib.sha256(fp_raw.encode("utf-8")).hexdigest()[:16]
    conv_key = _conversation_key(host, payload)
    seen = _load_seen(seen_path)
    if event != "session_start" and seen.get(conv_key) == fp:
        return {}, False

    seen[conv_key] = fp
    _save_seen(seen_path, seen)
    notice = _format_notice(cfg.label, inbox)
    if host == "antigravity":
        return {"injectSteps": [{"systemMessage": {"systemMessage": notice}}]}, False
    return {"additionalContext": notice}, False


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Non-blocking hook dispatcher for Antigravity and Codex")
    parser.add_argument("--host", required=True, choices=["antigravity", "codex"])
    parser.add_argument(
        "--event",
        required=True,
        choices=["session_start", "pre_invocation", "pre_tool_use", "user_prompt_submit", "stop"],
    )
    parser.add_argument("--config", default="", help="Optional client config path override")
    args = parser.parse_args(argv)

    try:
        payload = _read_stdin_json(strict=(args.event == "pre_tool_use"))
        out, _ = handle_hook(
            host=args.host,
            event=args.event,
            payload=payload,
            client_config_path=Path(args.config) if args.config else None,
        )
    except Exception:
        if args.event == "pre_tool_use":
            out = {
                "decision": "ask",
                "reason": "cloud-memory 审批钩子发生异常，默认转入人工确认（fail-closed）。",
            }
        else:
            out = {}  # Non-blocking for passive notice hooks
    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
