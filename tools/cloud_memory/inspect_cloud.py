#!/usr/bin/env python3
"""Read-only human inspection window for CLOUD-01 cloud memory & local caches.

Lets the user inspect cloud project files, versions, recent events, and local
SSE cache sync state at any time — strictly read-only, never prints secrets.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR.parent.parent) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR.parent.parent))

from tools.cloud_memory.client import (  # noqa: E402
    DEV_ROOT,
    CloudApiError,
    CloudMemoryClient,
    default_cache_dir,
    load_client_config,
)
from tools.cloud_memory.sse_sync import _pid_alive  # noqa: E402


def _fmt_ts(ms: int | None) -> str:
    if not ms:
        return "-"
    try:
        dt = datetime.datetime.fromtimestamp(int(ms) / 1000.0)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(ms)


def _read_json(path: Path) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _resolve_config_path(client_name: str, explicit_config: str) -> Path:
    if explicit_config:
        return Path(explicit_config).expanduser().resolve()
    return (DEV_ROOT / ".local" / "cloud-client" / f"{client_name}.json").resolve()


def _all_local_caches(project_id: str) -> list[dict[str, Any]]:
    base = DEV_ROOT / ".local" / "cloud-cache" / project_id
    rows: list[dict[str, Any]] = []
    if not base.is_dir():
        return rows
    for child in sorted(base.iterdir()):
        if not child.is_dir():
            continue
        cursor = _read_json(child / "cursor.json") or {}
        manifest = _read_json(child / "manifest.json") or {}
        lock = _read_json(child / ".writer.lock") or {}
        pid = int(lock.get("pid") or 0)
        running = bool(pid and _pid_alive(pid))
        files = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
        rows.append(
            {
                "label": child.name,
                "running": running,
                "pid": pid if running else None,
                "state": cursor.get("state", "not_initialized"),
                "last_seq": cursor.get("last_seq", 0),
                "cached_files": len(files),
                "updated": _fmt_ts(cursor.get("updated_at_ms")),
                "last_error": cursor.get("last_error"),
                "dir": str(child),
            }
        )
    return rows


def cmd_status(cfg_path: Path) -> int:
    cfg = load_client_config(cfg_path)
    client = CloudMemoryClient(cfg)
    cache_dir = default_cache_dir(cfg)

    print("=" * 68)
    print(f"云端 AI 记忆系统 · 人类只读查看窗口 (client={cfg.label})")
    print("=" * 68)
    print(f"项目名称 : {cfg.project_name or '-'}")
    print(f"项目 ID  : {cfg.project_id}")
    print(f"客户端 ID: {cfg.client_id} (只读查看，不显示任何密钥)")
    print(f"隧道地址 : {cfg.base_url}  (Host: {cfg.api_host})")
    print(f"本地缓存 : {cache_dir}")

    print("\n--- 1. 云端连通状态 ---")
    remote_files: list[dict[str, Any]] = []
    try:
        health = client.health()
        proj = client.get_project()
        remote_files = client.list_files()
        print(f"云端状态 : 在线 (health={health.get('status')}, state={proj.get('state')}, scopes={','.join(proj.get('scopes', []))})")
    except CloudApiError as exc:
        print(f"云端状态 : 未连接 ({exc})")
        print("提示     : 请确认 SSH 隧道已启动 (tools\\cloud01\\pcloud_tunnel.ps1)")

    print("\n--- 2. 本地各工具同步缓存 ---")
    caches = _all_local_caches(cfg.project_id)
    if not caches:
        print("(尚无本地 SSE 缓存目录)")
    else:
        for c in caches:
            run_txt = f"运行中(PID={c['pid']})" if c["running"] else "未运行"
            err_txt = f" | 错误={c['last_error']}" if c["last_error"] else ""
            print(
                f"  - {c['label']:<12} | 后台={run_txt:<16} | 状态={c['state']:<12} "
                f"| cursor={c['last_seq']:<4} | 缓存文件={c['cached_files']:<3} | 更新={c['updated']}{err_txt}"
            )

    print("\n--- 3. 云端项目文件清单 ---")
    manifest = _read_json(cache_dir / "manifest.json") or {}
    cached_map = manifest.get("files") if isinstance(manifest.get("files"), dict) else {}
    if remote_files:
        for idx, item in enumerate(remote_files, 1):
            rec = cached_map.get(item["path"]) if isinstance(cached_map, dict) else None
            synced = (
                "已同步"
                if isinstance(rec, dict) and rec.get("version_id") == item.get("current_version_id")
                else "未缓存/旧版"
            )
            size_str = f"{rec['size']}B" if isinstance(rec, dict) and rec.get("size") is not None else "-"
            print(
                f"  [{idx:02d}] {item['path']}  (v{item['current_version']}, {item['current_version_id']}, "
                f"本地={synced}, 大小={size_str})"
            )
    elif cached_map:
        print("(当前离线，以下为本地缓存清单)")
        for idx, (p, rec) in enumerate(sorted(cached_map.items()), 1):
            print(f"  [{idx:02d}] {p}  (v{rec.get('version')}, {rec.get('size')}B, sha={str(rec.get('sha256'))[:12]})")
    else:
        print("(当前项目暂无文件)")
    return 0


def cmd_events(cfg_path: Path, after: int, limit: int) -> int:
    cfg = load_client_config(cfg_path)
    client = CloudMemoryClient(cfg)
    try:
        res = client.list_events(after=after, limit=limit)
    except CloudApiError as exc:
        print(f"无法读取云端事件: {exc}")
        return 1
    events = res.get("events") or []
    print(f"项目 {cfg.project_id} 最近事件 (after={after}, next_after={res.get('next_after')}, 共 {len(events)} 条):")
    for evt in events:
        print(
            f"  #{evt['seq']:04d} | {_fmt_ts(evt.get('created_at_ms'))} | {evt['type']} "
            f"| {evt['path']} v{evt['version']} ({evt['size']}B, sha={evt['sha256'][:12]})"
        )
    return 0


def cmd_read(cfg_path: Path, remote_path: str) -> int:
    cfg = load_client_config(cfg_path)
    client = CloudMemoryClient(cfg)
    cache_dir = default_cache_dir(cfg)
    try:
        files = client.list_files()
        match = next((f for f in files if f.get("path") == remote_path), None)
        if match is None:
            print(f"未找到文件: {remote_path}")
            return 1
        data, meta = client.download_version(match["file_id"], match["current_version_id"])
        print(f"=== {remote_path} (v{meta['version']}, {meta['size']}B, sha256={meta['sha256']}) ===")
        print(data.decode("utf-8", errors="replace"))
        return 0
    except CloudApiError as exc:
        manifest = _read_json(cache_dir / "manifest.json") or {}
        rec = (manifest.get("files") or {}).get(remote_path)
        if isinstance(rec, dict) and rec.get("cached_relpath"):
            p = (cache_dir / rec["cached_relpath"]).resolve()
            if p.is_relative_to(cache_dir.resolve()) and p.is_file():
                print(f"=== [离线缓存] {remote_path} (v{rec.get('version')}, {rec.get('size')}B) ===")
                print(p.read_text(encoding="utf-8", errors="replace"))
                return 0
        print(f"读取失败: {exc}")
        return 1


def cmd_open_cache(cfg_path: Path) -> int:
    cfg = load_client_config(cfg_path)
    cache_root = DEV_ROOT / ".local" / "cloud-cache" / cfg.project_id
    cache_root.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        subprocess.Popen(["explorer.exe", str(cache_root)])
    print(f"已打开本地缓存目录: {cache_root}")
    return 0


def cmd_interactive(cfg_path: Path) -> int:
    while True:
        cmd_status(cfg_path)
        print("\n操作菜单 (只读):")
        print("  1. 刷新状态与文件列表")
        print("  2. 查看某个文件内容")
        print("  3. 查看最近 20 条云端事件")
        print("  4. 在资源管理器中打开本地缓存目录")
        print("  0. 退出")
        try:
            choice = input("\n请输入编号 [0-4]: ").strip()
        except EOFError:
            return 0
        if choice == "0" or choice.lower() in {"q", "exit"}:
            return 0
        if choice == "1":
            continue
        if choice == "2":
            path = input("请输入文件相对路径 (例如 docs/notes.md): ").strip()
            if path:
                print()
                cmd_read(cfg_path, path)
                input("\n按回车返回菜单...")
        elif choice == "3":
            print()
            cmd_events(cfg_path, after=0, limit=20)
            input("\n按回车返回菜单...")
        elif choice == "4":
            cmd_open_cache(cfg_path)
            input("\n按回车返回菜单...")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description="Read-only human inspector for CLOUD-01")
    parser.add_argument("--client", default="antigravity", choices=["antigravity", "codex", "dsh"])
    parser.add_argument("--config", default="", help="Explicit client config JSON path")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="Show cloud status, caches, and file list")
    p_read = sub.add_parser("read", help="Read one file (read-only)")
    p_read.add_argument("path", help="Project file path")
    p_events = sub.add_parser("events", help="Show recent cloud events")
    p_events.add_argument("--after", type=int, default=0)
    p_events.add_argument("--limit", type=int, default=20)
    sub.add_parser("open-cache", help="Open local cache folder in Explorer")
    sub.add_parser("interactive", help="Interactive read-only menu")
    args = parser.parse_args(argv)

    cfg_path = _resolve_config_path(args.client, args.config)
    if not cfg_path.is_file():
        print(f"找不到客户端配置文件: {cfg_path}", file=sys.stderr)
        return 2

    cmd = args.command or "status"
    if cmd == "status":
        return cmd_status(cfg_path)
    if cmd == "read":
        return cmd_read(cfg_path, args.path)
    if cmd == "events":
        return cmd_events(cfg_path, args.after, args.limit)
    if cmd == "open-cache":
        return cmd_open_cache(cfg_path)
    if cmd == "interactive":
        return cmd_interactive(cfg_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
