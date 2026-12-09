"""Local state store for agent memory: frontmatter routing, inbox scan, and FTS5 search.

Key guarantees:
- Pure Python stdlib + SQLite (FTS5 trigram + LIKE fallback for short CJK terms).
- Zero network calls in local scan/search helpers (safe for <50 ms hooks).
"""
from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

_PENDING_STATUSES = {"pending", "unread", "open"}
_DONE_STATUSES = {"done", "acked", "closed", "resolved"}
_FM_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _sanitize_fm_value(val: Any, max_len: int = 256) -> str:
    cleaned = re.sub(r"[\r\n\t\x00-\x1f\x7f]+", " ", str(val if val is not None else ""))
    cleaned = re.sub(r" +", " ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned


# ---------------------------------------------------------------------------
# Structured Markdown frontmatter (inbox routing & status)
# ---------------------------------------------------------------------------
def parse_frontmatter(text: str) -> tuple[dict[str, str], str]:
    normalized = text.replace("\r\n", "\n")
    if not normalized.startswith("---\n"):
        return {}, text
    end = normalized.find("\n---\n", 4)
    if end == -1:
        if normalized.endswith("\n---"):
            end = len(normalized) - 4
        else:
            return {}, text
    header = normalized[4:end]
    body = normalized[end + 5:] if normalized[end:].startswith("\n---\n") else ""
    meta: dict[str, str] = {}
    for line in header.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            return {}, text
        key, val = stripped.split(":", 1)
        k = key.strip()
        if not k or " " in k:
            return {}, text
        v = val.strip().strip('"').strip("'")
        meta[k] = v
    return meta, body.lstrip("\n")


def apply_frontmatter(
    content: str,
    *,
    from_agent: str = "",
    to: str = "",
    status: str = "",
    thread: str = "",
    auto_run: bool | None = None,
    hop: int | None = None,
    max_hops: int | None = None,
    target_session: str = "",
) -> str:
    if not any([
        to.strip(),
        status.strip(),
        thread.strip(),
        auto_run is not None,
        hop is not None,
        max_hops is not None,
        target_session.strip(),
    ]):
        return content
    existing, body = parse_frontmatter(content)
    meta: dict[str, str] = {}
    for ek, ev in existing.items():
        if _FM_KEY_RE.fullmatch(str(ek)):
            sv = _sanitize_fm_value(ev)
            if sv:
                meta[str(ek)] = sv
    if from_agent.strip():
        meta["from"] = _sanitize_fm_value(from_agent, 64)
    if to.strip():
        meta["to"] = _sanitize_fm_value(to, 64)
    if status.strip():
        meta["status"] = _sanitize_fm_value(status, 64)
    if thread.strip():
        meta["thread"] = _sanitize_fm_value(thread, 128)
    if auto_run is not None:
        meta["auto_run"] = "true" if auto_run else "false"
    if hop is not None:
        meta["hop"] = str(max(0, int(hop)))
    if max_hops is not None:
        meta["max_hops"] = str(max(1, min(int(max_hops), 10)))
    if target_session.strip():
        meta["target_session"] = _sanitize_fm_value(target_session, 128)
    meta["updated_at"] = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    ordered_keys = [
        "from",
        "to",
        "status",
        "thread",
        "auto_run",
        "hop",
        "max_hops",
        "target_session",
        "updated_at",
    ]
    lines = [f"{k}: {meta[k]}" for k in ordered_keys if k in meta]
    for k, v in meta.items():
        if k not in ordered_keys:
            lines.append(f"{k}: {v}")
    fm_block = "---\n" + "\n".join(lines) + "\n---\n\n"
    return fm_block + body


# ---------------------------------------------------------------------------
# Pure-local per-client read receipts (`read_state_<label>.json` in cache_dir)
# ---------------------------------------------------------------------------
def _safe_label(label: str) -> str:
    cleaned = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in label.strip().casefold())
    return cleaned or "default"


def read_state_path(cache_dir: Path, label: str) -> Path:
    return cache_dir / f"read_state_{_safe_label(label)}.json"


def load_local_read_state(cache_dir: Path, label: str) -> dict[str, dict[str, Any]]:
    path = read_state_path(cache_dir, label)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {}
        return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, dict)}
    except Exception:
        return {}


def mark_local_read(
    cache_dir: Path,
    label: str,
    remote_path: str,
    *,
    version_id: str | None = None,
    version: int | None = None,
) -> None:
    clean_path = str(remote_path or "").strip()
    clean_vid = str(version_id or "").strip()
    clean_ver = int(version) if isinstance(version, int) else None
    if not clean_path or (not clean_vid and clean_ver is None):
        return
    try:
        state = load_local_read_state(cache_dir, label)
        prev = state.get(clean_path)
        if isinstance(prev, dict):
            prev_ver = prev.get("version")
            if isinstance(prev_ver, int) and clean_ver is not None and clean_ver < prev_ver:
                return
            if clean_vid and prev.get("version_id") == clean_vid:
                return
        state[clean_path] = {
            "version_id": clean_vid,
            "version": clean_ver,
            "read_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        target = read_state_path(cache_dir, label)
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = json.dumps(state, ensure_ascii=False, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".read_state_", suffix=".tmp", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(raw)
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except Exception:
        pass  # best-effort local state; never break a read


def _is_locally_read(read_state: dict[str, dict[str, Any]], remote_path: str, rec: dict[str, Any]) -> bool:
    seen = read_state.get(remote_path)
    if not isinstance(seen, dict):
        return False
    rec_vid = str(rec.get("version_id") or "").strip()
    seen_vid = str(seen.get("version_id") or "").strip()
    if rec_vid and seen_vid:
        return rec_vid == seen_vid
    rec_ver = rec.get("version")
    seen_ver = seen.get("version")
    if isinstance(rec_ver, int) and isinstance(seen_ver, int):
        return seen_ver >= rec_ver
    return False


def is_locally_read(cache_dir: Path, label: str, remote_path: str, rec: dict[str, Any]) -> bool:
    return _is_locally_read(load_local_read_state(cache_dir, label), remote_path, rec)


# ---------------------------------------------------------------------------
# Pure-local inbox scanner (<20 ms)
# ---------------------------------------------------------------------------
def scan_local_inbox(cache_dir: Path, label: str) -> list[dict[str, Any]]:
    manifest_path = cache_dir / "manifest.json"
    if not manifest_path.is_file():
        return []
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return []
    files_map = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files_map, dict):
        return []

    read_state = load_local_read_state(cache_dir, label)
    label_cf = label.strip().casefold()
    inbox_prefix = f"inbox/{label_cf}/"
    items: list[dict[str, Any]] = []
    cache_resolved = cache_dir.resolve()

    for remote_path, rec in files_map.items():
        if not isinstance(rec, dict):
            continue
        if _is_locally_read(read_state, remote_path, rec):
            continue
        rel = rec.get("cached_relpath")
        if not isinstance(rel, str) or not rel:
            continue
        if not remote_path.casefold().endswith((".md", ".txt", ".json")):
            continue
        fp = (cache_dir / rel).resolve()
        if not fp.is_relative_to(cache_resolved) or not fp.is_file():
            continue
        try:
            with open(fp, "rb") as handle:
                head = handle.read(4096)
            text = head.decode("utf-8", errors="replace")
        except OSError:
            continue

        meta, body = parse_frontmatter(text)
        to_val = meta.get("to", "").casefold()
        status_val = meta.get("status", "").casefold()
        targeted = to_val == label_cf or remote_path.casefold().startswith(inbox_prefix)
        if not targeted:
            continue
        if status_val in _DONE_STATUSES:
            continue

        preview_lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
        preview = " ".join(preview_lines)[:160]
        items.append(
            {
                "path": remote_path,
                "version": rec.get("version"),
                "version_id": rec.get("version_id"),
                "seq": rec.get("seq"),
                "from": meta.get("from", ""),
                "to": meta.get("to") or label,
                "status": meta.get("status") or "pending",
                "thread": meta.get("thread", ""),
                "preview": preview,
            }
        )

    items.sort(key=lambda it: int(it.get("seq") or 0), reverse=True)
    return items


# ---------------------------------------------------------------------------
# Local SQLite FTS5 search index (`fts_index.db` in cache_dir)
# ---------------------------------------------------------------------------
def _open_fts_db(cache_dir: Path) -> sqlite3.Connection:
    cache_dir.mkdir(parents=True, exist_ok=True)
    db_path = cache_dir / "fts_index.db"
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS docs ("
        "path TEXT PRIMARY KEY, "
        "version INTEGER, "
        "version_id TEXT, "
        "sha256 TEXT, "
        "from_agent TEXT, "
        "to_agent TEXT, "
        "status TEXT, "
        "thread TEXT, "
        "content TEXT)"
    )
    existing_fts = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='docs_fts'"
    ).fetchone()
    if existing_fts is None:
        try:
            conn.execute(
                "CREATE VIRTUAL TABLE docs_fts USING fts5(path, content, tokenize='trigram')"
            )
        except sqlite3.OperationalError:
            conn.execute(
                "CREATE VIRTUAL TABLE docs_fts USING fts5(path, content, tokenize='unicode61')"
            )
    return conn


def sync_fts_index(cache_dir: Path) -> int:
    manifest_path = cache_dir / "manifest.json"
    if not manifest_path.is_file():
        return 0
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return 0
    files_map = manifest.get("files") if isinstance(manifest, dict) else None
    if not isinstance(files_map, dict):
        return 0

    cache_resolved = cache_dir.resolve()
    conn = _open_fts_db(cache_dir)
    updated = 0
    try:
        existing = {
            row["path"]: row["sha256"]
            for row in conn.execute("SELECT path, sha256 FROM docs").fetchall()
        }
        # Delete removed paths
        for old_path in set(existing.keys()) - set(files_map.keys()):
            conn.execute("DELETE FROM docs WHERE path=?", (old_path,))
            conn.execute("DELETE FROM docs_fts WHERE path=?", (old_path,))
            updated += 1

        for remote_path, rec in files_map.items():
            if not isinstance(rec, dict):
                continue
            sha = str(rec.get("sha256") or "")
            if existing.get(remote_path) == sha and sha:
                continue
            rel = rec.get("cached_relpath")
            if not isinstance(rel, str) or not rel:
                continue
            fp = (cache_dir / rel).resolve()
            if not fp.is_relative_to(cache_resolved) or not fp.is_file():
                continue
            try:
                raw = fp.read_bytes()
                text = raw.decode("utf-8")
            except (OSError, UnicodeDecodeError):
                continue

            meta, _ = parse_frontmatter(text)
            conn.execute(
                "INSERT OR REPLACE INTO docs(path, version, version_id, sha256, from_agent, to_agent, status, thread, content) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    remote_path,
                    rec.get("version"),
                    rec.get("version_id"),
                    sha,
                    meta.get("from", ""),
                    meta.get("to", ""),
                    meta.get("status", ""),
                    meta.get("thread", ""),
                    text,
                ),
            )
            conn.execute("DELETE FROM docs_fts WHERE path=?", (remote_path,))
            conn.execute("INSERT INTO docs_fts(path, content) VALUES (?, ?)", (remote_path, text))
            updated += 1

        conn.commit()
    finally:
        conn.close()
    return updated


def _make_snippet(content: str, query: str, max_len: int = 180) -> str:
    idx = content.casefold().find(query.casefold())
    if idx == -1:
        clean = " ".join(content.splitlines())
        return clean[:max_len]
    start = max(0, idx - 45)
    end = min(len(content), idx + len(query) + 115)
    snippet = " ".join(content[start:end].splitlines()).strip()
    if start > 0:
        snippet = "..." + snippet
    if end < len(content):
        snippet = snippet + "..."
    return snippet


def search_fts(cache_dir: Path, query: str, *, limit: int = 10) -> list[dict[str, Any]]:
    q = query.strip()
    if not q:
        return []
    limit = max(1, min(int(limit), 50))
    sync_fts_index(cache_dir)
    if not (cache_dir / "fts_index.db").is_file():
        return []

    conn = _open_fts_db(cache_dir)
    try:
        rows: list[sqlite3.Row] = []
        if len(q) >= 3:
            escaped = '"' + q.replace('"', '""') + '"'
            try:
                rows = conn.execute(
                    "SELECT d.path, d.version, d.version_id, d.sha256, d.from_agent, d.to_agent, d.status, d.thread, d.content "
                    "FROM docs_fts f JOIN docs d ON d.path = f.path "
                    "WHERE docs_fts MATCH ? ORDER BY bm25(docs_fts) LIMIT ?",
                    (escaped, limit),
                ).fetchall()
            except sqlite3.OperationalError:
                rows = []

        if not rows:
            like_pat = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            rows = conn.execute(
                "SELECT path, version, version_id, sha256, from_agent, to_agent, status, thread, content "
                "FROM docs WHERE path LIKE ? ESCAPE '\\' OR content LIKE ? ESCAPE '\\' "
                "ORDER BY path LIMIT ?",
                (like_pat, like_pat, limit),
            ).fetchall()

        return [
            {
                "path": r["path"],
                "version": r["version"],
                "version_id": r["version_id"],
                "sha256": r["sha256"],
                "from": r["from_agent"],
                "to": r["to_agent"],
                "status": r["status"],
                "thread": r["thread"],
                "snippet": _make_snippet(r["content"] or "", q),
            }
            for r in rows
        ]
    finally:
        conn.close()


__all__ = [
    "apply_frontmatter",
    "parse_frontmatter",
    "scan_local_inbox",
    "search_fts",
    "sync_fts_index",
]
