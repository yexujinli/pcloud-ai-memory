"""Configuration model, path contract and startup validation (DEV-01).

Confirmed baseline values are fixed constants: they are deliberately NOT
overridable through environment variables, so a local run cannot silently
change quotas, the retention windows or semantic mode B.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Mapping
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# ---- Confirmed v0.3 baseline values (decimal bytes per user decision) ----
FILE_QUOTA_BYTES = 6_000_000_000
AI_QUOTA_BYTES = 9_000_000_000
MAX_FILE_BYTES = 2_000_000_000
DEBUG_MAX_UPLOAD_BYTES = 536_870_912  # 512 MiB, local integration limit only
RETENTION_MS = 259_200_000  # 72 h
UPLOAD_IDLE_MS = 3_600_000  # 1 h
REAUTH_WINDOW_MS = 300_000  # 5 min
SEMANTIC_MODE = "B"

MIN_SQLITE_VERSION = (3, 51, 3)

_ALLOWED_ENVS = {"development", "test", "production"}
_ALLOWED_BIND_HOSTS = {"127.0.0.1", "::1"}
_ALLOWED_ACCESS_MODES = {"public", "ssh_tunnel"}
_LOOPBACK_HOSTS = {"localhost", "127.0.0.1"}
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")


class ConfigError(ValueError):
    """Raised when configuration violates the confirmed baseline or path contract."""


@dataclass(frozen=True)
class Config:
    env: str
    bind_host: str
    bind_port: int
    files_host: str
    api_host: str
    public_origin: str
    data_root: Path
    files_dir: Path
    ai_dir: Path
    files_db: Path
    memory_db: Path
    logs_dir: Path
    files_log: Path
    ai_log: Path
    ops_log: Path
    ready_enabled: bool
    project_api_enabled: bool
    debug_max_upload_bytes: int | None
    project_root: Path
    access_mode: str = "public"

    @property
    def is_development(self) -> bool:
        return self.env in {"development", "test"}

    @property
    def turnstile_required(self) -> bool:
        return self.access_mode != "ssh_tunnel"

    @property
    def secure_cookie(self) -> bool:
        return self.access_mode != "ssh_tunnel" or self.public_origin.startswith("https://")

    def get_secret(self, name: str) -> str | None:
        """Named secret provider interface.

        Secrets are read from the process environment under an explicit
        PCLOUD_SECRET_ prefix. No secret is required by DEV-01; the interface
        exists so later stages can wire real credentials without embedding
        them in configuration or logs.
        """
        if not re.fullmatch(r"[A-Z0-9_]{1,64}", name):
            raise ConfigError("secret name must match [A-Z0-9_]{1,64}")
        value = os.environ.get(f"PCLOUD_SECRET_{name}")
        return value or None


def _norm(path: Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _under(child: Path, parent: Path) -> bool:
    child_s, parent_s = _norm(child), _norm(parent)
    return child_s == parent_s or child_s.startswith(parent_s + os.sep)


def _require_under(child: Path, parent: Path, label: str) -> None:
    resolved_child = Path(os.path.realpath(child))
    resolved_parent = Path(os.path.realpath(parent))
    if not _under(resolved_child, resolved_parent):
        raise ConfigError(f"{label} escapes the allowed root: {child} (resolved {resolved_child})")


def load_config(
    environ: Mapping[str, str] | None = None,
    project_root: Path | None = None,
) -> Config:
    env_map = dict(os.environ if environ is None else environ)
    root = Path(project_root) if project_root is not None else PROJECT_ROOT

    env = (env_map.get("PCLOUD_ENV") or "development").strip().lower()
    if env not in _ALLOWED_ENVS:
        raise ConfigError(f"PCLOUD_ENV must be one of {sorted(_ALLOWED_ENVS)}")

    bind_host = (env_map.get("PCLOUD_BIND_HOST") or "127.0.0.1").strip().lower()
    if bind_host not in _ALLOWED_BIND_HOSTS:
        raise ConfigError("bind host must be loopback (127.0.0.1 or ::1); 0.0.0.0 is forbidden")

    raw_port = (env_map.get("PCLOUD_BIND_PORT") or "18080").strip()
    try:
        bind_port = int(raw_port)
    except ValueError as exc:
        raise ConfigError("PCLOUD_BIND_PORT must be an integer") from exc
    if not 1 <= bind_port <= 65535:
        raise ConfigError("PCLOUD_BIND_PORT must be within 1..65535")

    files_host = (env_map.get("PCLOUD_FILES_HOST") or "files.example.com").strip().lower().rstrip(".")
    api_host = (env_map.get("PCLOUD_API_HOST") or "api.example.com").strip().lower().rstrip(".")
    for label, host in (("files", files_host), ("api", api_host)):
        if not _HOST_RE.fullmatch(host):
            raise ConfigError(f"{label} host is not a valid DNS name: {host!r}")
    if files_host == api_host:
        raise ConfigError("files and api hosts must differ")

    access_mode = (env_map.get("PCLOUD_ACCESS_MODE") or "public").strip().lower()
    if access_mode not in _ALLOWED_ACCESS_MODES:
        raise ConfigError(f"PCLOUD_ACCESS_MODE must be one of {sorted(_ALLOWED_ACCESS_MODES)}")
    if access_mode == "ssh_tunnel" and files_host not in _LOOPBACK_HOSTS:
        raise ConfigError("ssh_tunnel mode requires loopback PCLOUD_FILES_HOST (localhost or 127.0.0.1)")

    default_origin = f"http://{files_host}:{bind_port}" if access_mode == "ssh_tunnel" else f"https://{files_host}"
    raw_origin = (env_map.get("PCLOUD_PUBLIC_ORIGIN") or default_origin).strip()
    parsed = urlsplit(raw_origin)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ConfigError("PCLOUD_PUBLIC_ORIGIN must be an absolute http(s) origin")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username or parsed.password:
        raise ConfigError("PCLOUD_PUBLIC_ORIGIN must not contain a path, query, fragment or userinfo")
    if parsed.hostname.lower().rstrip(".") != files_host:
        raise ConfigError("PCLOUD_PUBLIC_ORIGIN host must equal the files host")
    if parsed.scheme == "http" and env == "production" and access_mode != "ssh_tunnel":
        raise ConfigError("production origin must use https")
    public_origin = f"{parsed.scheme}://{parsed.netloc}".rstrip("/")

    raw_root = env_map.get("PCLOUD_DATA_ROOT")
    data_root = Path(raw_root) if raw_root else root / ".local" / "dev"
    if not data_root.is_absolute():
        data_root = root / data_root
    data_root = Path(os.path.abspath(data_root))
    if data_root == Path(os.path.abspath(root)):
        raise ConfigError("data root must be a dedicated subdirectory, not the project root")
    if not _under(data_root, root):
        raise ConfigError("data root must stay inside the local project directory")

    files_dir = data_root / "files"
    ai_dir = data_root / "ai"
    files_db = Path(env_map.get("PCLOUD_FILES_DB") or (files_dir / "files.db"))
    memory_db = Path(env_map.get("PCLOUD_MEMORY_DB") or (ai_dir / "memory.db"))
    logs_dir = data_root / "logs"
    files_log = logs_dir / "files.jsonl"
    ai_log = logs_dir / "ai.jsonl"
    ops_log = logs_dir / "ops.jsonl"

    ready_enabled = env in {"development", "test"} and (env_map.get("PCLOUD_READY") or "0") == "1"
    project_api_enabled = (env_map.get("PCLOUD_PROJECT_API") or "0") == "1"

    cfg = Config(
        env=env,
        bind_host=bind_host,
        bind_port=bind_port,
        files_host=files_host,
        api_host=api_host,
        public_origin=public_origin,
        data_root=data_root,
        files_dir=files_dir,
        ai_dir=ai_dir,
        files_db=files_db,
        memory_db=memory_db,
        logs_dir=logs_dir,
        files_log=files_log,
        ai_log=ai_log,
        ops_log=ops_log,
        ready_enabled=ready_enabled,
        project_api_enabled=project_api_enabled,
        debug_max_upload_bytes=DEBUG_MAX_UPLOAD_BYTES if env in {"development", "test"} else None,
        project_root=root,
        access_mode=access_mode,
    )
    validate_paths(cfg)
    return cfg


def validate_paths(cfg: Config) -> None:
    """Reject path overlap, database collisions and symlink escapes."""

    def resolved(path: Path, label: str) -> Path:
        _require_under(path, cfg.project_root, label)
        _require_under(path, cfg.data_root, label)
        return Path(os.path.realpath(path))

    files_dir = resolved(cfg.files_dir, "files directory")
    ai_dir = resolved(cfg.ai_dir, "ai directory")
    if files_dir == ai_dir:
        raise ConfigError("files and ai directories must be distinct")
    if _under(files_dir, ai_dir) or _under(ai_dir, files_dir):
        raise ConfigError("files and ai directories must not contain each other")

    files_db = resolved(cfg.files_db, "files database")
    memory_db = resolved(cfg.memory_db, "memory database")
    if files_db == memory_db:
        raise ConfigError("files.db and memory.db must be different files")
    if not _under(files_db, files_dir):
        raise ConfigError("files.db must live inside the files directory")
    if not _under(memory_db, ai_dir):
        raise ConfigError("memory.db must live inside the ai directory")

    logs_dir = resolved(cfg.logs_dir, "logs directory")
    log_files = [
        (cfg.files_log, "files log"),
        (cfg.ai_log, "ai log"),
        (cfg.ops_log, "ops log"),
    ]
    seen: set[str] = set()
    for log_path, label in log_files:
        rp = resolved(log_path, label)
        if not _under(rp, logs_dir):
            raise ConfigError(f"{label} must live inside the logs directory")
        if str(rp).casefold() in seen:
            raise ConfigError("log files must be distinct")
        seen.add(str(rp).casefold())

    if not _under(files_dir, cfg.data_root) or not _under(ai_dir, cfg.data_root):
        raise ConfigError("data directories must stay inside the data root")


def ensure_local_dirs(cfg: Config) -> list[Path]:
    """Create the local data directories after validation. Returns created paths."""
    created: list[Path] = []
    for path in (cfg.data_root, cfg.files_dir, cfg.ai_dir, cfg.logs_dir):
        if not path.exists():
            path.mkdir(parents=True, exist_ok=False)
            created.append(path)
    return created


__all__ = [
    "AI_QUOTA_BYTES",
    "DEBUG_MAX_UPLOAD_BYTES",
    "FILE_QUOTA_BYTES",
    "MAX_FILE_BYTES",
    "MIN_SQLITE_VERSION",
    "PROJECT_ROOT",    "REAUTH_WINDOW_MS",
    "RETENTION_MS",
    "SEMANTIC_MODE",
    "UPLOAD_IDLE_MS",
    "Config",
    "ConfigError",
    "ensure_local_dirs",
    "load_config",
    "validate_paths",
]
