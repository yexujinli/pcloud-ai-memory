"""Structured JSONL logging with redaction.

Nothing logs Authorization/Cookie headers, request bodies, query strings or
secret values. Exception traces are never serialized; the error code and the
request id are the only failure identifiers exposed to callers and logs.
"""

from __future__ import annotations

import json
import logging
import re
from logging.handlers import RotatingFileHandler
from pathlib import Path

from ..config import Config

_REDACT = [
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]{6,}"),
    re.compile(r"(?i)(cookie|set-cookie)\s*[:=]\s*\S+"),
    re.compile(r"(?i)\b(password|passwd|token|secret|api[_-]?key)\b\s*[=:]\s*\S+"),
]

_LOG_EXTRA_KEYS = (
    "request_id",
    "component",
    "action",
    "result",
    "error_code",
    "host_class",
    "method",
    "path",
    "status",
    "duration_ms",
    "sqlite_version",
    "sqlite_module",
    "actual_sqlite_version",
    "effective_sqlite_version",
    "simulated",
    "python_version",
    "schema_files",
    "schema_memory",
    "error_type",
    "error_detail",
)


def redact(text: str) -> str:
    value = text
    for pattern in _REDACT:
        value = pattern.sub("[redacted]", value)
    return value


class JsonlFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts_ms": int(record.created * 1000),
            "level": record.levelname,
            "logger": record.name,
            "message": redact(record.getMessage()),
        }
        for key in _LOG_EXTRA_KEYS:
            value = record.__dict__.get(key)
            if value is not None:
                payload[key] = redact(value) if isinstance(value, str) else value
        if record.exc_info:
            payload["error_code"] = record.__dict__.get("error_code", "internal_error")
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def configure_logging(cfg: Config) -> dict[str, logging.Logger]:
    cfg.logs_dir.mkdir(parents=True, exist_ok=True)
    mapping = {
        "files": cfg.files_log,
        "ai": cfg.ai_log,
        "ops": cfg.ops_log,
    }
    logger_names = {
        "files": "pcloud.files",
        "ai": "pcloud.ai",
        "ops": "pcloud.ops",
    }
    result: dict[str, logging.Logger] = {}
    for kind, path in mapping.items():
        logger = logging.getLogger(logger_names[kind])
        logger.setLevel(logging.INFO)
        logger.propagate = False
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()
        handler = RotatingFileHandler(
            Path(path), maxBytes=1_000_000, backupCount=3, encoding="utf-8"
        )
        handler.setFormatter(JsonlFormatter())
        logger.addHandler(handler)
        result[kind] = logger
    return result


def get_logger(kind: str) -> logging.Logger:
    alias = {"files": "files", "ai": "ai", "api": "ai", "ops": "ops"}
    return logging.getLogger({"files": "pcloud.files", "ai": "pcloud.ai", "ops": "pcloud.ops"}[alias.get(kind, "ops")])


def close_logging() -> None:
    """Flush and close the three file handlers (shutdown lifecycle)."""
    for name in ("pcloud.files", "pcloud.ai", "pcloud.ops"):
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            try:
                handler.flush()
            finally:
                handler.close()


__all__ = ["JsonlFormatter", "close_logging", "configure_logging", "get_logger", "redact"]
