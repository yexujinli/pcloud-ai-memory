"""Public minimal health and the optional local readiness probe."""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from .errors import ApiError, not_found

router = APIRouter()

_LOOPBACK = {"127.0.0.1", "::1"}


@router.get("/health")
def health() -> dict[str, str]:
    """Liveness only: no versions, paths, resources or configuration."""
    return {"status": "ok"}


@router.get("/ready")
def ready(request: Request):
    state = request.app.state
    cfg = state.cfg
    if not cfg.ready_enabled:
        raise not_found()
    client = request.client.host if request.client else ""
    if client not in _LOOPBACK:
        raise ApiError(403, "loopback_required")

    files_db = state.files_db
    memory_db = state.memory_db
    checks: dict[str, bool] = {
        "runtime_gate": bool(state.runtime),
        "skeleton_ready": bool(state.ready),
        "files_db_alive": bool(files_db and not files_db.closed and files_db.thread_alive),
        "memory_db_alive": bool(memory_db and not memory_db.closed and memory_db.thread_alive),
        "file_protocol_ready": bool(getattr(state, "file_protocol_ready", False)),
    }
    try:
        checks["files_schema"] = (
            (files_db.query_one("SELECT MAX(version) AS v FROM schema_migrations")["v"] or 0)
            == int(state.schema.get("files", {}).get("current_version", 0))
        )
        checks["memory_schema"] = (
            (memory_db.query_one("SELECT MAX(version) AS v FROM schema_migrations")["v"] or 0)
            == int(state.schema.get("memory", {}).get("current_version", 0))
        )
    except Exception:  # noqa: BLE001 - readiness must degrade, not crash
        checks["files_schema"] = checks.get("files_schema", True) and False
        checks["memory_schema"] = False

    ok = all(checks.values())
    return JSONResponse(
        {"status": "ready" if ok else "not_ready", "checks": checks},
        status_code=200 if ok else 503,
    )


__all__ = ["router"]
