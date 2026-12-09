"""Application assembly and lifecycle.

Startup order (fail closed, revised per R05):
1. runtime SQLite gate — before any local directory/database/log initialization,
2. local directory creation/validation,
3. structured logging,
4. migrations on files.db and memory.db,
5. one serial executor per database,
6. skeleton ready.

Shutdown collects close failures per database, records a non-ok result when any
close fails, closes log handlers and re-raises so a stuck executor is not
reported as a clean exit.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import runtime
from .api import admin, ai, auth as auth_api, files, health, pages, projects as projects_api
from .api.errors import ERR_PREFIX, ApiError
from .auth.policy import SessionWriteSecurity
from .auth.service import AuthService
from .auth.turnstile import SiteverifyVerifier, TurnstileError
from .config import Config, ensure_local_dirs, load_config
from .db.engine import Database, DatabaseBusy, TaskExpired
from .db.migrations import run_migrations
from .files.service import FileService
from .files.tickets import ZipTicketStore
from .files.worker import FileWorker
from .projects.service import ProjectService
from .keys import KeyStore, KeyStoreError
from .observability.logging import close_logging, configure_logging, get_logger
from .observability.middleware import GuardMiddleware
from .storage.files_store import FilesStore
from .storage.errors import StorageError
from .storage.physical import LocalDiskAdapter, PhysicalAdmission, PhysicalCoordinator
from .storage.quota import QuotaService


def _rid(request: Request) -> str:
    return getattr(request.state, "request_id", "-")


def _error_payload(request: Request, status: int, code: str) -> dict[str, object]:
    return {
        "type": f"{ERR_PREFIX}{code}",
        "status": status,
        "code": code,
        "request_id": _rid(request),
    }


def _close_databases(dbs, ops) -> list[str]:
    """Close every database, collecting failures instead of swallowing them."""
    errors: list[str] = []
    for db in dbs:
        try:
            db.close()
        except BaseException as exc:  # noqa: BLE001 - collected and reported
            errors.append(f"{db.name}: {type(exc).__name__}: {exc}")
    return errors


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    cfg: Config = app.state.cfg

    # 1. Hard gate first: no filesystem, log or database side effects yet.
    info = runtime.gate()
    app.state.runtime = info

    # 2. Local directories and logging only after the gate passed.
    ensure_local_dirs(cfg)
    configure_logging(cfg)
    ops = get_logger("ops")
    ops.info(
        "runtime_gate",
        extra={
            "component": "startup",
            "action": "runtime_gate",
            "result": "ok",
            "sqlite_version": info["actual_sqlite_version"],
            "actual_sqlite_version": info["actual_sqlite_version"],
            "effective_sqlite_version": info["effective_sqlite_version"],
            "simulated": info["simulated"],
            "sqlite_module": str(info["sqlite_module_file"]),
            "python_version": info["python_version"],
        },
    )

    files_db = Database("files", cfg.files_db)
    memory_db = Database("ai", cfg.memory_db)
    store = None
    worker = None
    shutdown_error: BaseException | None = None
    try:
        files_db.start()
        memory_db.start()
        files_summary = run_migrations(files_db, cfg.project_root / "migrations" / "files")
        memory_summary = run_migrations(memory_db, cfg.project_root / "migrations" / "memory")
        app.state.files_db = files_db
        app.state.memory_db = memory_db
        app.state.schema = {"files": files_summary, "memory": memory_summary}
        files_quota = QuotaService(files_db)
        ai_quota = QuotaService(memory_db)
        keys = KeyStore(cfg.data_root / "keys")
        admission = PhysicalAdmission(LocalDiskAdapter(), cfg.data_root)
        coordinator = PhysicalCoordinator(
            admission, lambda: files_quota.pending_commitments() + ai_quota.pending_commitments()
        )
        store = FilesStore(
            files_db, files_quota, keys, admission, cfg.files_dir,
            coordinator=coordinator,
        )
        import os

        secret = cfg.get_secret("TURNSTILE_SECRET")
        site_key = (os.environ.get("PCLOUD_TURNSTILE_SITE_KEY") or "").strip()
        verifier = None
        if secret:
            try:
                verifier = SiteverifyVerifier(secret, expected_hostname=cfg.files_host)
            except TurnstileError:
                verifier = None
        if app.state.auth_verifier_override is not None:
            verifier = app.state.auth_verifier_override
        auth_service = AuthService(cfg, files_db, verifier=verifier)
        app.state.auth_service = auth_service
        app.state.turnstile_site_key = site_key or None
        if app.state.write_security is None:
            app.state.write_security = SessionWriteSecurity(cfg, auth_service)
        security = app.state.write_security
        transaction_authorizer = (
            auth_service.is_authorized_in_conn if isinstance(security, SessionWriteSecurity) else None
        )
        service = FileService(
            cfg, files_db, files_quota, store, keys,
            authorizer=lambda actor, epoch: bool(security and security.is_authorized(actor, epoch)),
            transaction_authorizer=transaction_authorizer,
        )
        app.state.keys = keys
        app.state.files_service = service
        app.state.zip_tickets = ZipTicketStore()
        app.state.file_protocol_ready = False
        store.recover()
        service.recover()
        worker = FileWorker(service)
        worker.start()
        app.state.file_worker = worker
        if cfg.project_api_enabled:
            projects_service = ProjectService(cfg, files_db, files_quota, keys)
            projects_service.recover()
            app.state.projects_service = projects_service
        app.state.file_protocol_ready = True
        app.state.ready = True
        ops.info(
            "skeleton_ready",
            extra={
                "component": "startup",
                "action": "ready",
                "result": "ok",
                "schema_files": files_summary["current_version"],
                "schema_memory": memory_summary["current_version"],
            },
        )
        yield
    except BaseException as exc:
        shutdown_error = exc
        raise
    finally:
        app.state.ready = False
        app.state.file_protocol_ready = False
        app.state.projects_service = None
        close_errors: list[str] = []
        if worker is not None:
            try:
                worker.stop()
            except BaseException as exc:  # noqa: BLE001 - collected
                close_errors.append(f"worker: {type(exc).__name__}: {exc}")
        if store is not None:
            try:
                store.close()
            except BaseException as exc:  # noqa: BLE001 - collected
                close_errors.append(f"store: {type(exc).__name__}: {exc}")
        close_errors.extend(_close_databases((files_db, memory_db), get_logger("ops")))
        if close_errors:
            get_logger("ops").error(
                "shutdown_error",
                extra={
                    "component": "shutdown",
                    "action": "shutdown",
                    "result": "error",
                    "error_code": "shutdown_failed",
                },
            )
        else:
            get_logger("ops").info(
                "shutdown",
                extra={"component": "shutdown", "action": "shutdown", "result": "ok"},
            )
        close_logging()
        if close_errors and shutdown_error is None:
            raise RuntimeError("; ".join(close_errors))


async def _api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse(exc.payload(_rid(request)), status_code=exc.status, headers=exc.headers)


async def _validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(_error_payload(request, 422, "validation_error"), status_code=422)


async def _http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    code = "not_found" if exc.status_code == 404 else "method_not_allowed" if exc.status_code == 405 else "error"
    return JSONResponse(_error_payload(request, exc.status_code, code), status_code=exc.status_code)


async def _internal_error_handler(request: Request, exc: Exception) -> JSONResponse:
    get_logger("ops").error(
        "internal_error",
        extra={
            "component": "http",
            "action": "request",
            "result": "error",
            "error_code": "internal_error",
            "request_id": _rid(request),
        },
    )
    return JSONResponse(_error_payload(request, 500, "internal_error"), status_code=500)


async def _busy_handler(request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(_error_payload(request, 503, "busy"), status_code=503,
                        headers={"Retry-After": "1"})


async def _storage_handler(request: Request, exc: Exception) -> JSONResponse:
    get_logger("ops").error(
        "storage_error",
        extra={
            "component": "http", "action": "request", "result": "error",
            "error_code": "storage_unavailable", "request_id": _rid(request),
            "error_type": type(exc).__name__, "error_detail": str(exc)[:300],
        },
    )
    return JSONResponse(_error_payload(request, 503, "storage_unavailable"), status_code=503,
                        headers={"Retry-After": "1"})


def create_app(cfg: Config | None = None, *, auth_verifier=None, turnstile_test_token: str | None = None) -> FastAPI:
    config = cfg if cfg is not None else load_config()
    app = FastAPI(
        title="pcloud local skeleton (DEV-01)",
        version="0.1.0",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.cfg = config
    app.state.ready = False
    app.state.runtime = None
    app.state.files_db = None
    app.state.memory_db = None
    app.state.schema = {}
    app.state.files_service = None
    app.state.file_worker = None
    app.state.file_protocol_ready = False
    app.state.write_security = None
    app.state.auth_service = None
    app.state.zip_tickets = None
    app.state.auth_verifier_override = auth_verifier
    app.state.projects_service = None
    app.state.turnstile_site_key = None
    app.state.turnstile_test_token = turnstile_test_token

    app.add_middleware(GuardMiddleware)
    app.add_exception_handler(ApiError, _api_error_handler)
    app.add_exception_handler(RequestValidationError, _validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, _http_error_handler)
    app.add_exception_handler(DatabaseBusy, _busy_handler)
    app.add_exception_handler(TaskExpired, _busy_handler)
    app.add_exception_handler(StorageError, _storage_handler)
    app.add_exception_handler(KeyStoreError, _storage_handler)
    app.add_exception_handler(Exception, _internal_error_handler)

    app.include_router(health.router)
    app.include_router(auth_api.router)
    app.include_router(pages.router)
    app.include_router(files.router)
    app.include_router(ai.router)
    app.include_router(admin.router)
    if config.project_api_enabled:
        app.include_router(projects_api.router)
    static_dir = Path(__file__).resolve().parent / "web" / "static"
    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=static_dir), name="static")
    return app


def run() -> None:
    import uvicorn

    cfg = load_config()
    app = create_app(cfg)
    uvicorn.run(
        app,
        host=cfg.bind_host,
        port=cfg.bind_port,
        workers=1,
        log_level="warning",
        access_log=False,
    )


__all__ = ["create_app", "lifespan", "run"]


if __name__ == "__main__":
    run()
