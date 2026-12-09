"""Small same-origin pages served by the existing files listener."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response

router = APIRouter(tags=["pages"])
STATIC = Path(__file__).resolve().parent.parent / "web" / "static"


def _page(name: str) -> str:
    path = STATIC / name
    if not path.is_file():
        return "<!doctype html><meta charset=utf-8><title>pcloud</title><p>页面尚未构建。</p>"
    return path.read_text(encoding="utf-8")


@router.get("/")
def root() -> RedirectResponse:
    return RedirectResponse("/login", status_code=303)


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> Response:
    html = _page("login.html")
    response = HTMLResponse(html)
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/files", response_class=HTMLResponse)
def files_page() -> Response:
    response = HTMLResponse(_page("files.html"))
    response.headers["Cache-Control"] = "no-store"
    return response


@router.get("/admin", response_class=HTMLResponse)
def admin_page() -> Response:
    response = HTMLResponse(_page("admin.html"))
    response.headers["Cache-Control"] = "no-store"
    return response


__all__ = ["router"]
