"""Host classification and per-host path whitelist (V09).

The two hostnames share one loopback listener, but they do NOT share paths,
credentials or data. Anything that does not match the host's whitelist is a 404
before it can reach a route.
"""

from __future__ import annotations

from .config import Config


def hostname_of(host_header: str | None) -> str:
    if not host_header:
        return ""
    value = host_header.strip().lower()
    if value.startswith("["):  # IPv6 literal, e.g. [::1]:18080
        end = value.find("]")
        return value[1:end] if end > 0 else ""
    return value.split(":", 1)[0].rstrip(".")


def classify_host(host_header: str | None, cfg: Config) -> str | None:
    name = hostname_of(host_header)
    if name == cfg.files_host:
        return "files"
    if name == cfg.api_host:
        return "api"
    return None


def path_allowed(host_class: str, path: str, ready_enabled: bool, project_api_enabled: bool = False) -> bool:
    if path == "/health":
        return True
    if path == "/ready":
        return host_class == "files" and ready_enabled
    if host_class == "files":
        return (
            path in {"/", "/login", "/files", "/admin"}
            or path.startswith("/auth/")
            or path.startswith("/static/")
            or path == "/f/api"
            or path.startswith("/f/api/")
            or path == "/admin/api"
            or path.startswith("/admin/api/")
        )
    if host_class == "api":
        if path == "/ai/v1" or path.startswith("/ai/v1/"):
            return True
        return project_api_enabled and (path == "/x/v1" or path.startswith("/x/v1/"))
    return False


__all__ = ["classify_host", "hostname_of", "path_allowed"]
