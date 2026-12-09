# Architecture & Operations Guide

## 1. Repository Layout

- `src/pcloud/` — FastAPI backend, encrypted file storage, Argon2id auth, `/x/v1` project version/event/SSE API.
- `migrations/` — SQLite schema migrations for human file transfer (`files/`) and project memory (`memory/`).
- `deploy/cloud01/` — Deployment scripts, systemd unit, readonly preflight, and remote smoke-test helpers.
- `tools/cloud_memory/` — Client-side MCP server (`mcp_server.py`), SSE sync runner (`sse_sync.py`), SQLite FTS5 + inbox state (`state_store.py`), multi-host hooks (`agent_hook.py`), auto-wakeup & 3-level router (`auto_wakeup.py`), DSH Cordis plugin (`dsh-cloud-memory-gate.mjs`), and read-only viewer (`inspect_cloud.py`).
- `tools/tunnel/` — Parameterized Windows SSH local-port-forward keepalive scripts (`127.0.0.1:18080`).
- `examples/` — Redacted configuration templates for Antigravity, Codex, DSH, and generic clients.
- `tests/` — Automated pytest suite (`test_auto_wakeup.py`).

## 2. Bidirectional Auto-Wakeup Protocol

### Frontmatter Metadata
Cross-host handoffs placed in `inbox/<client>/` support the following optional YAML frontmatter keys:

| Key | Purpose |
| :--- | :--- |
| `from` | Sender client label (auto-filled by `cloud_push`) |
| `to` | Target client label (`antigravity`, `dsh`, `codex`, or any registered label) |
| `status` | Handoff lifecycle status (anything not in `done`/`acked`/`closed`/`resolved` remains unread until locally read) |
| `thread` | Stable thread identifier used to bind and route back to the same conversation window |
| `auto_run` | Set `"true"` to authorize live SSE auto-wakeup; omitted/`"false"` stays a passive reminder |
| `hop` / `max_hops` | Anti-loop hop counter and per-thread cap (default `3`, hard ceiling `10`) |
| `target_session` | Optional explicit session/conversation ID override (Level 1 routing) |

### 3-Level Conversation Window Routing
1. **Explicit target**: Uses `target_session` in frontmatter or `wakeup.fixed_session_id` in client config.
2. **Existing thread**: Looks up `thread` in `thread_routes_<label>.json` and resumes/attaches to the bound session ID.
3. **New thread**: Creates a new dedicated session titled `[云端交接] <thread>` and records the mapping.

### 3 Safety Valves & Hardening Boundaries
1. **Explicit opt-in**: Only `auto_run: true` triggers automatic execution.
2. **Anti-ping-pong circuit breaker**: Never triggers during startup `catch_up()`, ignores self-originated writes (`from == label`), ignores `done` or locally read items, deduplicates `(path, version_id)`, enforces per-thread `hop < max_hops` + 10-minute rolling window, and enforces a global sliding-window cap (`global_max_wakeups` / `global_window_seconds`) + minimum cooldown (`min_cooldown_seconds`).
3. **Fail-closed approvals & upload boundaries**: Auto-wakeup never bypasses native approval gates on any host; Antigravity `PreToolUse` and DSH `tools/pre-execute` fail closed to confirmation prompts on errors; `cloud_push(local_paths=...)` enforces `allowed_upload_roots`, skips symlinks/sensitive files, caps uncompressed archive size, and aborts early if compressed bytes exceed 32 MiB.
4. **Dedicated SSH tunnel account**: In production/personal setups, prefer a restricted non-root tunnel user (`pcloud-tunnel` with `PermitOpen 127.0.0.1:18080`, `AllowTcpForwarding local`, `PermitTTY no`, `/usr/sbin/nologin`) over `root`.

## 3. Running Tests

```powershell
# Python unit & security hardening tests (set PYTHONPATH=src;. for backend + client tests)
python -m pytest -v tests/
```
