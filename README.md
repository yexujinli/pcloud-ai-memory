# pcloud-ai-memory

Self-hosted, SSH-tunneled file transfer service & **multi-host AI shared memory / bidirectional auto-wakeup** toolkit built on Python + SQLite + MCP.

## Highlights

- **Zero public attack surface**: Server binds strictly to `127.0.0.1:18080` (`PCLOUD_ACCESS_MODE=ssh_tunnel`) and is accessed via local SSH port forwarding (`tools/tunnel/`), with Argon2id password auth + encrypted blob storage.
- **Human file transfer Web UI**: Browser upload/download at `http://localhost:18080/login` with 72h default expiration and one-click **"Mark Special"** retention override.
- **Ultra-slim 2-tool MCP (`cloud_read`, `cloud_push`)**:
  - Minimizes LLM context bloat while providing embedded SSE real-time cache sync (`sse_sync.py`), local SQLite FTS5 trigram+LIKE search (`state_store.py`), and verified SHA-256 reads.
  - **Code-level directory allowlist**: Enforces writes strictly under `inbox/<registered_client>/`, `memory/`, `docs/`, `backups/`, and `projects/<name>/`.
  - **Local read-receipt auto-mute**: Reading a file via `cloud_read` marks its version read in `read_state_<label>.json`, suppressing repeat inbox notices without needing extra write approvals until a newer version arrives.
- **Native multi-host approval gates**:
  - **Antigravity**: `PreToolUse` tiered gate (`local_paths` -> `force_ask`, text `content` -> `ask`, `cloud_read` -> `allow`) via `tools/cloud_memory/agent_hook.py`.
  - **DSH (DeepSeek Harness)**: Native Cordis plugin (`tools/cloud_memory/dsh-cloud-memory-gate.mjs`) routing `cloud_push` to `dsh-user-approval`.
  - **OpenAI Codex**: Native `config.toml` per-tool `approval_mode` (`cloud_read = "approve"`, `cloud_push = "prompt"`).
- **Universal bidirectional SSE auto-wakeup (`auto_wakeup.py` & `dsh-cloud-memory-gate.mjs`)**:
  - **3-level conversation window routing** (`thread_routes_<label>.json`): explicit `target_session` -> existing `thread` session -> new dedicated `[云端交接] <thread>` session.
  - **3 mandatory safety valves**: requires explicit `auto_run: true`, anti-ping-pong circuit breaker (live-SSE-only, self-write skip, version dedup, max hops + 10-minute rolling window), and strict preservation of all host approval prompts.
  - **Extensible**: built-in adapters for `antigravity_api`, `dsh_plugin`, `codex_cli`, plus a generic `command` argv template adapter for any future MCP client.

## Architecture

```text
[Browser (Desktop / Mobile)] ──► http://localhost:18080/login (File Transfer UI)
                                          │
                              SSH Local Port Forward (127.0.0.1:18080)
                                          │
[Antigravity / DSH / Codex / Any MCP Client]
   └──► tools/cloud_memory/mcp_server.py (2 tools + embedded SSE + FTS5 + Auto-Wakeup)
                                          │
                                          ▼
                   Linux Server: systemd pcloud.service (127.0.0.1:18080)
                   FastAPI + SQLite (WAL / FTS5 / Encrypted Blobs / `/x/v1` Events)
```

## Quick Start

### 1. Server Setup (Ubuntu / systemd)
1. Install Python `>= 3.12` (recommended 3.14+ with modern SQLite FTS5) and dependencies from `requirements.lock`:
   ```bash
   python3 -m venv /srv/pcloud/venv
   /srv/pcloud/venv/bin/pip install -r requirements.lock
   ```
2. Review `deploy/cloud01/pcloud.env.example` and configure `/etc/pcloud/pcloud.env` (`mode 0600`) with `PCLOUD_ACCESS_MODE=ssh_tunnel` and `PCLOUD_PROJECT_API=1`.
3. Install `deploy/cloud01/pcloud.service`, initialize the DB + keys (`python -m pcloud.init`), and bootstrap a project + per-client credentials (`python -m pcloud.projects.cli init --root /srv/pcloud/data --project-name ai-shared-memory --clients antigravity,codex,dsh`).

### 2. Local SSH Tunnel
Set `$env:PCLOUD_SSH_TARGET = "root@YOUR_SERVER_IP"` and launch `tools/tunnel/pcloud_tunnel.ps1` (or `start_pcloud_tunnel.vbs` for silent background keepalive).

### 3. Client Setup
1. Create `.local/cloud-client/<label>.json` following `examples/client.example.json` (kept strictly gitignored).
2. Wire your host configs from `examples/`:
   - Antigravity: `examples/antigravity-mcp_config.example.json` & `examples/antigravity-hooks.example.json`
   - Codex: `examples/codex-config.example.toml` & `examples/codex-hooks.example.json`
   - DSH: `examples/dsh-cordis.patch.example.yml`
   - Any other MCP host: set `"wakeup": {"mode": "command", "create_cmd": [...], "resume_cmd": [...]}` in its `.local/cloud-client/<label>.json`.
3. Inspect cloud state & local caches anytime (read-only) with `tools/cloud_memory/view_cloud_memory.cmd`.

See [docs/architecture-and-ops.md](docs/architecture-and-ops.md) for detailed design and testing instructions.

## License

[MIT](LICENSE)
