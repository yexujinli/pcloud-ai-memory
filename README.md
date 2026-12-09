# pcloud-ai-memory

Self-hosted, SSH-tunneled file transfer service & **multi-host AI shared memory / bidirectional auto-wakeup** toolkit built on Python + SQLite + MCP.

> **⚠️ 免责声明与项目定位（先叠个甲）**
>
> 本项目是一个**个人练手与自用性质的小工具**，整体设计、编码与发布主要依托 **Google Antigravity** 等 AI 平台辅助完成，并非专业团队打磨的成熟产品，实际体验、代码规范和边界处理可能并不完善，请轻喷，仅供有相同折腾需求的朋友参考交流。
>
> **已知缺点与局限（使用前请知悉）：**
> 1. **偏个人自用与 Windows 环境**：客户端隧道脚本和配置示例以 Windows 桌面端为主，macOS / Linux 需自行改写保活脚本与路径，目前没有一键安装器，部署需要基础的 SSH / 命令行经验。
> 2. **仅字面检索，无向量语义记忆**：目前只使用本地 SQLite FTS5 做关键词检索与显式文档/交接单管理，不支持 Mem0 等主流方案的 Embedding 语义联想和自动提炼总结。
> 3. **依赖各客户端当前版本接口**：多端自动唤醒和审批插件依赖 Antigravity / DSH / Codex 现有版本的本地接口或插件机制，客户端后续升级可能会导致部分适配失效（例如 Antigravity 目前仅支持自动新建对话，暂不支持向已有旧对话追加消息）。
> 4. **AI 记忆区暂无独立 Web 可视化管理界面**：目前只有命令行只读查看工具，不支持网页端版本对比或在线编辑。
> 5. **风险自担**：虽然设计了 SSH 隧道隔离、原生审批门控和防死循环熔断，但毕竟是 AI 辅助开发的个人实验项目，**请勿直接用于生产环境或存放高敏感重要数据**。
>
> 如果刚好戳中你“小内存 VPS + 多 AI 客户端联动”的痛点，欢迎折腾或提建议；如果达不到预期也完全正常，请按需取用。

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
1. **Recommended**: Create a dedicated non-root tunnel-only user on your VPS (e.g. `pcloud-tunnel` with `/usr/sbin/nologin` and `Match User pcloud-tunnel` in `/etc/ssh/sshd_config`: `AllowTcpForwarding local`, `PermitOpen 127.0.0.1:18080`, `X11Forwarding no`, `PermitTTY no`).
2. Set `$env:PCLOUD_SSH_TARGET = "pcloud-tunnel@YOUR_SERVER_IP"` and launch `tools/tunnel/pcloud_tunnel.ps1` (or `start_pcloud_tunnel.vbs` for silent background keepalive).

### 3. Client Setup
1. Create `.local/cloud-client/<label>.json` following `examples/client.example.json` (kept strictly gitignored; optionally customize `allowed_upload_roots` and global wakeup circuit-breaker limits).
2. Wire your host configs from `examples/`:
   - Antigravity: `examples/antigravity-mcp_config.example.json` & `examples/antigravity-hooks.example.json`
   - Codex: `examples/codex-config.example.toml` & `examples/codex-hooks.example.json`
   - DSH: `examples/dsh-cordis.patch.example.yml`
   - Any other MCP host: set `"wakeup": {"mode": "command", "create_cmd": [...], "resume_cmd": [...]}` in its `.local/cloud-client/<label>.json`.
3. Note that local file uploads enforce `allowed_upload_roots` (defaulting to repo root), block symlinks and sensitive files/dirs (`.local/`, `.ssh/`, `.env*`, `*.key`, `*.pem`, `.antigravity_runtime.json`), and fail closed on hook/approval errors.
4. Inspect cloud state & local caches anytime (read-only) with `tools/cloud_memory/view_cloud_memory.cmd`.

See [docs/architecture-and-ops.md](docs/architecture-and-ops.md) for detailed design and testing instructions.

## License

[MIT](LICENSE)
