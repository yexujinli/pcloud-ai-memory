// Native DSH Cordis plugin (v3) for cloud-memory:
// 1. Intercepts `mcp__cloud_memory__cloud_push` on `tools/pre-execute` and routes to DSH's
//    native `dsh-user-approval` dialog (differentiating local file uploads vs text pushes).
//    Leaves `mcp__cloud_memory__cloud_read` and all other tools untouched (`next()`).
// 2. Pure-local, non-blocking pending inbox reminder on `system-prompt/assemble`.
// 3. Automatic SSE wakeup + 3-level thread-to-session routing (`explicit` -> `existing_thread` -> `new_thread`)
//    with 3 safety valves (explicit `auto_run: true`, anti-loop hop/window circuit breaker, strict approvals).
import { randomUUID } from 'node:crypto';
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  watch,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';

export const name = 'cloud-memory-approval-gate';
export const inject = ['tools', 'systemPrompt'];

const MAX_NOTICE_CHARS = 900;
const DEFAULT_MAX_HOPS = 3;
const HARD_MAX_HOPS = 10;
const DEFAULT_HOP_WINDOW_SECONDS = 600;
const DEFAULT_GLOBAL_MAX_WAKEUPS = 10;
const HARD_GLOBAL_MAX_WAKEUPS = 50;
const DEFAULT_GLOBAL_WINDOW_SECONDS = 600;
const DEFAULT_MIN_COOLDOWN_SECONDS = 5;
const MAX_DISPATCHED_RECORDS = 512;
const DONE_STATUSES = new Set(['done', 'acked', 'closed', 'resolved']);
const SAFE_SESSION_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

function validateSessionId(val) {
  const s = String(val ?? '').trim();
  return s && SAFE_SESSION_ID_RE.test(s) ? s : '';
}

function sanitizeInline(val, maxLen = 120) {
  let s = String(val ?? '')
    .replace(/[\r\n\t\x00-\x1f\x7f]+/g, ' ')
    .replace(/`/g, "'")
    .replace(/ +/g, ' ')
    .trim();
  if (s.length > maxLen) s = s.slice(0, maxLen).trimEnd();
  return s;
}

function parseFrontmatter(text) {
  const normalized = String(text ?? '').replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) return {};
  const end = normalized.indexOf('\n---\n', 4);
  const endIdx = end !== -1 ? end : (normalized.endsWith('\n---') ? normalized.length - 4 : -1);
  if (endIdx === -1) return {};
  const meta = {};
  for (const line of normalized.slice(4, endIdx).split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const colon = trimmed.indexOf(':');
    if (colon <= 0) return {};
    const key = trimmed.slice(0, colon).trim();
    if (!key || /\s/.test(key)) return {};
    const val = trimmed.slice(colon + 1).trim().replace(/^['"]|['"]$/g, '');
    meta[key] = val;
  }
  return meta;
}

function safeLabel(label) {
  const cleaned = String(label || 'dsh')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '_');
  return cleaned || 'default';
}

function readJsonDict(filePath) {
  if (!filePath || !existsSync(filePath)) return {};
  try {
    const parsed = JSON.parse(readFileSync(filePath, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function atomicWriteJson(filePath, data) {
  const dir = path.dirname(filePath);
  mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.tmp-${path.basename(filePath)}-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`);
  try {
    writeFileSync(tmpPath, JSON.stringify(data, null, 2) + '\n', 'utf8');
    renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (existsSync(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // ignore cleanup errors
    }
    throw err;
  }
}

function loadLocalReadState(cacheDir, label) {
  if (!cacheDir) return {};
  return readJsonDict(path.join(cacheDir, `read_state_${safeLabel(label)}.json`));
}

function loadThreadRoutes(cacheDir, label) {
  if (!cacheDir) return {};
  return readJsonDict(path.join(cacheDir, `thread_routes_${safeLabel(label)}.json`));
}

function saveThreadRoute(cacheDir, label, thread, sessionId, remotePath = '', title = '') {
  const cleanThread = sanitizeInline(thread, 120);
  const cleanSid = validateSessionId(sessionId);
  if (!cacheDir || !cleanThread || !cleanSid) return;
  const routesPath = path.join(cacheDir, `thread_routes_${safeLabel(label)}.json`);
  const routes = readJsonDict(routesPath);
  routes[cleanThread] = {
    session_id: cleanSid,
    host_mode: 'dsh_plugin',
    last_path: remotePath,
    title: title || `[云端交接] ${cleanThread}`,
    updated_at: new Date().toISOString(),
  };
  atomicWriteJson(routesPath, routes);
}

function wakeupStatePath(cacheDir, label) {
  return path.join(cacheDir, `wakeup_state_${safeLabel(label)}.json`);
}

function loadWakeupState(cacheDir, label) {
  const raw = cacheDir ? readJsonDict(wakeupStatePath(cacheDir, label)) : {};
  const dispatched = raw.dispatched && typeof raw.dispatched === 'object' && !Array.isArray(raw.dispatched)
    ? raw.dispatched
    : {};
  const threadHops = raw.thread_hops && typeof raw.thread_hops === 'object' && !Array.isArray(raw.thread_hops)
    ? raw.thread_hops
    : {};
  const globalWakeups = Array.isArray(raw.global_wakeups) ? raw.global_wakeups : [];
  return { dispatched, thread_hops: threadHops, global_wakeups: globalWakeups };
}

function saveWakeupState(cacheDir, label, state) {
  if (!cacheDir) return;
  const keys = Object.keys(state.dispatched || {});
  if (keys.length > MAX_DISPATCHED_RECORDS) {
    const trimmed = {};
    for (const k of keys.slice(-MAX_DISPATCHED_RECORDS)) {
      trimmed[k] = state.dispatched[k];
    }
    state.dispatched = trimmed;
  }
  atomicWriteJson(wakeupStatePath(cacheDir, label), state);
}

function isLocallyRead(readState, remotePath, rec) {
  const seen = readState[remotePath];
  if (!seen || typeof seen !== 'object') return false;
  const recVid = typeof rec.version_id === 'string' ? rec.version_id.trim() : '';
  const seenVid = typeof seen.version_id === 'string' ? seen.version_id.trim() : '';
  if (recVid && seenVid) return recVid === seenVid;
  if (typeof rec.version === 'number' && typeof seen.version === 'number') {
    return seen.version >= rec.version;
  }
  return false;
}

function parseBoolTrue(val) {
  if (typeof val === 'boolean') return val;
  const s = String(val ?? '').trim().toLowerCase();
  return s === 'true' || s === '1' || s === 'yes' || s === 'on';
}

function parseIntOr(val, fallback) {
  const n = Number.parseInt(String(val ?? '').trim(), 10);
  return Number.isFinite(n) ? n : fallback;
}

function buildWakeupPrompt({
  remotePath,
  version,
  sender,
  thread,
  nextHop,
  maxHops,
  priorSessionId,
}) {
  const safeSender = sanitizeInline(sender, 64) || '其他客户端';
  const safePath = sanitizeInline(remotePath, 200);
  const safeThread = sanitizeInline(thread, 120) || safePath;
  const safePrior = validateSessionId(priorSessionId);
  const lines = [
    `[云端交接自动唤醒] 收到来自 ${safeSender} 的云端交接单：\`${safePath}\` (v${version ?? '?'}，thread=\`${safeThread}\`，第 ${nextHop}/${maxHops} 跳)。`,
    `1. 请先调用 \`mcp__cloud_memory__cloud_read\`（参数 \`path="${safePath}"\`）读取完整交接内容并执行。`,
  ];
  if (safePrior) {
    lines.push(`2. 该线程此前对应的会话 ID：\`${safePrior}\`。`);
  }
  if (nextHop >= maxHops) {
    lines.push(`3. 注意防循环上限：本线程已达最大自动跳数（${nextHop}/${maxHops}）；如需回写云端，请不要再开启 \`auto_run=true\`。`);
  } else {
    lines.push(`3. 如需把结果自动交回对方，调用 \`cloud_push\` 时请保持 \`thread="${safeThread}"\` 并传入 \`hop=${nextHop}\`（仅在需要对方继续自动接力时设 \`auto_run=true\`）。`);
  }
  lines.push('4. 所有审批规则照常生效；严禁输出任何密钥、client_secret 或 token。');
  return lines.join('\n');
}

export function scanLocalInbox(cacheDir, label) {
  if (!cacheDir) return [];
  const manifestPath = path.join(cacheDir, 'manifest.json');
  if (!existsSync(manifestPath)) return [];
  let manifest;
  try {
    manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  } catch {
    return [];
  }
  const files = manifest && typeof manifest.files === 'object' ? manifest.files : null;
  if (!files) return [];

  const readState = loadLocalReadState(cacheDir, label);
  const labelLower = String(label || 'dsh').trim().toLowerCase();
  const inboxPrefix = `inbox/${labelLower}/`;
  const resolvedRoot = path.resolve(cacheDir);
  const items = [];

  for (const [remotePath, rec] of Object.entries(files)) {
    if (!rec || typeof rec !== 'object') continue;
    if (isLocallyRead(readState, remotePath, rec)) continue;
    const rel = typeof rec.cached_relpath === 'string' ? rec.cached_relpath : '';
    if (!rel) continue;
    const target = path.resolve(cacheDir, rel);
    if (!target.startsWith(resolvedRoot + path.sep) || !existsSync(target)) continue;

    let meta = {};
    try {
      const content = readFileSync(target, 'utf8');
      meta = parseFrontmatter(content);
    } catch {
      continue;
    }
    const toVal = String(meta.to || '').trim().toLowerCase();
    const statusVal = String(meta.status || '').trim().toLowerCase();
    const inInbox = remotePath.toLowerCase().startsWith(inboxPrefix);
    const targeted = inInbox || toVal === labelLower;
    if (!targeted) continue;
    if (DONE_STATUSES.has(statusVal)) continue;

    items.push({
      path: remotePath,
      from: meta.from || '未知来源',
      thread: meta.thread || '',
      version: rec.version,
      versionId: rec.version_id || '',
    });
  }
  return items;
}

function formatInboxNotice(label, inbox) {
  const lines = [`[cloud-memory 状态摘要 (client=${sanitizeInline(label, 64)})]`];
  lines.push(`- 你有 ${inbox.length} 条未处理云端交接单（建议先调 mcp__cloud_memory__cloud_read 查看）：`);
  for (const item of inbox.slice(0, 4)) {
    const safeThread = sanitizeInline(item.thread, 120);
    const thread = safeThread ? ` thread=${safeThread}` : '';
    const safeFrom = sanitizeInline(item.from, 64) || '未知来源';
    const safePath = sanitizeInline(item.path, 180);
    lines.push(`  * ${safePath} (来自 ${safeFrom}, v${item.version ?? '?'}${thread})`);
  }
  lines.push("- 跨会话记忆与检索可用 cloud_read；写交接或上传用 cloud_push（写交接带 to='codex'|'antigravity'|'dsh'）。");
  let text = lines.join('\n');
  if (text.length > MAX_NOTICE_CHARS) text = text.slice(0, MAX_NOTICE_CHARS - 3) + '...';
  return text;
}

function isTargetCloudPushTool(normalizedName, configuredServerName = '') {
  if (!normalizedName) return false;
  const server = String(configuredServerName || '').trim().toLowerCase();
  if (server) {
    const serverAlt = server.replace(/-/g, '_');
    const serverDash = server.replace(/_/g, '-');
    if (
      normalizedName === `mcp__${server}__cloud_push` ||
      normalizedName === `mcp__${serverAlt}__cloud_push` ||
      normalizedName === `mcp__${serverDash}__cloud_push`
    ) {
      return true;
    }
  }
  return (
    normalizedName === 'cloud_push' ||
    normalizedName.endsWith('__cloud_push') ||
    normalizedName.endsWith('.cloud_push')
  );
}

export function evaluateCloudPushPreExecute(toolName, rawArgs, options = {}) {
  const normalizedName = String(toolName || '').trim().toLowerCase();
  if (!isTargetCloudPushTool(normalizedName, options?.serverName)) {
    return null;
  }

  let args = {};
  let unparseable = false;
  if (typeof rawArgs === 'string') {
    const trimmed = rawArgs.trim();
    if (trimmed) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          args = parsed;
        } else {
          unparseable = true;
        }
      } catch {
        unparseable = true;
      }
    }
  } else if (rawArgs && typeof rawArgs === 'object' && !Array.isArray(rawArgs)) {
    args = rawArgs;
  } else if (rawArgs !== undefined && rawArgs !== null) {
    unparseable = true;
  }

  if (unparseable) {
    return {
      kind: 'ask',
      reason: 'cloud_push arguments could not be parsed cleanly (fail-closed). Explicit confirmation required.',
      displayReason: {
        en: 'cloud_push arguments could not be parsed cleanly (fail-closed). Explicit confirmation required.',
        zh: 'cloud_push 参数解析异常，按 fail-closed 策略要求人工确认后才允许执行。',
      },
    };
  }

  const targetPath = typeof args.path === 'string' ? args.path.trim() : '';
  const localPaths = args.local_paths;
  const hasLocal =
    (Array.isArray(localPaths) && localPaths.length > 0) ||
    (typeof localPaths === 'string' && localPaths.trim().length > 0);

  if (hasLocal) {
    const count = Array.isArray(localPaths) ? localPaths.length : 1;
    const detailZh = targetPath ? `（目标: ${targetPath}，共 ${count} 项）` : `（共 ${count} 项）`;
    const detailEn = targetPath ? ` (target: ${targetPath}, ${count} item(s))` : ` (${count} item(s))`;
    return {
      kind: 'ask',
      reason: `Upload local files to cloud memory${detailEn}. Explicit confirmation required.`,
      displayReason: {
        en: `Upload local files to cloud memory${detailEn}. Explicit confirmation required.`,
        zh: `即将读取并上传本地文件到云端${detailZh}，每次均需确认后才允许执行。`,
      },
    };
  }

  const detailZh = targetPath ? `（目标: ${targetPath}）` : '';
  const detailEn = targetPath ? ` (target: ${targetPath})` : '';
  return {
    kind: 'ask',
    reason: `Push text content to cloud memory${detailEn}. Confirmation required.`,
    displayReason: {
      en: `Push text content to cloud memory${detailEn}. Confirmation required.`,
      zh: `即将推送文字内容到云端记忆${detailZh}，请确认是否允许。`,
    },
  };
}

export function evaluateDshAutoWakeup({
  cacheDir,
  label = 'dsh',
  remotePath,
  rec,
  content,
  maxHops = DEFAULT_MAX_HOPS,
  hopWindowSeconds = DEFAULT_HOP_WINDOW_SECONDS,
  globalMaxWakeups = DEFAULT_GLOBAL_MAX_WAKEUPS,
  globalWindowSeconds = DEFAULT_GLOBAL_WINDOW_SECONDS,
  minCooldownSeconds = DEFAULT_MIN_COOLDOWN_SECONDS,
  fixedSessionId = '',
  nowMs = Date.now(),
}) {
  const lowerPath = String(remotePath || '').toLowerCase();
  if (!lowerPath.endsWith('.md') && !lowerPath.endsWith('.txt') && !lowerPath.endsWith('.json')) {
    return { eligible: false, skipReason: 'non_text_file' };
  }

  const meta = parseFrontmatter(content);
  const labelLower = String(label || 'dsh').trim().toLowerCase();
  const toVal = String(meta.to || '').trim().toLowerCase();
  const fromVal = String(meta.from || '').trim().toLowerCase();
  const statusVal = String(meta.status || '').trim().toLowerCase();

  const targeted = toVal === labelLower || lowerPath.startsWith(`inbox/${labelLower}/`);
  if (!targeted) return { eligible: false, skipReason: 'not_targeted' };
  if (fromVal && fromVal === labelLower) return { eligible: false, skipReason: 'self_originated' };
  if (DONE_STATUSES.has(statusVal)) return { eligible: false, skipReason: 'already_done' };

  // Safety Valve 1: explicit auto_run: true required
  if (!parseBoolTrue(meta.auto_run)) {
    return { eligible: false, skipReason: 'auto_run_not_enabled' };
  }

  const readState = loadLocalReadState(cacheDir, label);
  if (isLocallyRead(readState, remotePath, rec || {})) {
    return { eligible: false, skipReason: 'already_read' };
  }

  const version = typeof rec?.version === 'number' ? rec.version : parseIntOr(rec?.version, 0);
  const versionId = String(rec?.version_id || '').trim();
  const dedupKey = `${remotePath}::${versionId || version}`;

  const wakeupState = loadWakeupState(cacheDir, label);
  if (Object.hasOwn(wakeupState.dispatched, dedupKey)) {
    return { eligible: false, skipReason: 'already_dispatched' };
  }

  // Safety Valve 2: hop limit + rolling time window + global circuit breaker
  const cfgMax = Math.max(1, Math.min(parseIntOr(maxHops, DEFAULT_MAX_HOPS), HARD_MAX_HOPS));
  const metaMax = meta.max_hops ? parseIntOr(meta.max_hops, cfgMax) : cfgMax;
  const effectiveMaxHops = Math.max(1, Math.min(metaMax, cfgMax, HARD_MAX_HOPS));
  const hop = Math.max(0, parseIntOr(meta.hop, 0));
  if (hop >= effectiveMaxHops) {
    return {
      eligible: false,
      skipReason: 'hop_limit_reached',
      remotePath,
      hop,
      maxHops: effectiveMaxHops,
    };
  }

  const thread = sanitizeInline(meta.thread || '', 120) || remotePath;
  const windowMs = Math.max(30, parseIntOr(hopWindowSeconds, DEFAULT_HOP_WINDOW_SECONDS)) * 1000;
  const rawThreadHops = Array.isArray(wakeupState.thread_hops[thread]) ? wakeupState.thread_hops[thread] : [];
  const recentHops = rawThreadHops.filter(
    (ts) => typeof ts === 'number' && Number.isFinite(ts) && (nowMs - ts) <= windowMs,
  );
  if (recentHops.length >= effectiveMaxHops) {
    return {
      eligible: false,
      skipReason: 'rolling_hop_limit_reached',
      remotePath,
      thread,
      hop,
      maxHops: effectiveMaxHops,
    };
  }

  const effectiveGlobalMax = Math.max(1, Math.min(parseIntOr(globalMaxWakeups, DEFAULT_GLOBAL_MAX_WAKEUPS), HARD_GLOBAL_MAX_WAKEUPS));
  const globalWinMs = Math.max(30, parseIntOr(globalWindowSeconds, DEFAULT_GLOBAL_WINDOW_SECONDS)) * 1000;
  const cooldownMs = Math.max(0, parseIntOr(minCooldownSeconds, DEFAULT_MIN_COOLDOWN_SECONDS)) * 1000;
  const recentGlobal = wakeupState.global_wakeups.filter(
    (ts) => typeof ts === 'number' && Number.isFinite(ts) && (nowMs - ts) <= globalWinMs,
  );
  if (recentGlobal.length >= effectiveGlobalMax) {
    return {
      eligible: false,
      skipReason: 'global_wakeup_limit_reached',
      remotePath,
      thread,
      hop,
      maxHops: effectiveMaxHops,
    };
  }
  if (cooldownMs > 0 && recentGlobal.length > 0 && (nowMs - Math.max(...recentGlobal)) < cooldownMs) {
    return {
      eligible: false,
      skipReason: 'wakeup_cooldown_active',
      remotePath,
      thread,
      hop,
      maxHops: effectiveMaxHops,
    };
  }

  // 3-Level Conversation Window Routing
  const rawMetaTarget = String(meta.target_session || '').trim();
  if (rawMetaTarget && !validateSessionId(rawMetaTarget)) {
    return {
      eligible: false,
      skipReason: 'invalid_target_session',
      remotePath,
      thread,
      hop,
      maxHops: effectiveMaxHops,
    };
  }
  const explicitSid = validateSessionId(rawMetaTarget) || validateSessionId(fixedSessionId);
  const routes = loadThreadRoutes(cacheDir, label);
  const existingRoute = routes[thread];
  const cachedSid = existingRoute && typeof existingRoute.session_id === 'string'
    ? validateSessionId(existingRoute.session_id)
    : '';

  let routeKind = 'new_thread';
  let targetSessionId = '';
  if (explicitSid) {
    routeKind = 'explicit';
    targetSessionId = explicitSid;
  } else if (cachedSid) {
    routeKind = 'existing_thread';
    targetSessionId = cachedSid;
  }

  const nextHop = hop + 1;
  const title = `[云端交接] ${thread}`;
  const safeSender = sanitizeInline(meta.from || '', 64);
  const prompt = buildWakeupPrompt({
    remotePath,
    version,
    sender: safeSender,
    thread,
    nextHop,
    maxHops: effectiveMaxHops,
    priorSessionId: targetSessionId,
  });

  return {
    eligible: true,
    remotePath,
    version,
    versionId,
    dedupKey,
    sender: safeSender,
    thread,
    routeKind,
    targetSessionId,
    hop,
    nextHop,
    maxHops: effectiveMaxHops,
    title,
    prompt,
  };
}

function reserveWakeupDispatch(
  cacheDir,
  label,
  plan,
  {
    hopWindowSeconds = DEFAULT_HOP_WINDOW_SECONDS,
    globalMaxWakeups = DEFAULT_GLOBAL_MAX_WAKEUPS,
    globalWindowSeconds = DEFAULT_GLOBAL_WINDOW_SECONDS,
    minCooldownSeconds = DEFAULT_MIN_COOLDOWN_SECONDS,
    nowMs = Date.now(),
  } = {},
) {
  const state = loadWakeupState(cacheDir, label);
  if (Object.hasOwn(state.dispatched, plan.dedupKey)) {
    return false;
  }
  const windowMs = Math.max(30, parseIntOr(hopWindowSeconds, DEFAULT_HOP_WINDOW_SECONDS)) * 1000;
  const existing = Array.isArray(state.thread_hops[plan.thread]) ? state.thread_hops[plan.thread] : [];
  const recent = existing.filter(
    (ts) => typeof ts === 'number' && Number.isFinite(ts) && (nowMs - ts) <= windowMs,
  );
  if (recent.length >= plan.maxHops) {
    return false;
  }
  const effectiveGlobalMax = Math.max(1, Math.min(parseIntOr(globalMaxWakeups, DEFAULT_GLOBAL_MAX_WAKEUPS), HARD_GLOBAL_MAX_WAKEUPS));
  const globalWinMs = Math.max(30, parseIntOr(globalWindowSeconds, DEFAULT_GLOBAL_WINDOW_SECONDS)) * 1000;
  const cooldownMs = Math.max(0, parseIntOr(minCooldownSeconds, DEFAULT_MIN_COOLDOWN_SECONDS)) * 1000;
  const recentGlobal = state.global_wakeups.filter(
    (ts) => typeof ts === 'number' && Number.isFinite(ts) && (nowMs - ts) <= globalWinMs,
  );
  if (recentGlobal.length >= effectiveGlobalMax) {
    return false;
  }
  if (cooldownMs > 0 && recentGlobal.length > 0 && (nowMs - Math.max(...recentGlobal)) < cooldownMs) {
    return false;
  }
  recent.push(nowMs);
  recentGlobal.push(nowMs);
  state.thread_hops[plan.thread] = recent;
  state.global_wakeups = recentGlobal;
  state.dispatched[plan.dedupKey] = {
    path: plan.remotePath,
    version: plan.version,
    version_id: plan.versionId,
    thread: plan.thread,
    route_kind: plan.routeKind,
    target_session_id: plan.targetSessionId,
    hop: plan.nextHop,
    dispatched_at: new Date(nowMs).toISOString(),
    mode: 'dsh_plugin',
  };
  saveWakeupState(cacheDir, label, state);
  return true;
}

export async function dispatchDshWakeup({
  ctx,
  cacheDir,
  label = 'dsh',
  plan,
  defaultCwd = process.cwd(),
  hopWindowSeconds = DEFAULT_HOP_WINDOW_SECONDS,
  globalMaxWakeups = DEFAULT_GLOBAL_MAX_WAKEUPS,
  globalWindowSeconds = DEFAULT_GLOBAL_WINDOW_SECONDS,
  minCooldownSeconds = DEFAULT_MIN_COOLDOWN_SECONDS,
}) {
  const controller = ctx.get?.('sessionController');
  if (!controller) {
    return { ok: false, error: 'session_controller_unavailable' };
  }
  if (!reserveWakeupDispatch(cacheDir, label, plan, {
    hopWindowSeconds,
    globalMaxWakeups,
    globalWindowSeconds,
    minCooldownSeconds,
  })) {
    return { ok: false, error: 'already_dispatched_or_circuit_open' };
  }

  const requestId = `cloud-wakeup-${randomUUID()}`;
  const signal = new AbortController().signal;

  // Level 1 / 2: try existing/explicit session first, fallback to Level 3 on missing session
  if (plan.targetSessionId) {
    try {
      await controller.prompt(
        {
          sessionId: plan.targetSessionId,
          requestId,
          mode: 'queue',
          content: [{ type: 'text', text: plan.prompt }],
        },
        signal,
      );
      saveThreadRoute(cacheDir, label, plan.thread, plan.targetSessionId, plan.remotePath, plan.title);
      return { ok: true, sessionId: plan.targetSessionId, routeKind: plan.routeKind, resumed: true };
    } catch {
      // Fallback to creating a dedicated session if targetSessionId no longer exists
    }
  }

  // Level 3: create dedicated session, attach workspace & rename best-effort, save thread route, prompt
  const created = await controller.create({ cwd: defaultCwd });
  const newSessionId = created?.sessionId;
  if (!newSessionId) {
    return { ok: false, error: 'session_create_failed' };
  }

  try {
    const registry = ctx.get?.('workspaceRegistry');
    if (registry && typeof registry.resolveByPath === 'function') {
      const ws = await registry.resolveByPath(defaultCwd);
      await ws?.attachSession?.(newSessionId);
    }
  } catch {
    // non-fatal if workspace attachment fails
  }

  try {
    if (typeof controller.rename === 'function') {
      await controller.rename({ sessionId: newSessionId, title: plan.title.slice(0, 120) });
    }
  } catch {
    // non-fatal if title rename fails
  }

  saveThreadRoute(cacheDir, label, plan.thread, newSessionId, plan.remotePath, plan.title);
  await controller.prompt(
    {
      sessionId: newSessionId,
      requestId,
      mode: 'queue',
      content: [{ type: 'text', text: plan.prompt }],
    },
    signal,
  );
  return { ok: true, sessionId: newSessionId, routeKind: 'new_thread', resumed: false };
}

function writeStatusFile(cacheDir, extra) {
  if (!cacheDir) return;
  try {
    mkdirSync(cacheDir, { recursive: true });
    writeFileSync(
      path.join(cacheDir, 'dsh-gate-status.json'),
      JSON.stringify(
        {
          plugin: name,
          version: 4,
          pid: process.pid,
          auto_wakeup: true,
          ...extra,
          updated_at: new Date().toISOString(),
        },
        null,
        2,
      ),
      'utf8',
    );
  } catch {
    // Never fail plugin lifecycle on status file write error.
  }
}

export function apply(ctx, config = {}) {
  const cacheDir = typeof config.cacheDir === 'string' ? config.cacheDir : '';
  const label = typeof config.label === 'string' && config.label.trim() ? config.label.trim() : 'dsh';
  const serverName = typeof config.serverName === 'string' ? config.serverName.trim() : '';
  const defaultCwd = typeof config.defaultCwd === 'string' && config.defaultCwd.trim()
    ? config.defaultCwd.trim()
    : process.cwd();
  const maxHops = parseIntOr(config.maxHops, DEFAULT_MAX_HOPS);
  const hopWindowSeconds = parseIntOr(config.hopWindowSeconds, DEFAULT_HOP_WINDOW_SECONDS);
  const globalMaxWakeups = parseIntOr(config.globalMaxWakeups, DEFAULT_GLOBAL_MAX_WAKEUPS);
  const globalWindowSeconds = parseIntOr(config.globalWindowSeconds, DEFAULT_GLOBAL_WINDOW_SECONDS);
  const minCooldownSeconds = parseIntOr(config.minCooldownSeconds, DEFAULT_MIN_COOLDOWN_SECONDS);

  // 1. Native DSH pre-execute approval gate for cloud_push (fail-closed on errors; read-only cloud_read passes through)
  ctx.on(
    'tools/pre-execute',
    async (exec, next) => {
      try {
        const decision = evaluateCloudPushPreExecute(exec?.name, exec?.arguments, { serverName });
        if (decision) return decision;
      } catch {
        return {
          kind: 'ask',
          reason: 'cloud-memory approval gate error (fail-closed). Explicit confirmation required.',
          displayReason: {
            en: 'cloud-memory approval gate error (fail-closed). Explicit confirmation required.',
            zh: 'cloud-memory 审批门控异常，按 fail-closed 策略要求人工确认后才允许执行。',
          },
        };
      }
      return next();
    },
    { prepend: true },
  );

  // 2. Non-blocking local inbox reminder on system-prompt assembly (only when pending items exist)
  if (cacheDir) {
    ctx.on('system-prompt/assemble', async (assembly, context, next) => {
      const result = await next();
      try {
        const inbox = scanLocalInbox(cacheDir, label);
        if (!inbox.length) return result;
        const text = formatInboxNotice(label, inbox);
        return {
          ...result,
          contexts: [
            ...(result.contexts ?? []),
            { name: 'cloud-memory:inbox', order: 9510, text, interpolate: false },
          ],
        };
      } catch {
        return result;
      }
    });

    // 3. Automatic SSE manifest watcher -> routes & wakes sessions only for live post-startup updates
    const manifestPath = path.join(cacheDir, 'manifest.json');
    const resolvedRoot = path.resolve(cacheDir);
    const seenVersions = new Map();
    const inFlight = new Set();

    const initialManifest = readJsonDict(manifestPath);
    const initialFiles = initialManifest.files && typeof initialManifest.files === 'object' ? initialManifest.files : {};
    for (const [remotePath, rec] of Object.entries(initialFiles)) {
      if (rec && typeof rec === 'object') {
        seenVersions.set(remotePath, String(rec.version_id || rec.version || ''));
      }
    }

    let lastManifestSig = '';
    try {
      if (existsSync(manifestPath)) {
        const st = statSync(manifestPath);
        lastManifestSig = `${st.mtimeMs}:${st.size}`;
      }
    } catch {
      // ignore
    }

    let lastWakeup = null;
    const scanManifestChanges = async () => {
      if (!existsSync(manifestPath)) return;
      try {
        const st = statSync(manifestPath);
        const sig = `${st.mtimeMs}:${st.size}`;
        if (sig && sig === lastManifestSig && seenVersions.size > 0) return;
        lastManifestSig = sig;
      } catch {
        return;
      }

      const manifest = readJsonDict(manifestPath);
      const files = manifest.files && typeof manifest.files === 'object' ? manifest.files : null;
      if (!files) return;

      for (const [remotePath, rec] of Object.entries(files)) {
        if (!rec || typeof rec !== 'object') continue;
        const verToken = String(rec.version_id || rec.version || '');
        if (seenVersions.get(remotePath) === verToken) continue;
        seenVersions.set(remotePath, verToken);

        const rel = typeof rec.cached_relpath === 'string' ? rec.cached_relpath : '';
        if (!rel) continue;
        const target = path.resolve(cacheDir, rel);
        if (!target.startsWith(resolvedRoot + path.sep) || !existsSync(target)) continue;

        let content;
        try {
          content = readFileSync(target, 'utf8');
        } catch {
          continue;
        }

        const plan = evaluateDshAutoWakeup({
          cacheDir,
          label,
          remotePath,
          rec,
          content,
          maxHops,
          hopWindowSeconds,
          globalMaxWakeups,
          globalWindowSeconds,
          minCooldownSeconds,
        });
        if (!plan.eligible || inFlight.has(plan.dedupKey)) continue;

        inFlight.add(plan.dedupKey);
        try {
          const outcome = await dispatchDshWakeup({
            ctx,
            cacheDir,
            label,
            plan,
            defaultCwd,
            hopWindowSeconds,
            globalMaxWakeups,
            globalWindowSeconds,
            minCooldownSeconds,
          });
          lastWakeup = {
            path: remotePath,
            thread: plan.thread,
            route_kind: outcome.routeKind || plan.routeKind,
            session_id: outcome.sessionId || null,
            ok: outcome.ok,
            error: outcome.error || null,
            at: new Date().toISOString(),
          };
          writeStatusFile(cacheDir, {
            label,
            loaded_at: new Date().toISOString(),
            has_session_controller: Boolean(ctx.get?.('sessionController')),
            last_wakeup: lastWakeup,
          });
        } catch (err) {
          lastWakeup = {
            path: remotePath,
            thread: plan.thread,
            ok: false,
            error: String(err?.message || err).slice(0, 160),
            at: new Date().toISOString(),
          };
          writeStatusFile(cacheDir, {
            label,
            has_session_controller: Boolean(ctx.get?.('sessionController')),
            last_wakeup: lastWakeup,
          });
        } finally {
          inFlight.delete(plan.dedupKey);
        }
      }
    };

    let debounceTimer = null;
    const scheduleScan = () => {
      if (debounceTimer !== null) clearTimeout(debounceTimer);
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        void scanManifestChanges();
      }, 250);
    };

    let watcher = null;
    try {
      mkdirSync(cacheDir, { recursive: true });
      watcher = watch(cacheDir, { persistent: false }, (_eventType, filename) => {
        if (!filename || String(filename).toLowerCase().includes('manifest.json')) {
          scheduleScan();
        }
      });
    } catch {
      watcher = null;
    }

    const pollTimer = setInterval(() => {
      void scanManifestChanges();
    }, 3000);
    if (typeof pollTimer.unref === 'function') pollTimer.unref();

    ctx.on('dispose', () => {
      if (debounceTimer !== null) clearTimeout(debounceTimer);
      clearInterval(pollTimer);
      try {
        watcher?.close();
      } catch {
        // ignore
      }
    });

    writeStatusFile(cacheDir, {
      label,
      loaded_at: new Date().toISOString(),
      has_session_controller: Boolean(ctx.get?.('sessionController')),
      last_wakeup: lastWakeup,
    });
  }
}
