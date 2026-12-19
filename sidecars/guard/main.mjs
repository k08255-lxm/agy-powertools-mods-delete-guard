import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { appendAuditEvent, clearAuditLog, readAuditSummary } from '../../lib/audit.mjs';
import { ALLOWED_EFFORTS, PRESET_MODELS, readConfig, updateConfig } from '../../lib/config.mjs';
import { inspectToolPayload } from '../../lib/detector.mjs';
import { NativeGuardianClient, checkGuardianAuth } from '../../lib/guardian.mjs';
import { PLUGIN_ID, PLUGIN_VERSION, resolvePaths } from '../../lib/paths.mjs';
import { RELEASE_PAGE_PREFIX, createUpdater, readLocalBinaryProvenance } from '../../lib/updater.mjs';

function findPreloadJs(env = process.env) {
  const candidates = [
    env.ANTIGRAVITY_APP_DATA_DIR && join(env.ANTIGRAVITY_APP_DATA_DIR, 'lib', 'node_modules', 'sidecar_sdk', 'preload.js'),
    join(homedir(), '.gemini', 'antigravity', 'lib', 'node_modules', 'sidecar_sdk', 'preload.js'),
  ].filter(Boolean);
  for (const p of candidates) {
    if (existsSync(p)) {
      try { return readFileSync(p, 'utf8'); } catch {}
    }
  }
  return '';
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function readJsonBody(req, maxBytes = 256 * 1024) {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        rejectPromise(new Error('请求体过大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8').trim();
      if (!text) {
        resolvePromise({});
        return;
      }
      try {
        resolvePromise(JSON.parse(text));
      } catch {
        rejectPromise(new Error('JSON 格式无效'));
      }
    });
    req.on('error', rejectPromise);
  });
}

function sendJson(res, status, data) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(JSON.stringify(data));
}

export function renderWebUiHtml() {
  const presetsJson = JSON.stringify(PRESET_MODELS).replaceAll('<', '\\u003c');
  const effortsJson = JSON.stringify(ALLOWED_EFFORTS).replaceAll('<', '\\u003c');
  const versionJson = JSON.stringify(PLUGIN_VERSION).replaceAll('<', '\\u003c');

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Delete Guard</title>
  <script src="/preload.js"></script>
  <style>
    :root {
      color-scheme: light dark;
    }
    * { box-sizing: border-box; }
    [hidden] { display: none !important; }
    body {
      margin: 0;
      padding: 14px;
      background: var(--background, #fafafa);
      color: var(--foreground, #1f2328);
      font: 13px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .stack { display: flex; flex-direction: column; gap: 12px; max-width: 680px; margin: 0 auto; }
    .card {
      border: 1px solid var(--border, rgba(127, 127, 127, 0.22));
      background: var(--card, rgba(127, 127, 127, 0.05));
      border-radius: var(--radius, 12px);
      padding: 14px;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .row { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    .title-group { display: flex; align-items: center; gap: 8px; }
    h1 { margin: 0; font-size: 15px; font-weight: 600; }
    h2 { margin: 0; font-size: 13px; font-weight: 600; }
    .muted { font-size: 12px; color: var(--muted-foreground, #667085); }
    .pill {
      display: inline-flex; align-items: center; gap: 6px;
      font-size: 11px; font-weight: 500;
      padding: 3px 8px; border-radius: 999px;
      border: 1px solid var(--border, rgba(127, 127, 127, 0.22));
      background: var(--background, transparent);
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--warning, #f59e0b); flex-shrink: 0; }
    .dot[data-ok="true"] { background: var(--success, #16a34a); }
    .dot[data-err="true"] { background: var(--error, #dc2626); }
    .stats {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 8px;
    }
    .stat {
      border: 1px solid var(--border, rgba(127, 127, 127, 0.18));
      border-radius: 8px;
      padding: 8px 10px;
      display: flex; flex-direction: column; gap: 2px;
    }
    .stat-num { font-size: 17px; font-weight: 650; font-variant-numeric: tabular-nums; }
    .stat-label { font-size: 11px; color: var(--muted-foreground, #667085); }
    .toggle-item {
      display: flex; align-items: flex-start; justify-content: space-between; gap: 12px;
      padding: 8px 0;
      border-top: 1px solid var(--border, rgba(127, 127, 127, 0.15));
    }
    .toggle-item:first-of-type { border-top: none; padding-top: 2px; }
    .toggle-copy { display: flex; flex-direction: column; gap: 2px; }
    .toggle-title { font-size: 13px; font-weight: 550; }
    .switch {
      position: relative; width: 38px; height: 22px; flex-shrink: 0; margin-top: 2px;
    }
    .switch input { opacity: 0; width: 0; height: 0; position: absolute; }
    .slider {
      position: absolute; inset: 0; border-radius: 999px; cursor: pointer;
      background: rgba(127, 127, 127, 0.35); transition: background 0.16s ease;
    }
    .slider::before {
      content: ""; position: absolute; width: 16px; height: 16px; left: 3px; top: 3px;
      border-radius: 50%; background: #fff; transition: transform 0.16s ease;
    }
    .switch input:checked + .slider { background: var(--primary, #2563eb); }
    .switch input:checked + .slider::before { transform: translateX(16px); }
    .switch input:disabled + .slider { opacity: 0.5; cursor: wait; }
    .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    label.field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; }
    select, input[type="text"], input[type="number"] {
      width: 100%; padding: 6px 8px; border-radius: 7px; font: inherit;
      border: 1px solid var(--border, rgba(127, 127, 127, 0.28));
      background: var(--background, transparent);
      color: var(--foreground, inherit);
    }
    button {
      appearance: none; cursor: pointer; font: inherit; font-size: 12px; font-weight: 500;
      padding: 6px 11px; border-radius: 7px;
      border: 1px solid var(--border, rgba(127, 127, 127, 0.28));
      background: var(--primary, #2563eb); color: var(--primary-foreground, #fff);
    }
    button.secondary {
      background: transparent; color: var(--foreground, inherit);
    }
    button:disabled { opacity: 0.55; cursor: not-allowed; }
    .feedback { font-size: 12px; padding: 6px 8px; border-radius: 6px; background: rgba(127, 127, 127, 0.1); }
    .log-list { display: flex; flex-direction: column; gap: 8px; }
    .log-entry {
      border: 1px solid var(--border, rgba(127, 127, 127, 0.18));
      border-radius: 8px; padding: 8px 10px;
      display: flex; flex-direction: column; gap: 4px;
    }
    .log-cmd {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px; word-break: break-all;
      padding: 4px 6px; border-radius: 5px;
      background: rgba(127, 127, 127, 0.08);
    }
    .tag {
      display: inline-block; font-size: 11px; font-weight: 600;
      padding: 1px 6px; border-radius: 5px;
    }
    .tag-deny { background: rgba(220, 38, 38, 0.16); color: var(--error, #dc2626); }
    .tag-ask { background: rgba(245, 158, 11, 0.18); color: var(--warning, #d97706); }
    .tag-allow { background: rgba(22, 163, 74, 0.16); color: var(--success, #16a34a); }
    a.link-btn {
      display: inline-block; font-size: 12px; color: var(--primary, #2563eb);
      text-decoration: none;
    }
    a.link-btn:hover { text-decoration: underline; }
    .kv-box {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px; line-height: 1.55; word-break: break-all;
      padding: 8px; border-radius: 7px;
      border: 1px solid var(--border, rgba(127, 127, 127, 0.18));
      background: rgba(127, 127, 127, 0.06);
      white-space: pre-wrap;
    }
    .update-notes {
      margin: 0; font-size: 12px; line-height: 1.5; white-space: pre-wrap;
      padding: 8px; border-radius: 7px; max-height: 160px; overflow: auto;
      border: 1px solid var(--border, rgba(127, 127, 127, 0.18));
      background: rgba(127, 127, 127, 0.05);
    }
  </style>
</head>
<body>
  <div class="stack">
    <section class="card">
      <div class="row">
        <div class="title-group">
          <h1>Delete Guard</h1>
          <span class="pill" id="version-pill">v1.0.5</span>
        </div>
        <div class="row">
          <span class="pill">
            <span class="dot" id="auth-dot"></span>
            <span id="auth-text">正在检测 Codex 凭证…</span>
          </span>
          <button type="button" class="secondary" id="check-auth-btn">刷新认证</button>
        </div>
      </div>
      <div class="muted">
        Turbo 模式专用双层删除防护：非删除命令零耗时直通，不覆盖 Antigravity 原生 ask / deny 规则。
      </div>
      <div class="stats">
        <div class="stat"><span class="stat-num" id="stat-fuse">0</span><span class="stat-label">今日硬熔断</span></div>
        <div class="stat"><span class="stat-num" id="stat-allow">0</span><span class="stat-label">审查放行</span></div>
        <div class="stat"><span class="stat-num" id="stat-ask">0</span><span class="stat-label">拒绝转人工</span></div>
        <div class="stat"><span class="stat-num" id="stat-unattended">0</span><span class="stat-label">无人值守拒绝</span></div>
      </div>
    </section>

    <section class="card">
      <h2>防护开关</h2>
      <div class="toggle-item">
        <div class="toggle-copy">
          <span class="toggle-title">高危递归删除硬熔断（Layer 1）</span>
          <span class="muted">本地 &lt;15ms 零 Token 直接拦截 cmd /c rd|del /s、动态变量递归删除、盘符/共享根目录或 ~ 递归删除。</span>
        </div>
        <label class="switch">
          <input type="checkbox" id="toggle-fuse" />
          <span class="slider"></span>
        </label>
      </div>
      <div class="toggle-item">
        <div class="toggle-copy">
          <span class="toggle-title">涉及删除一律交审查模型（Layer 2）</span>
          <span class="muted">覆盖硬熔断之外的所有删除命令（Remove-Item / rm / del / git clean -f / git rm / robocopy /mir / Python &amp; Node 删除等），模型放行后沿用原生规则，模型拒绝默认弹出人工确认。</span>
        </div>
        <label class="switch">
          <input type="checkbox" id="toggle-review" />
          <span class="slider"></span>
        </label>
      </div>
      <div class="toggle-item">
        <div class="toggle-copy">
          <span class="toggle-title">无人值守模式（拒绝不弹人工）</span>
          <span class="muted">开启后，若审查模型拒绝或暂不可用，直接拒绝命令不再弹出人工确认框，并提示代理跳过受阻操作。</span>
        </div>
        <label class="switch">
          <input type="checkbox" id="toggle-unattended" />
          <span class="slider"></span>
        </label>
      </div>
      <div class="feedback" id="toggle-feedback" hidden></div>
    </section>

    <section class="card">
      <h2>审查模型设置（复用 ~/.codex 登录）</h2>
      <div class="grid-2">
        <label class="field">
          <span>审查模型</span>
          <select id="model-select"></select>
        </label>
        <label class="field">
          <span>推理力度 (Effort)</span>
          <select id="effort-select"></select>
        </label>
      </div>
      <div class="grid-2">
        <label class="field">
          <span>自定义模型 ID（可选，优先于下拉框）</span>
          <input type="text" id="custom-model" placeholder="例如 codex-auto-review" />
        </label>
        <label class="field">
          <span>审查超时（秒，10–90）</span>
          <input type="number" id="timeout-input" min="10" max="90" value="60" />
        </label>
      </div>
      <div class="row">
        <span class="muted" id="reviewer-state">审查进程：待命</span>
        <button type="button" id="save-model-btn">保存模型配置</button>
      </div>
      <div class="feedback" id="model-feedback" hidden></div>
    </section>

    <section class="card">
      <h2>规则试测（仅本地静态检测，不执行命令）</h2>
      <div class="row">
        <input type="text" id="test-input" placeholder="输入命令试测，如: Remove-Item $dir -Recurse 或 git clean -fd" style="flex:1" />
        <button type="button" class="secondary" id="test-btn">检测</button>
      </div>
      <div class="feedback" id="test-result" hidden></div>
    </section>

    <section class="card">
      <div class="row">
        <h2>更新与附件溯源</h2>
        <div class="row">
          <button type="button" class="secondary" id="check-update-btn">检查更新</button>
          <button type="button" id="install-update-btn" hidden>校验并安装</button>
        </div>
      </div>
      <div class="muted">平时零联网；仅点击「检查更新」时访问 api.github.com，点击安装后从固定本仓库 Release 下载并强制校验 SHA256SUMS.txt 与 API digest（不执行远程脚本，二进制哈希未变自动复用本地文件）。</div>
      <div class="feedback" id="update-feedback" hidden></div>
      <div class="kv-box" id="update-provenance" hidden></div>
      <div class="row" id="update-links" hidden>
        <a class="link-btn" id="update-release-link" target="_blank" rel="noopener noreferrer" hidden>查看 Release 页面</a>
        <a class="link-btn" id="update-sums-link" target="_blank" rel="noopener noreferrer" hidden>查看 SHA256SUMS.txt</a>
      </div>
      <pre class="update-notes" id="update-notes" hidden></pre>
      <div class="kv-box" id="binary-provenance">正在读取内置审查引擎溯源信息…</div>
    </section>

    <section class="card">
      <div class="row">
        <h2>最近拦截与审查记录</h2>
        <div class="row">
          <button type="button" class="secondary" id="refresh-btn">刷新</button>
          <button type="button" class="secondary" id="clear-btn">清空</button>
        </div>
      </div>
      <div class="log-list" id="log-list"></div>
    </section>
  </div>

  <script>
    (() => {
      const PRESETS = ${presetsJson};
      const EFFORTS = ${effortsJson};
      const VERSION = ${versionJson};
      const injectedConfig = (typeof window.__ANTIGRAVITY_SIDECAR_CONFIG__ === 'object' && window.__ANTIGRAVITY_SIDECAR_CONFIG__ !== null)
        ? window.__ANTIGRAVITY_SIDECAR_CONFIG__
        : null;
      const rawSearch = (typeof window.__ANTIGRAVITY_SIDECAR_SEARCH__ === 'string' && window.__ANTIGRAVITY_SIDECAR_SEARCH__)
        ? window.__ANTIGRAVITY_SIDECAR_SEARCH__
        : (location.search || '');
      const normalizedSearch = rawSearch && !rawSearch.startsWith('?') ? '?' + rawSearch : rawSearch;
      const token = (injectedConfig && typeof injectedConfig.token === 'string' ? injectedConfig.token : '')
        || new URLSearchParams(normalizedSearch).get('token')
        || '';

      const el = (id) => document.getElementById(id);
      const versionPill = el('version-pill');
      const authDot = el('auth-dot');
      const authText = el('auth-text');
      const checkAuthBtn = el('check-auth-btn');
      const statFuse = el('stat-fuse');
      const statAllow = el('stat-allow');
      const statAsk = el('stat-ask');
      const statUnattended = el('stat-unattended');
      const toggleFuse = el('toggle-fuse');
      const toggleReview = el('toggle-review');
      const toggleUnattended = el('toggle-unattended');
      const toggleFeedback = el('toggle-feedback');
      const modelSelect = el('model-select');
      const effortSelect = el('effort-select');
      const customModel = el('custom-model');
      const timeoutInput = el('timeout-input');
      const reviewerState = el('reviewer-state');
      const saveModelBtn = el('save-model-btn');
      const modelFeedback = el('model-feedback');
      const testInput = el('test-input');
      const testBtn = el('test-btn');
      const testResult = el('test-result');
      const refreshBtn = el('refresh-btn');
      const clearBtn = el('clear-btn');
      const logList = el('log-list');
      const checkUpdateBtn = el('check-update-btn');
      const installUpdateBtn = el('install-update-btn');
      const updateFeedback = el('update-feedback');
      const updateProvenance = el('update-provenance');
      const updateLinks = el('update-links');
      const updateReleaseLink = el('update-release-link');
      const updateSumsLink = el('update-sums-link');
      const updateNotes = el('update-notes');
      const binaryProvenance = el('binary-provenance');
      const RELEASE_PREFIX = ${JSON.stringify(RELEASE_PAGE_PREFIX).replaceAll('<', '\\u003c')};
      let pendingUpdate = null;
      let updatePollTimer = null;

      versionPill.textContent = 'v' + VERSION;

      for (const preset of PRESETS) {
        const opt = document.createElement('option');
        opt.value = preset.id;
        opt.textContent = preset.label;
        modelSelect.appendChild(opt);
      }
      for (const ef of EFFORTS) {
        const opt = document.createElement('option');
        opt.value = ef;
        opt.textContent = ef;
        effortSelect.appendChild(opt);
      }

      function apiUrl(path) {
        return path + (token ? '?token=' + encodeURIComponent(token) : '');
      }
      function apiHeaders(isJson) {
        const h = {};
        if (isJson) h['Content-Type'] = 'application/json';
        if (token) h['x-sidecar-token'] = token;
        return h;
      }
      function sidecarFetch(path, options) {
        const opts = options || {};
        if (window.sidecar && typeof window.sidecar.fetch === 'function') {
          return window.sidecar.fetch(path, opts);
        }
        const isJson = Boolean(opts.body);
        return fetch(apiUrl(path), { ...opts, headers: { ...apiHeaders(isJson), ...(opts.headers || {}) } });
      }

      function showNotice(box, text) {
        box.textContent = text;
        box.hidden = !text;
      }

      function renderAuth(auth) {
        authDot.removeAttribute('data-ok');
        authDot.removeAttribute('data-err');
        if (!auth) {
          authText.textContent = 'Codex 凭证未检测';
          return;
        }
        if (auth.ok) {
          authDot.setAttribute('data-ok', 'true');
          authText.textContent = 'Codex 凭证就绪';
        } else {
          authDot.setAttribute('data-err', 'true');
          authText.textContent = 'Codex 未登录 (' + (auth.status || 'error') + ')';
        }
      }

      function renderLogs(items) {
        while (logList.firstChild) logList.removeChild(logList.firstChild);
        if (!Array.isArray(items) || items.length === 0) {
          const empty = document.createElement('div');
          empty.className = 'muted';
          empty.textContent = '暂无删除拦截或审查记录。';
          logList.appendChild(empty);
          return;
        }
        for (const item of items) {
          const card = document.createElement('div');
          card.className = 'log-entry';

          const top = document.createElement('div');
          top.className = 'row';

          const badge = document.createElement('span');
          const d = item.decision || 'allow';
          badge.className = 'tag ' + (d === 'deny' ? 'tag-deny' : d === 'force_ask' ? 'tag-ask' : 'tag-allow');
          const labelMap = {
            fuse_denied: '硬熔断拒绝',
            model_allowed: '模型放行',
            model_denied_ask: '模型拒绝 -> 人工确认',
            model_denied_unattended: '模型拒绝 -> 无人值守拒绝',
            review_error_ask: '审查异常 -> 人工确认',
            review_error_unattended: '审查异常 -> 无人值守拒绝',
          };
          badge.textContent = labelMap[item.kind] || d;

          const meta = document.createElement('span');
          meta.className = 'muted';
          const when = item.at ? new Date(item.at).toLocaleTimeString() : '';
          const ms = typeof item.elapsedMs === 'number' ? ' · ' + item.elapsedMs + 'ms' : '';
          meta.textContent = (item.tool || '') + (item.rule ? ' · ' + item.rule : '') + (when ? ' · ' + when : '') + ms;

          top.appendChild(badge);
          top.appendChild(meta);
          card.appendChild(top);

          if (item.command) {
            const cmd = document.createElement('div');
            cmd.className = 'log-cmd';
            cmd.textContent = item.command;
            card.appendChild(cmd);
          }

          if (item.reason) {
            const reason = document.createElement('div');
            reason.className = 'muted';
            reason.textContent = item.reason;
            card.appendChild(reason);
          }
          logList.appendChild(card);
        }
      }

      let modelFormDirty = false;
      customModel.addEventListener('input', () => { modelFormDirty = true; });
      modelSelect.addEventListener('change', () => { customModel.value = ''; modelFormDirty = true; });
      effortSelect.addEventListener('change', () => { modelFormDirty = true; });
      timeoutInput.addEventListener('input', () => { modelFormDirty = true; });

      function applyStatus(data) {
        if (!data || !data.config) return;
        const cfg = data.config;
        toggleFuse.checked = Boolean(cfg.enableDestructiveFuse);
        toggleReview.checked = Boolean(cfg.reviewOnAnyDelete);
        toggleUnattended.checked = Boolean(cfg.unattendedMode);

        if (!modelFormDirty) {
          const isPreset = PRESETS.some((p) => p.id === cfg.model);
          if (isPreset) {
            modelSelect.value = cfg.model;
            customModel.value = '';
          } else {
            customModel.value = cfg.model || '';
          }
          effortSelect.value = cfg.effort || 'low';
          timeoutInput.value = String(cfg.reviewTimeoutSeconds || 60);
        }

        const stats = data.stats || {};
        statFuse.textContent = String(stats.fuseBlocked || 0);
        statAllow.textContent = String(stats.modelAllowed || 0);
        statAsk.textContent = String(stats.modelEscalated || 0);
        statUnattended.textContent = String(stats.unattendedDenied || 0);

        reviewerState.textContent = '审查进程：' + (data.guardianRunning ? '热启动待命中' : '按需启动');
        renderAuth(data.auth);
        renderLogs(data.recent || []);
        if (data.binaryProvenance) {
          const bp = data.binaryProvenance;
          binaryProvenance.textContent = [
            '当前审查引擎溯源（native/ag-guardian-host.exe）',
            '上游仓库：' + bp.upstreamRepo + ' (' + bp.upstreamRelease + ')',
            '底层源码：' + bp.codexRepository + ' @ ' + bp.upstreamCommit,
            '协议/目标：' + bp.protocol + ' / ' + bp.target + (bp.builtAt ? ' · 构建于 ' + bp.builtAt : ''),
            'SHA-256：' + bp.binarySha256 + (bp.binaryPresent ? '（本地文件存在）' : '（本地缺失）'),
          ].join('\\n');
        }
      }

      let authRetryScheduled = false;
      async function fetchStatus() {
        try {
          const res = await sidecarFetch('/api/status', { method: 'GET' });
          if (!res.ok) {
            authDot.removeAttribute('data-ok');
            authDot.setAttribute('data-err', 'true');
            authText.textContent = '侧栏接口错误 (' + res.status + ')';
            return;
          }
          const data = await res.json();
          applyStatus(data);
          if (!data.auth && !authRetryScheduled) {
            authRetryScheduled = true;
            setTimeout(() => { authRetryScheduled = false; void fetchStatus(); }, 800);
          }
        } catch (err) {
          authDot.removeAttribute('data-ok');
          authDot.setAttribute('data-err', 'true');
          authText.textContent = '侧栏连接失败';
        }
      }

      async function patchConfig(patch, feedbackEl, okMsg) {
        try {
          const res = await sidecarFetch('/api/config', {
            method: 'POST',
            body: JSON.stringify(patch),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || '保存失败');
          showNotice(feedbackEl, okMsg);
          await fetchStatus();
        } catch (err) {
          showNotice(feedbackEl, '保存失败：' + (err.message || err));
          await fetchStatus();
        }
      }

      toggleFuse.addEventListener('change', () => {
        void patchConfig({ enableDestructiveFuse: toggleFuse.checked }, toggleFeedback, '已更新：高危递归删除硬熔断');
      });
      toggleReview.addEventListener('change', () => {
        void patchConfig({ reviewOnAnyDelete: toggleReview.checked }, toggleFeedback, '已更新：涉及删除交审查模型');
      });
      toggleUnattended.addEventListener('change', () => {
        void patchConfig({ unattendedMode: toggleUnattended.checked }, toggleFeedback, '已更新：无人值守模式');
      });

      saveModelBtn.addEventListener('click', async () => {
        saveModelBtn.disabled = true;
        try {
          const chosenModel = customModel.value.trim() || modelSelect.value;
          const timeoutVal = Number(timeoutInput.value);
          modelFormDirty = false;
          await patchConfig(
            { model: chosenModel, effort: effortSelect.value, reviewTimeoutSeconds: timeoutVal },
            modelFeedback,
            '模型配置已保存并生效。',
          );
        } finally {
          saveModelBtn.disabled = false;
        }
      });

      checkAuthBtn.addEventListener('click', async () => {
        checkAuthBtn.disabled = true;
        try {
          const res = await sidecarFetch('/api/check-auth', { method: 'POST', body: '{}' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            authDot.removeAttribute('data-ok');
            authDot.setAttribute('data-err', 'true');
            authText.textContent = '认证检测失败 (' + res.status + ')';
            return;
          }
          if (data.auth) renderAuth(data.auth);
        } finally {
          checkAuthBtn.disabled = false;
        }
      });

      testBtn.addEventListener('click', async () => {
        const command = testInput.value.trim();
        if (!command) {
          showNotice(testResult, '请输入要测试的命令。');
          return;
        }
        try {
          const res = await sidecarFetch('/api/test', {
            method: 'POST',
            body: JSON.stringify({ command }),
          });
          const data = await res.json();
          if (!res.ok) throw new Error(data.error || '检测失败');
          const r = data.result || {};
          if (r.action === 'fuse_deny') {
            showNotice(testResult, '【Layer 1 硬熔断拦截】规则：' + r.code + ' — ' + r.reason);
          } else if (r.action === 'review_delete') {
            showNotice(testResult, '【Layer 2 触发模型审查】规则：' + r.code + '（' + r.detail + '）— 将交给 Codex 审查模型判断。');
          } else {
            showNotice(testResult, '【快速直通】未检测到删除操作，零延迟放行（遵循 Antigravity 原生规则）。');
          }
        } catch (err) {
          showNotice(testResult, '检测失败：' + (err.message || err));
        }
      });

      function isSafeRepoUrl(u) {
        return typeof u === 'string' && u.startsWith(RELEASE_PREFIX);
      }

      function renderUpdateProgress(st) {
        if (!st || !st.status || st.status === 'idle') return;
        const map = {
          preparing: '正在准备更新并读取 Release 元信息…',
          downloading: '正在从固定仓库下载 ' + (st.packageName || '更新包') + '…',
          verifying: '正在进行 SHA256SUMS.txt 与 GitHub API digest 双重校验…',
          installing: '正在备份旧版并安全替换文件（保留 plugin_data）…',
          completed: '更新完成：v' + (st.targetVersion || '')
            + '（已校验 SHA-256：' + (st.verifiedSha256 ? st.verifiedSha256.slice(0, 16) + '…' : 'OK')
            + (st.reusedBinary ? '，已复用本地审查引擎未重下 45 MB' : '')
            + '）。请刷新/重启 Antigravity 或重新启用插件以加载新版界面；Hook 下次命令即生效。',
          failed: '更新已中止（未破坏原安装）：' + (st.error || '未知错误'),
        };
        showNotice(updateFeedback, map[st.status] || st.status);
        const active = ['preparing', 'downloading', 'verifying', 'installing'].includes(st.status);
        checkUpdateBtn.disabled = active;
        installUpdateBtn.disabled = active;
        if (!active && updatePollTimer) {
          clearInterval(updatePollTimer);
          updatePollTimer = null;
          if (st.status === 'completed') installUpdateBtn.hidden = true;
        }
      }

      function startUpdatePoll() {
        if (updatePollTimer) clearInterval(updatePollTimer);
        updatePollTimer = setInterval(async () => {
          try {
            const res = await sidecarFetch('/api/update/status', { method: 'GET' });
            if (!res.ok) return;
            const st = await res.json();
            renderUpdateProgress(st);
          } catch {}
        }, 700);
      }

      checkUpdateBtn.addEventListener('click', async () => {
        checkUpdateBtn.disabled = true;
        installUpdateBtn.hidden = true;
        updateProvenance.hidden = true;
        updateLinks.hidden = true;
        updateNotes.hidden = true;
        showNotice(updateFeedback, '正在查询 GitHub Releases…');
        try {
          const res = await sidecarFetch('/api/update/check', { method: 'POST', body: '{}' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || '检查失败');
          if (data.status === 'current') {
            pendingUpdate = null;
            showNotice(updateFeedback, '当前已是最新版本（v' + data.currentVersion + '，远端最新 v' + data.latestVersion + '）。');
            return;
          }
          if (data.status !== 'available') {
            pendingUpdate = null;
            showNotice(updateFeedback, data.error || '检查更新失败。');
            return;
          }
          pendingUpdate = data;
          showNotice(updateFeedback, '发现新版本：v' + data.latestVersion + '（当前 v' + data.currentVersion + '）');
          const prov = data.provenance || {};
          const sizeText = typeof prov.packageSizeBytes === 'number'
            ? (prov.packageSizeBytes < 1048576 ? Math.round(prov.packageSizeBytes / 1024) + ' KB' : (prov.packageSizeBytes / 1048576).toFixed(2) + ' MB')
            : '未知';
          updateProvenance.textContent = [
            '待下载附件：' + (data.packageName || '未知') + '（' + sizeText + '，' + (data.packageKind === 'source' ? '纯源码包，哈希不变可复用本地二进制' : '完整包') + '）',
            '固定下载源：' + (prov.downloadBaseUrl || ''),
            '校验方式：' + (prov.verifySource || 'SHA256SUMS.txt'),
            prov.packageApiSha256 ? ('API digest：' + prov.packageApiSha256) : 'API digest：（未提供，仅校验 SHA256SUMS.txt）',
          ].join('\\n');
          updateProvenance.hidden = false;

          let hasLink = false;
          if (isSafeRepoUrl(prov.releaseUrl || data.releaseUrl)) {
            updateReleaseLink.href = prov.releaseUrl || data.releaseUrl;
            updateReleaseLink.hidden = false;
            hasLink = true;
          } else {
            updateReleaseLink.hidden = true;
          }
          if (isSafeRepoUrl(prov.sumsUrl)) {
            updateSumsLink.href = prov.sumsUrl;
            updateSumsLink.hidden = false;
            hasLink = true;
          } else {
            updateSumsLink.hidden = true;
          }
          updateLinks.hidden = !hasLink;

          if (data.notes) {
            updateNotes.textContent = data.notes;
            updateNotes.hidden = false;
          }
          if (data.canInstall) {
            installUpdateBtn.textContent = '校验并安装 v' + data.latestVersion;
            installUpdateBtn.hidden = false;
            installUpdateBtn.disabled = false;
          }
        } catch (err) {
          showNotice(updateFeedback, '检查更新失败：' + (err.message || err));
        } finally {
          checkUpdateBtn.disabled = false;
        }
      });

      installUpdateBtn.addEventListener('click', async () => {
        if (!pendingUpdate || !pendingUpdate.tag) return;
        installUpdateBtn.disabled = true;
        checkUpdateBtn.disabled = true;
        showNotice(updateFeedback, '正在启动更新与 SHA-256 校验…');
        try {
          const res = await sidecarFetch('/api/update/install', {
            method: 'POST',
            body: JSON.stringify({ tag: pendingUpdate.tag, version: pendingUpdate.latestVersion }),
          });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || '启动更新失败');
          renderUpdateProgress(data);
          startUpdatePoll();
        } catch (err) {
          showNotice(updateFeedback, '更新启动失败：' + (err.message || err));
          checkUpdateBtn.disabled = false;
          installUpdateBtn.disabled = false;
        }
      });

      refreshBtn.addEventListener('click', () => { void fetchStatus(); });
      clearBtn.addEventListener('click', async () => {
        await sidecarFetch('/api/logs/clear', { method: 'POST', body: '{}' });
        await fetchStatus();
      });

      void fetchStatus();
      setInterval(() => {
        if (!document.hidden) void fetchStatus();
      }, 4000);
    })();
  </script>
</body>
</html>`;
}

export async function startSidecar({ env = process.env, reviewClient = null, updaterOverride = null } = {}) {
  const paths = resolvePaths(env);
  const preloadJs = findPreloadJs(env);
  const guardian = reviewClient || new NativeGuardianClient({ env });
  const updater = updaterOverride || createUpdater({ env, currentVersion: PLUGIN_VERSION });
  let cachedAuth = null;

  const refreshAuth = async () => {
    cachedAuth = await checkGuardianAuth(env, readConfig(env));
    return cachedAuth;
  };
  void refreshAuth().catch(() => {});

  // 1) Internal loopback review server for PreToolUse hooks (keeps ag-guardian-host.exe warm)
  const internalToken = randomBytes(32).toString('hex');
  const internalServer = createServer(async (req, res) => {
    if (req.method !== 'POST' || req.url !== '/internal/review') {
      sendJson(res, 404, { error: 'not_found' });
      return;
    }
    const provided = Array.isArray(req.headers['x-internal-token'])
      ? req.headers['x-internal-token'][0]
      : req.headers['x-internal-token'];
    if (!safeEqual(String(provided || ''), internalToken)) {
      sendJson(res, 401, { error: 'unauthorized' });
      return;
    }
    try {
      const body = await readJsonBody(req, 4 * 1024 * 1024);
      const config = readConfig(env);
      const result = await guardian.review(body.payload, body.matchInfo, config);
      appendAuditEvent({
        kind: result.kind,
        decision: result.decision,
        rule: body.matchInfo?.code || 'delete_command',
        tool: body.matchInfo?.toolName || '',
        command: body.matchInfo?.entry?.command || '',
        reason: result.rationale || result.reason,
        riskLevel: result.riskLevel || null,
        userAuthorization: result.userAuthorization || null,
        model: result.model || config.model,
        effort: result.effort || config.effort,
        elapsedMs: result.elapsedMs ?? null,
        unattendedMode: config.unattendedMode,
        conversationId: body.payload?.conversationId || null,
        usage: result.usage || null,
      }, env);
      sendJson(res, 200, result);
    } catch (error) {
      sendJson(res, 500, { error: error?.message || String(error) });
    }
  });

  await new Promise((resolvePromise, rejectPromise) => {
    internalServer.once('error', rejectPromise);
    internalServer.listen(0, '127.0.0.1', resolvePromise);
  });

  const internalPort = internalServer.address().port;
  mkdirSync(dirname(paths.runtimePath), { recursive: true });
  const tmpRuntime = `${paths.runtimePath}.${process.pid}.tmp`;
  writeFileSync(tmpRuntime, JSON.stringify({
    pluginId: PLUGIN_ID,
    version: PLUGIN_VERSION,
    pid: process.pid,
    port: internalPort,
    token: internalToken,
    startedAt: new Date().toISOString(),
  }, null, 2) + '\n', 'utf8');
  renameSync(tmpRuntime, paths.runtimePath);

  // 2) Antigravity Sidecar Web UI server (optional if ANTIGRAVITY_SIDECAR_WEB_PORT is provided)
  const webPort = Number(env.ANTIGRAVITY_SIDECAR_WEB_PORT || 0);
  const webToken = String(env.ANTIGRAVITY_SIDECAR_UI_TOKEN || '').trim();
  let webServer = null;

  const isWebAuthorized = (req, url) => {
    if (url.pathname === '/preload.js') return true;
    if (!webToken) return false;
    const rawHeader = req.headers['x-sidecar-token'];
    const provided = String((Array.isArray(rawHeader) ? rawHeader[0] : rawHeader) || url.searchParams.get('token') || '');
    return safeEqual(provided, webToken);
  };

  if (Number.isInteger(webPort) && webPort >= 1 && webPort <= 65535) {
    webServer = createServer(async (req, res) => {
      const url = new URL(req.url || '/', `http://127.0.0.1:${webPort}`);
      if (req.method === 'GET' && url.pathname === '/preload.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(preloadJs);
        return;
      }
      if (req.method === 'GET' && url.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(renderWebUiHtml());
        return;
      }
      if (!isWebAuthorized(req, url)) {
        sendJson(res, 401, { error: 'unauthorized' });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/api/status') {
        const config = readConfig(env);
        const audit = readAuditSummary(30, env);
        sendJson(res, 200, {
          ok: true,
          pluginId: PLUGIN_ID,
          version: PLUGIN_VERSION,
          config,
          stats: audit.stats,
          recent: audit.recent,
          auth: cachedAuth,
          guardianRunning: guardian.isRunning(),
          binaryProvenance: readLocalBinaryProvenance(env),
          update: updater.getStatus(),
        });
        return;
      }
      if (req.method === 'GET' && url.pathname === '/api/update/status') {
        sendJson(res, 200, updater.getStatus());
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/update/check') {
        try {
          const result = await updater.check();
          sendJson(res, 200, result);
        } catch (error) {
          sendJson(res, 500, { status: 'error', error: error?.message || String(error) });
        }
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/update/install') {
        try {
          const body = await readJsonBody(req, 4 * 1024);
          const result = await updater.install({ tag: body?.tag, version: body?.version });
          sendJson(res, 200, { ok: result.ok, status: result.status, targetVersion: result.targetVersion, tag: result.tag, error: result.error });
        } catch (error) {
          sendJson(res, 400, { ok: false, error: error?.message || String(error) });
        }
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/config') {
        try {
          const body = await readJsonBody(req, 16 * 1024);
          const saved = updateConfig(body, env);
          sendJson(res, 200, { ok: true, config: saved });
        } catch (error) {
          sendJson(res, 400, { error: error?.message || String(error) });
        }
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/check-auth') {
        const auth = await refreshAuth();
        sendJson(res, 200, { ok: auth.ok, auth });
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/test') {
        try {
          const body = await readJsonBody(req, 16 * 1024);
          const command = typeof body?.command === 'string' ? body.command : '';
          const result = inspectToolPayload(
            { toolCall: { name: 'run_command', args: { CommandLine: command } } },
            readConfig(env),
          );
          sendJson(res, 200, { ok: true, result });
        } catch (error) {
          sendJson(res, 400, { error: error?.message || String(error) });
        }
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/logs/clear') {
        clearAuditLog(env);
        sendJson(res, 200, { ok: true });
        return;
      }
      sendJson(res, 404, { error: 'not_found' });
    });

    await new Promise((resolvePromise, rejectPromise) => {
      webServer.once('error', rejectPromise);
      webServer.listen(webPort, '127.0.0.1', resolvePromise);
    });
  }

  let closed = false;
  const close = async () => {
    if (closed) return;
    closed = true;
    try {
      if (existsSync(paths.runtimePath)) {
        const cur = JSON.parse(readFileSync(paths.runtimePath, 'utf8'));
        if (cur?.pid === process.pid) unlinkSync(paths.runtimePath);
      }
    } catch {}
    await guardian.stop();
    await new Promise((done) => internalServer.close(() => done()));
    if (webServer) {
      await new Promise((done) => webServer.close(() => done()));
    }
  };

  return {
    internalPort,
    internalToken,
    webPort: webServer ? webServer.address().port : null,
    close,
  };
}

// Run directly when launched as sidecar entrypoint
const isDirect = process.argv[1] && import.meta.url.endsWith(process.argv[1].replaceAll('\\', '/').split('/').pop());
if (isDirect) {
  startSidecar().then((handle) => {
    const shutdown = () => {
      void handle.close().finally(() => process.exit(0));
    };
    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);
  }).catch((err) => {
    console.error('[delete-guard sidecar] fatal:', err);
    process.exit(1);
  });
}
