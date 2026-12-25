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
  const releasePrefixJson = JSON.stringify(RELEASE_PAGE_PREFIX).replaceAll('<', '\\u003c');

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
      --dg-canvas: var(--background, #fafafa);
      --dg-plate: var(--card, color-mix(in srgb, var(--foreground, #1f2328) 3%, transparent));
      --dg-plate-elev: var(--background, #ffffff);
      --dg-recess: color-mix(in srgb, var(--foreground, #1f2328) 4.5%, transparent);
      --dg-hover: color-mix(in srgb, var(--foreground, #1f2328) 6%, transparent);
      --dg-hairline: var(--border, rgba(127, 127, 127, 0.18));
      --dg-hairline-strong: color-mix(in srgb, var(--foreground, #1f2328) 20%, transparent);
      --dg-ink-1: var(--foreground, #111827);
      --dg-ink-2: color-mix(in srgb, var(--foreground, #111827) 80%, transparent);
      --dg-ink-3: var(--muted-foreground, #667085);
      --dg-ink-4: color-mix(in srgb, var(--muted-foreground, #667085) 78%, transparent);
      --dg-accent: var(--primary, #2563eb);
      --dg-accent-fg: var(--primary-foreground, #ffffff);
      --dg-armed: var(--success, #16a34a);
      --dg-caution: var(--warning, #d97706);
      --dg-trip: var(--error, #dc2626);
      --dg-radius-lg: var(--radius, 12px);
      --dg-radius-md: 8px;
      --dg-radius-sm: 6px;
      --dg-ease: cubic-bezier(0.23, 1, 0.32, 1);
      --dg-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Cascadia Mono", monospace;
    }
    *, *::before, *::after { box-sizing: border-box; }
    [hidden] { display: none !important; }
    body {
      margin: 0;
      padding: 14px;
      background: var(--dg-canvas);
      color: var(--dg-ink-1);
      font: 13px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", Roboto, sans-serif;
      -webkit-font-smoothing: antialiased;
      container: dg-sidecar / inline-size;
    }
    .dg-stack {
      display: flex;
      flex-direction: column;
      gap: 14px;
      max-width: 760px;
      margin: 0 auto;
    }

    /* Focal Header: Safety Interlock + Integrated Telemetry Strip */
    .dg-interlock {
      background: var(--dg-plate);
      border: 1px solid var(--dg-hairline);
      border-radius: var(--dg-radius-lg);
      overflow: hidden;
    }
    .dg-interlock-top {
      padding: 14px 16px 12px;
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }
    .dg-brand {
      display: flex;
      align-items: flex-start;
      gap: 10px;
      min-width: 0;
      flex: 1 1 220px;
    }
    .dg-emblem {
      width: 34px;
      height: 34px;
      flex: none;
      border-radius: var(--dg-radius-md);
      border: 1px solid var(--dg-hairline);
      background: var(--dg-recess);
      display: grid;
      place-items: center;
      color: var(--dg-armed);
    }
    .dg-emblem[data-posture="caution"] { color: var(--dg-caution); }
    .dg-emblem[data-posture="off"] { color: var(--dg-ink-4); }
    .dg-heading {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 0;
    }
    .dg-title-row {
      display: flex;
      align-items: center;
      gap: 7px;
      flex-wrap: wrap;
    }
    h1 {
      margin: 0;
      font-size: 15px;
      font-weight: 600;
      letter-spacing: -0.015em;
      line-height: 1.25;
      color: var(--dg-ink-1);
    }
    h2 {
      margin: 0;
      font-size: 13px;
      font-weight: 600;
      letter-spacing: -0.005em;
      color: var(--dg-ink-1);
    }
    .dg-ver {
      font-family: var(--dg-mono);
      font-size: 11px;
      font-weight: 500;
      color: var(--dg-ink-4);
      padding: 1px 6px;
      border-radius: var(--dg-radius-sm);
      border: 1px solid var(--dg-hairline);
    }
    .dg-sub {
      margin: 0;
      font-size: 12px;
      color: var(--dg-ink-3);
      text-wrap: pretty;
    }
    .dg-status-row {
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
    }
    .dg-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      height: 26px;
      padding: 0 9px;
      border-radius: 999px;
      border: 1px solid var(--dg-hairline);
      background: var(--dg-recess);
      font-size: 11px;
      font-weight: 500;
      color: var(--dg-ink-2);
      white-space: nowrap;
    }
    .dg-dot {
      width: 7px;
      height: 7px;
      border-radius: 50%;
      background: var(--dg-ink-4);
      flex: none;
    }
    .dg-dot[data-tone="armed"] { background: var(--dg-armed); }
    .dg-dot[data-tone="caution"] { background: var(--dg-caution); }
    .dg-dot[data-tone="trip"] { background: var(--dg-trip); }

    .dg-telemetry {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      border-top: 1px solid var(--dg-hairline);
      background: color-mix(in srgb, var(--dg-recess) 55%, transparent);
    }
    .dg-metric {
      padding: 10px 14px;
      display: flex;
      flex-direction: column;
      gap: 2px;
      position: relative;
    }
    .dg-metric + .dg-metric::before {
      content: "";
      position: absolute;
      left: 0;
      top: 9px;
      bottom: 9px;
      width: 1px;
      background: var(--dg-hairline);
    }
    .dg-metric-label {
      font-size: 11px;
      font-weight: 500;
      color: var(--dg-ink-3);
    }
    .dg-metric-num {
      font-size: 19px;
      font-weight: 600;
      line-height: 1.2;
      letter-spacing: -0.02em;
      font-variant-numeric: tabular-nums;
      color: var(--dg-ink-1);
    }
    .dg-metric-num[data-tone="trip"] { color: var(--dg-trip); }
    .dg-metric-num[data-tone="caution"] { color: var(--dg-caution); }
    .dg-metric-num[data-tone="armed"] { color: var(--dg-armed); }

    @container dg-sidecar (max-width: 460px) {
      .dg-telemetry { grid-template-columns: repeat(2, minmax(0, 1fr)); }
      .dg-metric:nth-child(3)::before { display: none; }
      .dg-metric:nth-child(n + 3) { border-top: 1px solid var(--dg-hairline); }
      .dg-grid-2 { grid-template-columns: minmax(0, 1fr); }
    }

    /* Panels */
    .dg-panel {
      border: 1px solid var(--dg-hairline);
      background: var(--dg-plate);
      border-radius: var(--dg-radius-lg);
      padding: 14px 16px;
      display: flex;
      flex-direction: column;
      gap: 11px;
    }
    .dg-panel-head {
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 10px;
    }
    .dg-panel-title-group {
      display: flex;
      flex-direction: column;
      gap: 2px;
      min-width: 0;
      flex: 1 1 auto;
    }
    .dg-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      flex-wrap: wrap;
    }
    .dg-btn-group {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      flex: none;
    }

    /* Interlock Switch Rows */
    .dg-switch-list {
      display: flex;
      flex-direction: column;
    }
    .dg-switch-row {
      appearance: none;
      border: none;
      background: transparent;
      width: 100%;
      text-align: left;
      font: inherit;
      color: inherit;
      cursor: pointer;
      display: flex;
      align-items: flex-start;
      justify-content: space-between;
      gap: 12px;
      padding: 9px 10px;
      border-radius: var(--dg-radius-md);
      position: relative;
      transition: background-color 140ms var(--dg-ease);
    }
    .dg-switch-row + .dg-switch-row::before {
      content: "";
      position: absolute;
      top: 0;
      left: 10px;
      right: 10px;
      height: 1px;
      background: var(--dg-hairline);
    }
    .dg-switch-row:hover:not(:disabled) { background: var(--dg-hover); }
    .dg-switch-row:focus-visible { outline: 2px solid var(--dg-accent); outline-offset: -2px; }
    .dg-switch-row:disabled { opacity: 0.5; cursor: wait; }
    .dg-switch-copy { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
    .dg-switch-title-row { display: flex; align-items: center; gap: 6px; }
    .dg-switch-title { font-size: 13px; font-weight: 550; color: var(--dg-ink-1); }
    .dg-layer-tag {
      font-family: var(--dg-mono);
      font-size: 10px;
      font-weight: 600;
      padding: 1px 5px;
      border-radius: 4px;
      color: var(--dg-ink-3);
      background: var(--dg-recess);
      border: 1px solid var(--dg-hairline);
    }
    .dg-track {
      position: relative;
      flex: none;
      width: 36px;
      height: 20px;
      margin-top: 2px;
      padding: 2px;
      border-radius: 999px;
      background: rgba(127, 127, 127, 0.36);
      transition: background-color 150ms var(--dg-ease);
    }
    .dg-track[data-checked="true"] { background: var(--dg-accent); }
    .dg-thumb {
      display: block;
      width: 16px;
      height: 16px;
      border-radius: 50%;
      background: #ffffff;
      transform: translateX(0);
      transition: transform 160ms var(--dg-ease);
    }
    .dg-track[data-checked="true"] .dg-thumb { transform: translateX(16px); }

    /* Chips & Form Controls */
    .dg-chips { display: flex; flex-wrap: wrap; gap: 6px; }
    .dg-chip {
      appearance: none;
      border: 1px solid var(--dg-hairline);
      background: var(--dg-recess);
      color: var(--dg-ink-2);
      font: inherit;
      font-family: var(--dg-mono);
      font-size: 11px;
      font-weight: 500;
      height: 26px;
      padding: 0 9px;
      border-radius: var(--dg-radius-sm);
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      transition: background-color 120ms var(--dg-ease), border-color 120ms var(--dg-ease), color 120ms var(--dg-ease), transform 100ms var(--dg-ease);
    }
    .dg-chip:hover:not(:disabled) { background: var(--dg-hover); color: var(--dg-ink-1); }
    .dg-chip[aria-pressed="true"] {
      border-color: color-mix(in srgb, var(--dg-accent) 55%, var(--dg-hairline));
      background: color-mix(in srgb, var(--dg-accent) 13%, transparent);
      color: var(--dg-ink-1);
    }
    .dg-chip:active:not(:disabled) { transform: scale(0.97); }
    .dg-chip:focus-visible { outline: 2px solid var(--dg-accent); outline-offset: 1px; }

    .dg-grid-2 {
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 10px;
      align-items: end;
    }
    .dg-field {
      display: flex;
      flex-direction: column;
      gap: 4px;
      min-width: 0;
    }
    .dg-field-label {
      font-size: 11px;
      font-weight: 500;
      color: var(--dg-ink-2);
    }
    .dg-input {
      width: 100%;
      padding: 7px 9px;
      border-radius: var(--dg-radius-md);
      font: inherit;
      font-size: 12px;
      border: 1px solid var(--dg-hairline);
      background: var(--dg-recess);
      color: var(--dg-ink-1);
      outline: none;
      transition: border-color 140ms var(--dg-ease);
    }
    .dg-input:focus { border-color: var(--dg-accent); }
    .dg-mono { font-family: var(--dg-mono); }

    /* Buttons */
    .dg-btn {
      appearance: none;
      cursor: pointer;
      font: inherit;
      font-size: 12px;
      font-weight: 500;
      height: 29px;
      padding: 0 11px;
      border-radius: var(--dg-radius-md);
      border: 1px solid var(--dg-hairline-strong);
      background: transparent;
      color: var(--dg-ink-1);
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 5px;
      flex: none;
      white-space: nowrap;
      transition: background-color 120ms var(--dg-ease), opacity 120ms var(--dg-ease), transform 100ms var(--dg-ease);
    }
    .dg-btn:hover:not(:disabled) { background: var(--dg-hover); }
    .dg-btn:active:not(:disabled) { transform: scale(0.97); }
    .dg-btn:focus-visible { outline: 2px solid var(--dg-accent); outline-offset: 1px; }
    .dg-btn:disabled { opacity: 0.45; cursor: not-allowed; }
    .dg-btn-primary {
      background: var(--dg-accent);
      border-color: transparent;
      color: var(--dg-accent-fg);
    }
    .dg-btn-primary:hover:not(:disabled) {
      background: color-mix(in srgb, var(--dg-accent) 88%, #000000);
    }
    .dg-btn-sm { height: 26px; padding: 0 9px; font-size: 11px; border-radius: var(--dg-radius-sm); }

    /* Feedback Banners */
    .dg-banner {
      font-size: 12px;
      line-height: 1.45;
      padding: 8px 10px;
      border-radius: var(--dg-radius-md);
      border: 1px solid var(--dg-hairline);
      background: var(--dg-recess);
      color: var(--dg-ink-2);
    }
    .dg-banner[data-tone="armed"] {
      border-color: color-mix(in srgb, var(--dg-armed) 35%, var(--dg-hairline));
      background: color-mix(in srgb, var(--dg-armed) 9%, transparent);
    }
    .dg-banner[data-tone="caution"] {
      border-color: color-mix(in srgb, var(--dg-caution) 36%, var(--dg-hairline));
      background: color-mix(in srgb, var(--dg-caution) 9%, transparent);
    }
    .dg-banner[data-tone="trip"] {
      border-color: color-mix(in srgb, var(--dg-trip) 36%, var(--dg-hairline));
      background: color-mix(in srgb, var(--dg-trip) 9%, transparent);
    }

    /* Audit Ledger */
    .dg-filter-tabs {
      display: inline-flex;
      gap: 2px;
      padding: 2px;
      border-radius: var(--dg-radius-sm);
      background: var(--dg-recess);
      border: 1px solid var(--dg-hairline);
    }
    .dg-filter-tab {
      appearance: none;
      border: none;
      background: transparent;
      color: var(--dg-ink-3);
      font: inherit;
      font-size: 11px;
      font-weight: 500;
      height: 22px;
      padding: 0 8px;
      border-radius: 4px;
      cursor: pointer;
    }
    .dg-filter-tab[aria-pressed="true"] {
      background: var(--dg-plate-elev);
      color: var(--dg-ink-1);
      box-shadow: 0 0 0 1px var(--dg-hairline);
    }
    .dg-log-list { display: flex; flex-direction: column; gap: 8px; max-height: 360px; overflow-y: auto; }
    .dg-log-entry {
      border: 1px solid var(--dg-hairline);
      border-left: 3px solid var(--dg-ink-4);
      border-radius: var(--dg-radius-md);
      background: var(--dg-recess);
      padding: 8px 10px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .dg-log-entry[data-tone="trip"] { border-left-color: var(--dg-trip); }
    .dg-log-entry[data-tone="caution"] { border-left-color: var(--dg-caution); }
    .dg-log-entry[data-tone="armed"] { border-left-color: var(--dg-armed); }
    .dg-log-cmd {
      font-family: var(--dg-mono);
      font-size: 11px;
      word-break: break-all;
      padding: 5px 7px;
      border-radius: var(--dg-radius-sm);
      background: var(--dg-plate);
      border: 1px solid var(--dg-hairline);
      color: var(--dg-ink-1);
    }
    .dg-tag {
      display: inline-block;
      font-size: 11px;
      font-weight: 600;
      padding: 1px 6px;
      border-radius: 4px;
    }
    .dg-tag-trip { background: color-mix(in srgb, var(--dg-trip) 14%, transparent); color: var(--dg-trip); }
    .dg-tag-caution { background: color-mix(in srgb, var(--dg-caution) 16%, transparent); color: var(--dg-caution); }
    .dg-tag-armed { background: color-mix(in srgb, var(--dg-armed) 14%, transparent); color: var(--dg-armed); }
    .dg-meta {
      font-family: var(--dg-mono);
      font-size: 11px;
      color: var(--dg-ink-4);
      font-variant-numeric: tabular-nums;
    }
    .dg-empty {
      padding: 18px 10px;
      text-align: center;
      font-size: 12px;
      color: var(--dg-ink-4);
      border: 1px dashed var(--dg-hairline);
      border-radius: var(--dg-radius-md);
    }
    .dg-kv-box {
      font-family: var(--dg-mono);
      font-size: 11px;
      line-height: 1.55;
      word-break: break-all;
      padding: 8px 10px;
      border-radius: var(--dg-radius-md);
      border: 1px solid var(--dg-hairline);
      background: var(--dg-recess);
      color: var(--dg-ink-2);
      white-space: pre-wrap;
    }
    .dg-notes {
      margin: 0;
      font-size: 12px;
      line-height: 1.5;
      white-space: pre-wrap;
      padding: 8px 10px;
      border-radius: var(--dg-radius-md);
      max-height: 150px;
      overflow: auto;
      border: 1px solid var(--dg-hairline);
      background: var(--dg-recess);
      color: var(--dg-ink-2);
    }
    a.dg-link {
      font-size: 12px;
      color: var(--dg-accent);
      text-decoration: none;
    }
    a.dg-link:hover { text-decoration: underline; }
    @media (prefers-reduced-motion: reduce) {
      *, *::before, *::after { transition: none !important; animation: none !important; }
    }
  </style>
</head>
<body>
  <div class="dg-stack">
    <section class="dg-interlock">
      <div class="dg-interlock-top">
        <div class="dg-brand">
          <div class="dg-emblem" id="emblem" data-posture="armed">
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M12 3L5 6v5.5c0 4.6 3 8.1 7 9.5 4-1.4 7-4.9 7-9.5V6l-7-3z"/>
              <path d="M9.2 12.1l2 2 3.8-4.2"/>
            </svg>
          </div>
          <div class="dg-heading">
            <div class="dg-title-row">
              <h1>Delete Guard</h1>
              <span class="dg-ver" id="version-pill">v1.0.6</span>
            </div>
            <p class="dg-sub">Turbo 模式双层删除防护 · 非删除命令零延迟直通，完整保留 Antigravity 原生 ask / deny 规则。</p>
          </div>
        </div>
        <div class="dg-status-row">
          <span class="dg-pill">
            <span class="dg-dot" id="posture-dot" data-tone="armed"></span>
            <span id="posture-text">双层防护已就绪</span>
          </span>
          <span class="dg-pill">
            <span class="dg-dot" id="auth-dot"></span>
            <span id="auth-text">正在检测 Codex 凭证…</span>
          </span>
          <button type="button" class="dg-btn dg-btn-sm" id="check-auth-btn">刷新认证</button>
        </div>
      </div>
      <div class="dg-telemetry">
        <div class="dg-metric"><span class="dg-metric-label">今日硬熔断</span><span class="dg-metric-num" id="stat-fuse">0</span></div>
        <div class="dg-metric"><span class="dg-metric-label">审查放行</span><span class="dg-metric-num" id="stat-allow">0</span></div>
        <div class="dg-metric"><span class="dg-metric-label">拒绝转人工</span><span class="dg-metric-num" id="stat-ask">0</span></div>
        <div class="dg-metric"><span class="dg-metric-label">无人值守拒绝</span><span class="dg-metric-num" id="stat-unattended">0</span></div>
      </div>
    </section>

    <section class="dg-panel">
      <div class="dg-panel-head">
        <div class="dg-panel-title-group">
          <h2>安全联锁开关</h2>
          <p class="dg-sub">独立控制本地零 Token 硬熔断、删除操作模型审查与无人值守策略</p>
        </div>
      </div>
      <div class="dg-switch-list">
        <button type="button" class="dg-switch-row" role="switch" aria-checked="true" id="toggle-fuse">
          <span class="dg-switch-copy">
            <span class="dg-switch-title-row"><span class="dg-switch-title">高危递归删除硬熔断</span><span class="dg-layer-tag">L1</span></span>
            <span class="dg-sub">本地 &lt;15ms 零 Token 直接拦截 cmd /c rd|del /s、动态变量递归删除、盘符/共享根目录或 ~ 递归删除。</span>
          </span>
          <span class="dg-track" id="track-fuse" data-checked="true" aria-hidden="true"><span class="dg-thumb"></span></span>
        </button>
        <button type="button" class="dg-switch-row" role="switch" aria-checked="true" id="toggle-review">
          <span class="dg-switch-copy">
            <span class="dg-switch-title-row"><span class="dg-switch-title">涉及删除一律交审查模型</span><span class="dg-layer-tag">L2</span></span>
            <span class="dg-sub">覆盖硬熔断之外的所有删除命令（Remove-Item / rm / del / git clean -f / git rm / robocopy / Python &amp; Node 删除等），模型放行后沿用原生规则，拒绝默认转人工确认。</span>
          </span>
          <span class="dg-track" id="track-review" data-checked="true" aria-hidden="true"><span class="dg-thumb"></span></span>
        </button>
        <button type="button" class="dg-switch-row" role="switch" aria-checked="false" id="toggle-unattended">
          <span class="dg-switch-copy">
            <span class="dg-switch-title-row"><span class="dg-switch-title">无人值守模式（拒绝不弹窗）</span></span>
            <span class="dg-sub">开启后，若审查模型拒绝或暂不可用，直接拒绝命令不再弹出人工确认框，并提示代理跳过受阻操作。</span>
          </span>
          <span class="dg-track" id="track-unattended" data-checked="false" aria-hidden="true"><span class="dg-thumb"></span></span>
        </button>
      </div>
      <div class="dg-banner" id="toggle-feedback" hidden></div>
    </section>

    <section class="dg-panel">
      <div class="dg-panel-head">
        <div class="dg-panel-title-group">
          <h2>Codex 审查模型路由（复用 ~/.codex）</h2>
          <p class="dg-sub" id="reviewer-state">审查进程：按需启动</p>
        </div>
        <button type="button" class="dg-btn dg-btn-primary dg-btn-sm" id="save-model-btn">保存模型配置</button>
      </div>
      <div class="dg-field">
        <span class="dg-field-label">预设审查模型</span>
        <div class="dg-chips" id="preset-chips"></div>
      </div>
      <div class="dg-field">
        <span class="dg-field-label">推理力度 (Effort)</span>
        <div class="dg-chips" id="effort-chips"></div>
      </div>
      <div class="dg-grid-2">
        <label class="dg-field">
          <span class="dg-field-label">自定义模型 ID（覆盖预设）</span>
          <input type="text" class="dg-input dg-mono" id="custom-model" placeholder="例如 codex-auto-review" />
        </label>
        <label class="dg-field">
          <span class="dg-field-label">审查超时（秒，10–90）</span>
          <input type="number" class="dg-input" id="timeout-input" min="10" max="90" value="60" />
        </label>
      </div>
      <div class="dg-banner" id="model-feedback" hidden></div>
    </section>

    <section class="dg-panel">
      <div class="dg-panel-head">
        <div class="dg-panel-title-group">
          <h2>词法规则试测台</h2>
          <p class="dg-sub">纯本地静态检测，不执行命令、不消耗 Token</p>
        </div>
      </div>
      <div class="dg-chips" id="sample-chips"></div>
      <div class="dg-row">
        <input type="text" class="dg-input dg-mono" id="test-input" placeholder="输入命令试测，如: Remove-Item $dir -Recurse 或 git clean -fd" style="flex:1" />
        <button type="button" class="dg-btn" id="test-btn">检测</button>
      </div>
      <div class="dg-banner" id="test-result" hidden></div>
    </section>

    <section class="dg-panel">
      <div class="dg-panel-head">
        <h2>审计记录账本</h2>
        <div class="dg-btn-group">
          <div class="dg-filter-tabs" role="group" id="ledger-filters">
            <button type="button" class="dg-filter-tab" data-filter="all" aria-pressed="true">全部</button>
            <button type="button" class="dg-filter-tab" data-filter="blocked" aria-pressed="false">拦截/确认</button>
            <button type="button" class="dg-filter-tab" data-filter="allowed" aria-pressed="false">放行</button>
          </div>
          <button type="button" class="dg-btn dg-btn-sm" id="refresh-btn">刷新</button>
          <button type="button" class="dg-btn dg-btn-sm" id="clear-btn">清空</button>
        </div>
      </div>
      <div class="dg-log-list" id="log-list"></div>
    </section>

    <section class="dg-panel">
      <div class="dg-panel-head">
        <div class="dg-panel-title-group">
          <h2>版本更新与附件溯源</h2>
          <p class="dg-sub">平时零联网；仅手动点击「检查更新」访问 GitHub Releases，安装强制双重 SHA-256 校验，哈希未变自动复用本地二进制。</p>
        </div>
        <div class="dg-btn-group">
          <button type="button" class="dg-btn dg-btn-sm" id="check-update-btn">检查更新</button>
          <button type="button" class="dg-btn dg-btn-primary dg-btn-sm" id="install-update-btn" hidden>校验并安装</button>
        </div>
      </div>
      <div class="dg-banner" id="update-feedback" hidden></div>
      <div class="dg-kv-box" id="update-provenance" hidden></div>
      <div class="dg-row" id="update-links" hidden>
        <a class="dg-link" id="update-release-link" target="_blank" rel="noopener noreferrer" hidden>查看 Release 页面</a>
        <a class="dg-link" id="update-sums-link" target="_blank" rel="noopener noreferrer" hidden>查看 SHA256SUMS.txt</a>
      </div>
      <pre class="dg-notes" id="update-notes" hidden></pre>
      <div class="dg-kv-box" id="binary-provenance">正在读取内置审查引擎溯源信息…</div>
    </section>
  </div>

  <script>
    (() => {
      const PRESETS = ${presetsJson};
      const EFFORTS = ${effortsJson};
      const VERSION = ${versionJson};
      const RELEASE_PREFIX = ${releasePrefixJson};
      const SAMPLES = [
        { label: 'cmd /c rd /s', cmd: 'cmd /c rd /s /q C:\\\\temp\\\\stale' },
        { label: 'Remove-Item $dir -Recurse', cmd: 'Remove-Item $dir -Recurse -Force' },
        { label: 'rm -rf ~', cmd: 'rm -rf ~/' },
        { label: 'git clean -fd', cmd: 'git clean -fd' },
      ];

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
      const emblem = el('emblem');
      const versionPill = el('version-pill');
      const postureDot = el('posture-dot');
      const postureText = el('posture-text');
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
      const trackFuse = el('track-fuse');
      const trackReview = el('track-review');
      const trackUnattended = el('track-unattended');
      const toggleFeedback = el('toggle-feedback');
      const presetChips = el('preset-chips');
      const effortChips = el('effort-chips');
      const customModel = el('custom-model');
      const timeoutInput = el('timeout-input');
      const reviewerState = el('reviewer-state');
      const saveModelBtn = el('save-model-btn');
      const modelFeedback = el('model-feedback');
      const sampleChips = el('sample-chips');
      const testInput = el('test-input');
      const testBtn = el('test-btn');
      const testResult = el('test-result');
      const ledgerFilters = el('ledger-filters');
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

      let currentConfig = null;
      let selectedEffort = 'low';
      let modelFormDirty = false;
      let currentFilter = 'all';
      let recentLogs = [];
      let pendingUpdate = null;
      let updatePollTimer = null;

      versionPill.textContent = 'v' + VERSION;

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

      function showNotice(box, text, tone) {
        box.textContent = text;
        if (tone) box.setAttribute('data-tone', tone);
        else box.removeAttribute('data-tone');
        box.hidden = !text;
      }

      function setSwitchVisual(btn, track, checked) {
        btn.setAttribute('aria-checked', checked ? 'true' : 'false');
        track.setAttribute('data-checked', checked ? 'true' : 'false');
      }

      function syncChipSelection() {
        const curModel = customModel.value.trim();
        for (const btn of presetChips.querySelectorAll('button')) {
          btn.setAttribute('aria-pressed', btn.dataset.model === curModel ? 'true' : 'false');
        }
        for (const btn of effortChips.querySelectorAll('button')) {
          btn.setAttribute('aria-pressed', btn.dataset.effort === selectedEffort ? 'true' : 'false');
        }
      }

      for (const preset of PRESETS) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'dg-chip';
        btn.dataset.model = preset.id;
        btn.setAttribute('aria-pressed', 'false');
        btn.textContent = preset.id;
        btn.title = preset.label;
        btn.addEventListener('click', () => {
          customModel.value = preset.id;
          modelFormDirty = true;
          syncChipSelection();
        });
        presetChips.appendChild(btn);
      }

      for (const ef of EFFORTS) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'dg-chip';
        btn.dataset.effort = ef;
        btn.setAttribute('aria-pressed', 'false');
        btn.textContent = ef;
        btn.addEventListener('click', () => {
          selectedEffort = ef;
          modelFormDirty = true;
          syncChipSelection();
        });
        effortChips.appendChild(btn);
      }

      for (const sample of SAMPLES) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'dg-chip';
        btn.textContent = sample.label;
        btn.addEventListener('click', () => {
          testInput.value = sample.cmd;
          void runRuleTest();
        });
        sampleChips.appendChild(btn);
      }

      customModel.addEventListener('input', () => {
        modelFormDirty = true;
        syncChipSelection();
      });
      timeoutInput.addEventListener('input', () => { modelFormDirty = true; });

      for (const tab of ledgerFilters.querySelectorAll('button')) {
        tab.addEventListener('click', () => {
          currentFilter = tab.dataset.filter || 'all';
          for (const other of ledgerFilters.querySelectorAll('button')) {
            other.setAttribute('aria-pressed', other === tab ? 'true' : 'false');
          }
          renderLogs(recentLogs);
        });
      }

      function renderPosture(cfg) {
        if (!cfg) return;
        let tone = 'off';
        let label = '防护已暂停';
        if (cfg.enableDestructiveFuse && cfg.reviewOnAnyDelete) {
          tone = 'armed';
          label = '双层防护已就绪';
        } else if (cfg.enableDestructiveFuse) {
          tone = 'caution';
          label = '仅硬熔断开启';
        } else if (cfg.reviewOnAnyDelete) {
          tone = 'caution';
          label = '仅模型审查开启';
        }
        emblem.setAttribute('data-posture', tone);
        postureDot.setAttribute('data-tone', tone);
        postureText.textContent = label;
      }

      function renderAuth(auth) {
        authDot.removeAttribute('data-tone');
        if (!auth) {
          authText.textContent = 'Codex 凭证未检测';
          return;
        }
        if (auth.ok) {
          authDot.setAttribute('data-tone', 'armed');
          authText.textContent = 'Codex 凭证就绪';
        } else {
          authDot.setAttribute('data-tone', 'trip');
          authText.textContent = 'Codex 未登录 (' + (auth.status || 'error') + ')';
        }
      }

      function renderLogs(items) {
        recentLogs = Array.isArray(items) ? items : [];
        const filtered = recentLogs.filter((item) => {
          if (currentFilter === 'blocked') return item.decision !== 'allow';
          if (currentFilter === 'allowed') return item.decision === 'allow';
          return true;
        });

        while (logList.firstChild) logList.removeChild(logList.firstChild);
        if (filtered.length === 0) {
          const empty = document.createElement('div');
          empty.className = 'dg-empty';
          empty.textContent = '暂无删除拦截或审查记录。';
          logList.appendChild(empty);
          return;
        }
        const labelMap = {
          fuse_denied: { label: 'Layer 1 硬熔断', tone: 'trip' },
          model_allowed: { label: '模型放行', tone: 'armed' },
          model_denied_ask: { label: '拒绝 → 人工确认', tone: 'caution' },
          model_denied_unattended: { label: '无人值守拒绝', tone: 'trip' },
          review_error_ask: { label: '审查异常 → 人工', tone: 'caution' },
          review_error_unattended: { label: '异常 → 自动拒绝', tone: 'trip' },
        };
        for (const item of filtered) {
          const d = item.decision || 'allow';
          const info = labelMap[item.kind] || {
            label: d,
            tone: d === 'deny' ? 'trip' : (d === 'force_ask' ? 'caution' : 'armed'),
          };
          const card = document.createElement('article');
          card.className = 'dg-log-entry';
          card.setAttribute('data-tone', info.tone);

          const top = document.createElement('div');
          top.className = 'dg-row';

          const badge = document.createElement('span');
          badge.className = 'dg-tag dg-tag-' + info.tone;
          badge.textContent = info.label;

          const meta = document.createElement('span');
          meta.className = 'dg-meta';
          const when = item.at ? new Date(item.at).toLocaleTimeString() : '';
          const ms = typeof item.elapsedMs === 'number' ? item.elapsedMs + 'ms' : '';
          meta.textContent = [item.tool, item.rule, item.model, ms, when].filter(Boolean).join(' · ');

          top.appendChild(badge);
          top.appendChild(meta);
          card.appendChild(top);

          if (item.command) {
            const cmd = document.createElement('div');
            cmd.className = 'dg-log-cmd';
            cmd.textContent = item.command;
            card.appendChild(cmd);
          }
          if (item.reason) {
            const reason = document.createElement('div');
            reason.className = 'dg-sub';
            reason.textContent = item.reason;
            card.appendChild(reason);
          }
          logList.appendChild(card);
        }
      }

      function setStatValue(node, num, tone) {
        const n = Number(num) || 0;
        node.textContent = String(n);
        if (n > 0 && tone) node.setAttribute('data-tone', tone);
        else node.removeAttribute('data-tone');
      }

      function applyStatus(data) {
        if (!data || !data.config) return;
        const cfg = data.config;
        currentConfig = cfg;
        setSwitchVisual(toggleFuse, trackFuse, Boolean(cfg.enableDestructiveFuse));
        setSwitchVisual(toggleReview, trackReview, Boolean(cfg.reviewOnAnyDelete));
        setSwitchVisual(toggleUnattended, trackUnattended, Boolean(cfg.unattendedMode));
        renderPosture(cfg);

        if (!modelFormDirty) {
          customModel.value = cfg.model || 'codex-auto-review';
          selectedEffort = cfg.effort || 'low';
          timeoutInput.value = String(cfg.reviewTimeoutSeconds || 60);
          syncChipSelection();
        }

        const stats = data.stats || {};
        setStatValue(statFuse, stats.fuseBlocked, 'trip');
        setStatValue(statAllow, stats.modelAllowed, 'armed');
        setStatValue(statAsk, stats.modelEscalated, 'caution');
        setStatValue(statUnattended, stats.unattendedDenied, 'trip');

        reviewerState.textContent = '审查进程：' + (data.guardianRunning ? '热启动待命中' : '按需启动') + ' · 当前模型 ' + (cfg.model || 'codex-auto-review') + ' (' + (cfg.effort || 'low') + ')';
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
            authDot.setAttribute('data-tone', 'trip');
            authText.textContent = '侧栏接口错误 (' + res.status + ')';
            return;
          }
          const data = await res.json();
          applyStatus(data);
          if (!data.auth && !authRetryScheduled) {
            authRetryScheduled = true;
            setTimeout(() => { authRetryScheduled = false; void fetchStatus(); }, 800);
          }
        } catch {
          authDot.setAttribute('data-tone', 'trip');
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
          showNotice(feedbackEl, okMsg, 'armed');
          await fetchStatus();
        } catch (err) {
          showNotice(feedbackEl, '保存失败：' + (err.message || err), 'trip');
          await fetchStatus();
        }
      }

      toggleFuse.addEventListener('click', () => {
        if (!currentConfig) return;
        void patchConfig({ enableDestructiveFuse: !currentConfig.enableDestructiveFuse }, toggleFeedback, '已更新：高危递归删除硬熔断');
      });
      toggleReview.addEventListener('click', () => {
        if (!currentConfig) return;
        void patchConfig({ reviewOnAnyDelete: !currentConfig.reviewOnAnyDelete }, toggleFeedback, '已更新：涉及删除交审查模型');
      });
      toggleUnattended.addEventListener('click', () => {
        if (!currentConfig) return;
        void patchConfig({ unattendedMode: !currentConfig.unattendedMode }, toggleFeedback, '已更新：无人值守模式');
      });

      saveModelBtn.addEventListener('click', async () => {
        saveModelBtn.disabled = true;
        try {
          const chosenModel = customModel.value.trim() || 'codex-auto-review';
          const timeoutVal = Number(timeoutInput.value);
          modelFormDirty = false;
          await patchConfig(
            { model: chosenModel, effort: selectedEffort, reviewTimeoutSeconds: timeoutVal },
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
            authDot.setAttribute('data-tone', 'trip');
            authText.textContent = '认证检测失败 (' + res.status + ')';
            return;
          }
          if (data.auth) renderAuth(data.auth);
        } finally {
          checkAuthBtn.disabled = false;
        }
      });

      async function runRuleTest() {
        const command = testInput.value.trim();
        if (!command) {
          showNotice(testResult, '请输入要测试的命令。', 'caution');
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
            showNotice(testResult, '【Layer 1 硬熔断拦截】规则：' + r.code + ' — ' + r.reason, 'trip');
          } else if (r.action === 'review_delete') {
            showNotice(testResult, '【Layer 2 触发模型审查】规则：' + r.code + '（' + r.detail + '）— 将交给 Codex 审查模型判断。', 'caution');
          } else {
            showNotice(testResult, '【快速直通】未检测到删除操作，零延迟放行（遵循 Antigravity 原生规则）。', 'armed');
          }
        } catch (err) {
          showNotice(testResult, '检测失败：' + (err.message || err), 'trip');
        }
      }

      testBtn.addEventListener('click', () => { void runRuleTest(); });
      testInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          void runRuleTest();
        }
      });

      function isSafeRepoUrl(u) {
        return typeof u === 'string' && u.startsWith(RELEASE_PREFIX);
      }

      function renderUpdateProgress(st) {
        if (!st || !st.status || st.status === 'idle') return;
        const map = {
          preparing: { text: '正在准备更新并读取 Release 元信息…', tone: 'caution' },
          downloading: { text: '正在从固定仓库下载 ' + (st.packageName || '更新包') + '…', tone: 'caution' },
          verifying: { text: '正在进行 SHA256SUMS.txt 与 GitHub API digest 双重校验…', tone: 'caution' },
          installing: { text: '正在备份旧版并安全替换文件（保留 plugin_data）…', tone: 'caution' },
          completed: {
            text: '更新完成：v' + (st.targetVersion || '')
              + '（已校验 SHA-256：' + (st.verifiedSha256 ? st.verifiedSha256.slice(0, 16) + '…' : 'OK')
              + (st.reusedBinary ? '，已复用本地审查引擎未重下 45 MB' : '')
              + '）。请刷新/重启 Antigravity 或重新启用插件以加载新版界面；Hook 下次命令即生效。',
            tone: 'armed',
          },
          failed: { text: '更新已中止（未破坏原安装）：' + (st.error || '未知错误'), tone: 'trip' },
        };
        const info = map[st.status] || { text: st.status, tone: '' };
        showNotice(updateFeedback, info.text, info.tone);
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
        showNotice(updateFeedback, '正在查询 GitHub Releases…', 'caution');
        try {
          const res = await sidecarFetch('/api/update/check', { method: 'POST', body: '{}' });
          const data = await res.json().catch(() => ({}));
          if (!res.ok) throw new Error(data.error || '检查失败');
          if (data.status === 'current') {
            pendingUpdate = null;
            showNotice(updateFeedback, '当前已是最新版本（v' + data.currentVersion + '，远端最新 v' + data.latestVersion + '）。', 'armed');
            return;
          }
          if (data.status !== 'available') {
            pendingUpdate = null;
            showNotice(updateFeedback, data.error || '检查更新失败。', 'trip');
            return;
          }
          pendingUpdate = data;
          showNotice(updateFeedback, '发现新版本：v' + data.latestVersion + '（当前 v' + data.currentVersion + '）', 'caution');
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
          showNotice(updateFeedback, '检查更新失败：' + (err.message || err), 'trip');
        } finally {
          checkUpdateBtn.disabled = false;
        }
      });

      installUpdateBtn.addEventListener('click', async () => {
        if (!pendingUpdate || !pendingUpdate.tag) return;
        installUpdateBtn.disabled = true;
        checkUpdateBtn.disabled = true;
        showNotice(updateFeedback, '正在启动更新与 SHA-256 校验…', 'caution');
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
          showNotice(updateFeedback, '更新启动失败：' + (err.message || err), 'trip');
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
