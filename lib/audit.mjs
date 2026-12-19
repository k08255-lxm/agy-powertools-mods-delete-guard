import { appendFileSync, existsSync, mkdirSync, readFileSync, renameSync, statSync, unlinkSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { resolvePaths } from './paths.mjs';

const MAX_LOG_BYTES = 2 * 1024 * 1024;
const MAX_STORED_COMMAND = 400;
const MAX_STORED_REASON = 600;

function clip(value, maxLen) {
  if (typeof value !== 'string') return '';
  if (value.length <= maxLen) return value;
  return value.slice(0, maxLen) + '…';
}

export function appendAuditEvent(event, env = process.env) {
  const { eventsLogPath } = resolvePaths(env);
  try {
    mkdirSync(dirname(eventsLogPath), { recursive: true });
    if (existsSync(eventsLogPath)) {
      const size = statSync(eventsLogPath).size;
      if (size > MAX_LOG_BYTES) {
        const rotated = `${eventsLogPath}.1`;
        try { unlinkSync(rotated); } catch {}
        try { renameSync(eventsLogPath, rotated); } catch {}
      }
    }
    const entry = {
      at: new Date().toISOString(),
      kind: String(event.kind || 'unknown'),
      decision: String(event.decision || 'allow'),
      rule: String(event.rule || ''),
      tool: String(event.tool || ''),
      command: clip(event.command || '', MAX_STORED_COMMAND),
      reason: clip(event.reason || '', MAX_STORED_REASON),
      riskLevel: event.riskLevel || null,
      userAuthorization: event.userAuthorization || null,
      model: event.model || null,
      effort: event.effort || null,
      elapsedMs: typeof event.elapsedMs === 'number' ? Math.round(event.elapsedMs) : null,
      unattendedMode: typeof event.unattendedMode === 'boolean' ? event.unattendedMode : null,
      conversationId: event.conversationId || null,
      usage: event.usage || null,
    };
    appendFileSync(eventsLogPath, JSON.stringify(entry) + '\n', 'utf8');
  } catch {
    // Audit logging must never break or fail-open a safety hook.
  }
}

export function readAuditSummary(limit = 30, env = process.env) {
  const { eventsLogPath } = resolvePaths(env);
  const emptyStats = {
    todayTotal: 0,
    fuseBlocked: 0,
    modelAllowed: 0,
    modelEscalated: 0,
    unattendedDenied: 0,
    reviewErrors: 0,
  };
  if (!existsSync(eventsLogPath)) {
    return { stats: emptyStats, recent: [] };
  }
  let raw = '';
  try {
    raw = readFileSync(eventsLogPath, 'utf8');
  } catch {
    return { stats: emptyStats, recent: [] };
  }
  const lines = raw.split(/\r?\n/).filter(Boolean);
  const todayPrefix = new Date().toISOString().slice(0, 10);
  const stats = { ...emptyStats };
  const parsed = [];

  for (const line of lines) {
    let item;
    try { item = JSON.parse(line); } catch { continue; }
    parsed.push(item);
    if (typeof item.at === 'string' && item.at.startsWith(todayPrefix)) {
      stats.todayTotal++;
      if (item.kind === 'fuse_denied') stats.fuseBlocked++;
      else if (item.kind === 'model_allowed') stats.modelAllowed++;
      else if (item.kind === 'model_denied_ask') stats.modelEscalated++;
      else if (item.kind === 'model_denied_unattended') stats.unattendedDenied++;
      else if (item.kind === 'review_error_ask' || item.kind === 'review_error_unattended') stats.reviewErrors++;
    }
  }

  const recent = parsed.slice(-Math.max(1, Math.min(100, limit))).reverse();
  return { stats, recent };
}

export function clearAuditLog(env = process.env) {
  const { eventsLogPath } = resolvePaths(env);
  try {
    mkdirSync(dirname(eventsLogPath), { recursive: true });
    writeFileSync(eventsLogPath, '', 'utf8');
  } catch {}
}
