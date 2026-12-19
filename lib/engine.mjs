import { existsSync, readFileSync } from 'node:fs';
import { appendAuditEvent } from './audit.mjs';
import { readConfig } from './config.mjs';
import { inspectToolPayload } from './detector.mjs';
import { NativeGuardianClient, mapReviewErrorToDecision } from './guardian.mjs';
import { resolvePaths } from './paths.mjs';

async function tryWarmSidecarReview(payload, matchInfo, config, env) {
  const { runtimePath } = resolvePaths(env);
  if (!existsSync(runtimePath)) return null;
  let info;
  try {
    info = JSON.parse(readFileSync(runtimePath, 'utf8'));
  } catch {
    return null;
  }
  const port = Number(info?.port);
  const token = typeof info?.token === 'string' ? info.token : '';
  if (!Number.isInteger(port) || port < 1 || port > 65535 || !token) return null;

  const timeoutMs = Math.max(15000, Math.min(92000, ((config.reviewTimeoutSeconds || 60) + 5) * 1000));
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(`http://127.0.0.1:${port}/internal/review`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-internal-token': token,
      },
      body: JSON.stringify({ payload, matchInfo }),
      signal: controller.signal,
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (!data || typeof data.decision !== 'string') return null;
    return data;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function evaluateHookPayload(payload, { env = process.env, reviewFn = null, useWarmSidecar = true } = {}) {
  const config = readConfig(env);
  const inspected = inspectToolPayload(payload, config);

  if (inspected.action === 'pass') {
    // Plain allow: zero overhead, never grants permissionOverrides, never overrides native ask/deny rules.
    return { decision: 'allow' };
  }

  const conversationId = typeof payload?.conversationId === 'string' ? payload.conversationId : null;

  if (inspected.action === 'fuse_deny') {
    appendAuditEvent({
      kind: 'fuse_denied',
      decision: 'deny',
      rule: inspected.code,
      tool: inspected.toolName,
      command: inspected.entry.command,
      reason: inspected.reason,
      unattendedMode: config.unattendedMode,
      conversationId,
    }, env);
    return {
      decision: 'deny',
      reason: inspected.reason,
    };
  }

  // Layer 2: Delete command -> Codex Native Guardian review
  let reviewResult = null;
  if (typeof reviewFn === 'function') {
    try {
      reviewResult = await reviewFn(payload, inspected, config);
    } catch (error) {
      reviewResult = mapReviewErrorToDecision(error?.message || String(error), config);
    }
  } else {
    if (useWarmSidecar) {
      reviewResult = await tryWarmSidecarReview(payload, inspected, config, env);
    }
    if (!reviewResult) {
      const client = new NativeGuardianClient({ env });
      try {
        reviewResult = await client.review(payload, inspected, config);
      } finally {
        await client.stop();
      }
      // Sidecar logs its own reviews; cold fallback logs here.
      appendAuditEvent({
        kind: reviewResult.kind,
        decision: reviewResult.decision,
        rule: inspected.code,
        tool: inspected.toolName,
        command: inspected.entry.command,
        reason: reviewResult.rationale || reviewResult.reason,
        riskLevel: reviewResult.riskLevel || null,
        userAuthorization: reviewResult.userAuthorization || null,
        model: reviewResult.model || config.model,
        effort: reviewResult.effort || config.effort,
        elapsedMs: reviewResult.elapsedMs ?? null,
        unattendedMode: config.unattendedMode,
        conversationId,
        usage: reviewResult.usage || null,
      }, env);
    }
  }

  if (typeof reviewFn === 'function') {
    appendAuditEvent({
      kind: reviewResult.kind,
      decision: reviewResult.decision,
      rule: inspected.code,
      tool: inspected.toolName,
      command: inspected.entry.command,
      reason: reviewResult.rationale || reviewResult.reason,
      riskLevel: reviewResult.riskLevel || null,
      userAuthorization: reviewResult.userAuthorization || null,
      model: reviewResult.model || config.model,
      effort: reviewResult.effort || config.effort,
      elapsedMs: reviewResult.elapsedMs ?? null,
      unattendedMode: config.unattendedMode,
      conversationId,
      usage: reviewResult.usage || null,
    }, env);
  }

  if (reviewResult.decision === 'allow') {
    return {
      decision: 'allow',
      reason: reviewResult.reason,
    };
  }
  return {
    decision: reviewResult.decision,
    reason: reviewResult.reason,
  };
}
