import { mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname } from 'node:path';
import { resolvePaths } from './paths.mjs';

export const ALLOWED_EFFORTS = Object.freeze(['low', 'medium', 'high', 'xhigh', 'max']);

export const PRESET_MODELS = Object.freeze([
  { id: 'codex-auto-review', label: 'codex-auto-review（默认轻量审查模型）' },
  { id: 'gpt-6-luna', label: 'gpt-6-luna' },
  { id: 'gpt-5.4-mini', label: 'gpt-5.4-mini' },
]);

export const DEFAULT_CONFIG = Object.freeze({
  version: 1,
  enableDestructiveFuse: true,
  reviewOnAnyDelete: true,
  unattendedMode: false,
  model: 'codex-auto-review',
  effort: 'low',
  reviewTimeoutSeconds: 60,
  proxy: '',
});

const MODEL_ID_RE = /^[A-Za-z0-9._:/-]{1,128}$/;

export function normalizeConfig(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const model = typeof src.model === 'string' && MODEL_ID_RE.test(src.model.trim())
    ? src.model.trim()
    : DEFAULT_CONFIG.model;
  const effortRaw = typeof src.effort === 'string' ? src.effort.trim().toLowerCase() : '';
  const effort = ALLOWED_EFFORTS.includes(effortRaw) ? effortRaw : DEFAULT_CONFIG.effort;
  const timeoutNum = Number(src.reviewTimeoutSeconds);
  const reviewTimeoutSeconds = Number.isFinite(timeoutNum)
    ? Math.max(10, Math.min(90, Math.round(timeoutNum)))
    : DEFAULT_CONFIG.reviewTimeoutSeconds;
  const proxy = typeof src.proxy === 'string' ? src.proxy.trim() : '';

  return {
    version: 1,
    enableDestructiveFuse: typeof src.enableDestructiveFuse === 'boolean'
      ? src.enableDestructiveFuse
      : DEFAULT_CONFIG.enableDestructiveFuse,
    reviewOnAnyDelete: typeof src.reviewOnAnyDelete === 'boolean'
      ? src.reviewOnAnyDelete
      : DEFAULT_CONFIG.reviewOnAnyDelete,
    unattendedMode: typeof src.unattendedMode === 'boolean'
      ? src.unattendedMode
      : DEFAULT_CONFIG.unattendedMode,
    model,
    effort,
    reviewTimeoutSeconds,
    proxy,
  };
}

export function validatePatch(patch) {
  if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
    throw new Error('配置补丁必须是 JSON 对象');
  }
  const clean = {};
  for (const [key, value] of Object.entries(patch)) {
    if (key === 'enableDestructiveFuse' || key === 'reviewOnAnyDelete' || key === 'unattendedMode') {
      if (typeof value !== 'boolean') throw new Error(`${key} 必须是布尔值`);
      clean[key] = value;
    } else if (key === 'model') {
      if (typeof value !== 'string' || !MODEL_ID_RE.test(value.trim())) {
        throw new Error('model 格式无效（仅允许 1-128 位字母、数字及 - _ . : /）');
      }
      clean.model = value.trim();
    } else if (key === 'effort') {
      const normalized = typeof value === 'string' ? value.trim().toLowerCase() : '';
      if (!ALLOWED_EFFORTS.includes(normalized)) {
        throw new Error(`effort 必须是 ${ALLOWED_EFFORTS.join(' / ')} 之一`);
      }
      clean.effort = normalized;
    } else if (key === 'reviewTimeoutSeconds') {
      const n = Number(value);
      if (!Number.isFinite(n) || n < 10 || n > 90) {
        throw new Error('reviewTimeoutSeconds 必须在 10 到 90 之间');
      }
      clean.reviewTimeoutSeconds = Math.round(n);
    } else if (key === 'proxy') {
      if (typeof value !== 'string') throw new Error('proxy 必须是字符串');
      clean.proxy = value.trim();
    } else {
      throw new Error(`未知配置项: ${key}`);
    }
  }
  if (Object.keys(clean).length === 0) {
    throw new Error('配置补丁不能为空');
  }
  return clean;
}

export function readConfig(env = process.env) {
  const { configPath } = resolvePaths(env);
  try {
    const text = readFileSync(configPath, 'utf8');
    return normalizeConfig(JSON.parse(text));
  } catch {
    return { ...DEFAULT_CONFIG };
  }
}

export function writeConfig(nextConfig, env = process.env) {
  const { configPath } = resolvePaths(env);
  const normalized = normalizeConfig(nextConfig);
  mkdirSync(dirname(configPath), { recursive: true });
  const tmpPath = `${configPath}.${randomUUID()}.tmp`;
  try {
    writeFileSync(tmpPath, JSON.stringify(normalized, null, 2) + '\n', 'utf8');
    renameSync(tmpPath, configPath);
  } catch (error) {
    try { unlinkSync(tmpPath); } catch {}
    throw error;
  }
  return normalized;
}

export function updateConfig(patch, env = process.env) {
  const clean = validatePatch(patch);
  const current = readConfig(env);
  return writeConfig({ ...current, ...clean }, env);
}
