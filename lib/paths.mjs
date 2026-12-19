import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const PLUGIN_ID = 'agy-powertools-mods-delete-guard';
export const PLUGIN_VERSION = '1.0.1';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export const PLUGIN_ROOT = resolve(__dirname, '..');

export function resolveAppDataDir(env = process.env) {
  if (env.ANTIGRAVITY_APP_DATA_DIR && env.ANTIGRAVITY_APP_DATA_DIR.trim()) {
    return resolve(env.ANTIGRAVITY_APP_DATA_DIR.trim());
  }
  const home = env.USERPROFILE || env.HOME || homedir();
  return join(home, '.gemini', 'antigravity');
}

export function resolveDataDir(env = process.env) {
  if (env.DELETE_GUARD_DATA_DIR && env.DELETE_GUARD_DATA_DIR.trim()) {
    return resolve(env.DELETE_GUARD_DATA_DIR.trim());
  }
  return join(resolveAppDataDir(env), 'plugin_data', PLUGIN_ID);
}

export function resolveCodexHome(env = process.env) {
  if (env.DELETE_GUARD_CODEX_HOME && env.DELETE_GUARD_CODEX_HOME.trim()) {
    return resolve(env.DELETE_GUARD_CODEX_HOME.trim());
  }
  if (env.CODEX_HOME && env.CODEX_HOME.trim()) {
    return resolve(env.CODEX_HOME.trim());
  }
  const home = env.USERPROFILE || env.HOME || homedir();
  return join(home, '.codex');
}

export function resolvePaths(env = process.env) {
  const dataDir = resolveDataDir(env);
  const logsDir = join(dataDir, 'logs');
  const nativeDir = join(PLUGIN_ROOT, 'native');
  return {
    pluginId: PLUGIN_ID,
    pluginRoot: PLUGIN_ROOT,
    appDataDir: resolveAppDataDir(env),
    dataDir,
    configPath: join(dataDir, 'config.json'),
    runtimePath: join(dataDir, 'runtime.json'),
    logsDir,
    eventsLogPath: join(logsDir, 'events.jsonl'),
    guardianWorkspaceDir: join(dataDir, 'guardian-workspace'),
    nativeDir,
    guardianExePath: join(nativeDir, 'ag-guardian-host.exe'),
    guardianSourcePath: join(nativeDir, 'SOURCE.json'),
    codexHome: resolveCodexHome(env),
  };
}
