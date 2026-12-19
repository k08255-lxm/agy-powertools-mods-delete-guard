import { readAuditSummary, clearAuditLog } from '../lib/audit.mjs';
import { readConfig, updateConfig } from '../lib/config.mjs';
import { inspectToolPayload } from '../lib/detector.mjs';
import { checkGuardianAuth } from '../lib/guardian.mjs';
import { resolvePaths } from '../lib/paths.mjs';

function parseBool(value, name) {
  const s = String(value ?? '').trim().toLowerCase();
  if (s === 'true' || s === '1' || s === 'on' || s === 'yes') return true;
  if (s === 'false' || s === '0' || s === 'off' || s === 'no') return false;
  throw new Error(`${name} 参数无效: ${value}（请使用 true 或 false）`);
}

function getFlag(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'status';

  if (cmd === 'status') {
    const config = readConfig();
    const audit = readAuditSummary(10);
    const paths = resolvePaths();
    console.log(JSON.stringify({ ok: true, config, stats: audit.stats, recent: audit.recent, paths: { dataDir: paths.dataDir, configPath: paths.configPath } }, null, 2));
    return;
  }

  if (cmd === 'check-auth') {
    const config = readConfig();
    const auth = await checkGuardianAuth(process.env, config);
    console.log(JSON.stringify({ ok: auth.ok, auth }, null, 2));
    process.exitCode = auth.ok ? 0 : 1;
    return;
  }

  if (cmd === 'set') {
    const patch = {};
    const fuse = getFlag(args, '--fuse');
    const reviewDelete = getFlag(args, '--review-delete');
    const unattended = getFlag(args, '--unattended');
    const model = getFlag(args, '--model');
    const effort = getFlag(args, '--effort');
    const timeout = getFlag(args, '--timeout');
    const proxy = getFlag(args, '--proxy');

    if (fuse !== undefined) patch.enableDestructiveFuse = parseBool(fuse, '--fuse');
    if (reviewDelete !== undefined) patch.reviewOnAnyDelete = parseBool(reviewDelete, '--review-delete');
    if (unattended !== undefined) patch.unattendedMode = parseBool(unattended, '--unattended');
    if (model !== undefined) patch.model = model;
    if (effort !== undefined) patch.effort = effort;
    if (timeout !== undefined) patch.reviewTimeoutSeconds = Number(timeout);
    if (proxy !== undefined) patch.proxy = proxy;

    const saved = updateConfig(patch);
    console.log(JSON.stringify({ ok: true, config: saved }, null, 2));
    return;
  }

  if (cmd === 'test') {
    const command = args.slice(1).join(' ');
    if (!command.trim()) {
      throw new Error('用法: node scripts/toggle.mjs test "<命令>"');
    }
    const config = readConfig();
    const result = inspectToolPayload({ toolCall: { name: 'run_command', args: { CommandLine: command } } }, config);
    console.log(JSON.stringify({ ok: true, command, config, result }, null, 2));
    return;
  }

  if (cmd === 'clear-logs') {
    clearAuditLog();
    console.log(JSON.stringify({ ok: true, cleared: true }, null, 2));
    return;
  }

  console.error('用法: node scripts/toggle.mjs <status|check-auth|set|test|clear-logs>');
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(JSON.stringify({ ok: false, error: err?.message || String(err) }));
  process.exitCode = 1;
});
