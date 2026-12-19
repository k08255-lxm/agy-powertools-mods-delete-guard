import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { evaluateDestructiveFuse, detectAnyDelete, inspectToolPayload, isRootPath } from '../lib/detector.mjs';
import { DEFAULT_CONFIG, readConfig, updateConfig } from '../lib/config.mjs';
import { readAuditSummary } from '../lib/audit.mjs';
import { buildGuardianContext } from '../lib/transcript.mjs';
import { checkGuardianAuth, mapAssessmentToDecision, mapReviewErrorToDecision, verifyGuardianBinary } from '../lib/guardian.mjs';
import { evaluateHookPayload } from '../lib/engine.mjs';
import { resolvePaths } from '../lib/paths.mjs';
import { startSidecar } from '../sidecars/guard/main.mjs';

let passed = 0;
async function test(name, fn) {
  await fn();
  passed++;
  console.log(`  PASS  ${name}`);
}

console.log('Running Delete Guard (agy-powertools-mods-delete-guard) test suite...');

// 1. Layer 1: Hard Destructive Fuse (ported from DestructiveCommandGuardTests.cs + POSIX/home hardening)
await test('Layer 1 blocks cmd /c and /k recursive deletes (including glued, @, exe, drive-prefix, chained)', () => {
  const mustBlock = [
    'cmd /c rd /s /q C:\\temp\\foo',
    'cmd /k rmdir /s /q C:\\temp\\foo',
    'cmd.exe /c del /s /q C:\\temp\\foo',
    'C:\\Windows\\System32\\cmd.exe /c erase /s C:\\temp\\foo',
    'cmd /c rd/s/q C:\\temp\\foo',
    'cmd /c @rd/s/q C:\\temp\\foo',
    'cmd /c Z:rmdir.exe /s /q Z:\\temp\\foo',
    'cmd /c "echo hi && rd /s /q C:\\temp\\foo"',
    'cmd /c "echo hi || del /f /s /q C:\\temp\\foo"',
    'cmd /c \\"rd /s /q C:\\temp\\foo\\"',
    '& cmd /c "rmdir /s /q C:\\temp\\foo"',
  ];
  for (const cmd of mustBlock) {
    const hit = evaluateDestructiveFuse(cmd);
    assert.equal(hit?.code, 'cmd_recursive_delete', `Expected cmd_recursive_delete for: ${cmd}`);
  }
});

await test('Layer 1 blocks dynamic-variable / expression recursive deletes', () => {
  const mustBlock = [
    'Remove-Item $targetDir -Recurse -Force',
    'Remove-Item -LiteralPath "$targetDir" -Recurse',
    'Remove-Item -Path:$targetDir -Recurse',
    'Remove-Item (Join-Path $root "build") -Recurse -Force',
    'rm -r "$dir"',
    'rm -rf $dir',
    'rm -fr "${dir}/sub"',
    'rm --recursive $dir',
    'ri -rec $p',
    'Microsoft.PowerShell.Management\\Remove-Item $dir -Recurse',
    'Re`move-Item $dir -Recurse',
    '& { Remove-Item $dir -Recurse }',
    'rd /s /q $dir',
  ];
  for (const cmd of mustBlock) {
    const hit = evaluateDestructiveFuse(cmd);
    assert.equal(hit?.code, 'dynamic_recursive_delete', `Expected dynamic_recursive_delete for: ${cmd}`);
  }
});

await test('Layer 1 blocks drive/UNC/root/home recursive deletes', () => {
  const mustBlock = [
    'Remove-Item C:\\ -Recurse -Force',
    'Remove-Item C:/ -Recurse',
    'Remove-Item Z: -Recurse',
    'Remove-Item \\\\?\\Z:\\ -Recurse',
    'Remove-Item \\\\server\\share -Recurse',
    'Remove-Item \\\\?\\UNC\\server\\share\\* -Recurse',
    'Remove-Item C:\\* -Recurse',
    'Remove-Item C:\\*.* -Recurse',
    'Remove-Item C:\\foo\\.. -Recurse',
    'Remove-Item / -Recurse',
    'Remove-Item \\ -Recurse',
    'rm -rf /',
    'rm -rf /*',
    'rm -rf ~',
    'rm -rf ~/',
    'rm -rf ~/*',
    'Remove-Item ~\\ -Recurse',
    'Remove-Item -LiteralPath:C:\\ -Recurse -WhatIf:$false',
  ];
  for (const cmd of mustBlock) {
    const hit = evaluateDestructiveFuse(cmd);
    assert.equal(hit?.code, 'disk_root_recursive_delete', `Expected disk_root_recursive_delete for: ${cmd}`);
  }
  assert.equal(isRootPath('~/subdir'), false);
  assert.equal(isRootPath('C:\\temp\\foo'), false);
});

await test('Layer 1 skips -WhatIf, comments, quoted text, stored script blocks, non-path filters, and literal subdirs', () => {
  const mustNotFuse = [
    'Remove-Item C:\\ -Recurse -WhatIf',
    'Remove-Item $dir -Recurse -WhatIf:$true',
    'Remove-Item $dir -Recurse -wi',
    '# Remove-Item C:\\ -Recurse',
    '<# cmd /c rd /s /q C:\\ #> Get-ChildItem',
    'Write-Output "Remove-Item C:\\ -Recurse"',
    "echo 'cmd /c rd /s /q C:\\'",
    '$sb = { Remove-Item $dir -Recurse }',
    'Remove-Item C:\\temp\\foo -Recurse -Force',
    'Remove-Item -LiteralPath C:\\temp\\foo -Filter $pattern -Recurse',
    'rm -rf ./dist',
    'cmd /c echo hello',
    'cmd /c del C:\\temp\\single.txt',
    'Remove-Item C:\\temp\\foo -Recurse:$false',
  ];
  for (const cmd of mustNotFuse) {
    const hit = evaluateDestructiveFuse(cmd);
    assert.equal(hit, null, `Unexpected fuse block for: ${cmd} -> ${JSON.stringify(hit)}`);
  }
});

// 2. Layer 2: Broad Delete Detection
await test('Layer 2 catches non-fuse deletes and skips dry-runs & safe commands', () => {
  const mustReview = [
    ['Remove-Item C:\\temp\\foo -Recurse -Force', 'delete_command'],
    ['Remove-Item ./tmp.log', 'delete_command'],
    ['rm ./tmp.log', 'delete_command'],
    ['del C:\\temp\\a.txt', 'delete_command'],
    ['cmd /c del C:\\temp\\a.txt', 'cmd_delete'],
    ['git clean -fd', 'git_clean_force'],
    ['git -C repo clean -fdx', 'git_clean_force'],
    ['git rm src/old.js', 'git_rm'],
    ['robocopy src dst /mir', 'robocopy_purge'],
    ['robocopy src dst /purge', 'robocopy_purge'],
    ['python -c "import shutil; shutil.rmtree(\'build\')"', 'python_delete'],
    ['python3 -c "import os; os.remove(\'a.txt\')"', 'python_delete'],
    ['node -e "require(\'fs\').rmSync(\'dist\', {recursive:true})"', 'node_delete'],
    ['[System.IO.File]::Delete("C:\\temp\\a.txt")', 'dotnet_delete'],
    ['unlink foo.txt', 'posix_delete'],
    ['find ./tmp -name "*.log" -delete', 'find_delete'],
    ['pwsh -Command "Remove-Item ./foo"', 'subshell_delete'],
    ['bash -c "rm -rf ./dist"', 'subshell_delete'],
  ];
  for (const [cmd, expectedCode] of mustReview) {
    const hit = detectAnyDelete(cmd);
    assert.equal(hit?.code, expectedCode, `Expected Layer 2 ${expectedCode} for: ${cmd}, got ${JSON.stringify(hit)}`);
  }

  const mustPass = [
    'git status',
    'git clean -n',
    'git clean -nd',
    'git rm --cached secret.txt',
    'robocopy src dst /mir /l',
    'Remove-Item ./tmp.log -WhatIf',
    'pytest -q',
    'npm run build',
    'Get-ChildItem -Path C:\\temp',
    '# rm -rf ./dist',
    'echo "Remove-Item ./tmp.log"',
    'python -c "print(1 + 2)"',
    'node -e "console.log(123)"',
  ];
  for (const cmd of mustPass) {
    const hit = detectAnyDelete(cmd);
    assert.equal(hit, null, `Expected Layer 2 pass for: ${cmd}, got ${JSON.stringify(hit)}`);
  }
});

await test('inspectToolPayload covers run_command, mcp_agy-fast_fast_run_checks, and mcp_agy-fast_fast_apply_edits', () => {
  const r1 = inspectToolPayload({
    toolCall: {
      name: 'mcp_agy-fast_fast_run_checks',
      args: { commands: [{ name: 'ok', command: 'git status' }, { name: 'bad', command: 'rm -rf C:\\' }] },
    },
  }, DEFAULT_CONFIG);
  assert.equal(r1.action, 'fuse_deny');

  const r2 = inspectToolPayload({
    toolCall: {
      name: 'mcp_agy-fast_fast_apply_edits',
      args: { edits: [], verify: 'git clean -fd' },
    },
  }, DEFAULT_CONFIG);
  assert.equal(r2.action, 'review_delete');
  assert.equal(r2.code, 'git_clean_force');

  const r3 = inspectToolPayload({
    toolCall: {
      name: 'mcp_agy-fast_fast_apply_edits',
      args: { edits: [{ path: 'a.js', hunks: [] }] },
    },
  }, DEFAULT_CONFIG);
  assert.equal(r3.action, 'pass');
});

// 3. Decision mapping (allow preserves native ask/deny; deny -> force_ask vs unattended deny)
await test('Decision mapping handles allow, deny + attended (force_ask), deny + unattended (deny), and errors', () => {
  const allow = mapAssessmentToDecision({ outcome: 'allow', risk_level: 'low', user_authorization: 'high', rationale: 'Requested cleanup' }, { unattendedMode: false });
  assert.equal(allow.decision, 'allow');
  assert.equal('permissionOverrides' in allow, false);

  const denyAsk = mapAssessmentToDecision({ outcome: 'deny', risk_level: 'high', user_authorization: 'low', rationale: 'Not requested' }, { unattendedMode: false });
  assert.equal(denyAsk.decision, 'force_ask');
  assert.equal(denyAsk.kind, 'model_denied_ask');

  const denyUnattended = mapAssessmentToDecision({ outcome: 'deny', risk_level: 'high', user_authorization: 'low', rationale: 'Not requested' }, { unattendedMode: true });
  assert.equal(denyUnattended.decision, 'deny');
  assert.equal(denyUnattended.kind, 'model_denied_unattended');

  const errAsk = mapReviewErrorToDecision('timeout', { unattendedMode: false });
  assert.equal(errAsk.decision, 'force_ask');

  const errUnattended = mapReviewErrorToDecision('timeout', { unattendedMode: true });
  assert.equal(errUnattended.decision, 'deny');
});

// 4. Subagent parent transcript inheritance (scoped & nested, matching upstream Astra hardening)
await test('buildGuardianContext inherits USER_EXPLICIT instructions safely with delegationChain and rejects ambiguous/spoofed ancestors', () => {
  const tmpBrain = mkdtempSync(join(tmpdir(), 'dg-brain-'));
  try {
    const rootId = '11111111-1111-4111-8111-111111111111';
    const childId = '22222222-2222-4222-8222-222222222222';
    const grandId = '33333333-3333-4333-8333-333333333333';
    const spoofId = '44444444-4444-4444-8444-444444444444';
    const makeTranscript = (id, lines) => {
      const logs = join(tmpBrain, id, '.system_generated', 'logs');
      mkdirSync(logs, { recursive: true });
      const file = join(logs, 'transcript.jsonl');
      writeFileSync(file, lines.map((obj) => JSON.stringify(obj)).join('\n') + '\n', 'utf8');
      return file;
    };

    const rootTask = {
      step_index: 0,
      type: 'USER_INPUT',
      source: 'USER_EXPLICIT',
      created_at: '2026-12-19T07:30:00Z',
      content: '<USER_REQUEST>\nDelete the stale dist folder inside project.\n</USER_REQUEST>',
    };
    const rootTranscript = makeTranscript(rootId, [rootTask]);

    const childInit = `The following is a <SYSTEM_MESSAGE> not actually sent by the user.\n\n<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-19T07:37:15Z sender=${rootId} priority=MESSAGE_PRIORITY_HIGH content=Clean dist/ only.\n</SYSTEM_MESSAGE>`;
    const childTranscript = makeTranscript(childId, [
      { step_index: 0, type: 'SYSTEM_MESSAGE', source: 'SYSTEM', content: childInit },
    ]);

    const grandInit = `<SYSTEM_MESSAGE>\n[Message] timestamp=2026-12-19T07:40:00Z sender=${childId} priority=MESSAGE_PRIORITY_HIGH content=Remove dist/old.js only.\n</SYSTEM_MESSAGE>`;
    const grandTranscript = makeTranscript(grandId, [
      { step_index: 0, type: 'SYSTEM_MESSAGE', source: 'SYSTEM', content: grandInit },
    ]);

    // Single-hop child
    const childCtx = buildGuardianContext({ conversationId: childId, transcriptPath: childTranscript, stepIdx: 1 });
    assert.equal(childCtx.authorizationSource, 'parent_transcript');
    assert.deepEqual(childCtx.userInstructions, [{ position: 1, text: 'Delete the stale dist folder inside project.' }]);
    assert.deepEqual(childCtx.delegationChain, [childInit]);

    // Nested grandchild (2-hop delegation chain in ancestor -> child order)
    const grandCtx = buildGuardianContext({ conversationId: grandId, transcriptPath: grandTranscript, stepIdx: 1 });
    assert.equal(grandCtx.authorizationSource, 'parent_transcript');
    assert.deepEqual(grandCtx.delegationChain, [childInit, grandInit]);

    // Reject ambiguous ancestor: timestamp after delegation, second user turn
    writeFileSync(rootTranscript, JSON.stringify({ ...rootTask, created_at: '2026-12-19T07:50:00Z' }) + '\n', 'utf8');
    assert.equal(buildGuardianContext({ conversationId: childId, transcriptPath: childTranscript, stepIdx: 1 }).authorizationSource, 'missing_user_input');

    writeFileSync(rootTranscript, [
      JSON.stringify(rootTask),
      JSON.stringify({ step_index: 2, type: 'USER_INPUT', source: 'USER_EXPLICIT', content: 'Stop.' }),
    ].join('\n') + '\n', 'utf8');
    assert.equal(buildGuardianContext({ conversationId: childId, transcriptPath: childTranscript, stepIdx: 1 }).authorizationSource, 'missing_user_input');

    // Restore valid root, then verify spoofed MODEL row or unrelated UUID is never inherited
    writeFileSync(rootTranscript, JSON.stringify(rootTask) + '\n', 'utf8');
    const spoofTranscript = makeTranscript(spoofId, [
      { step_index: 0, type: 'SYSTEM_MESSAGE', source: 'MODEL', content: childInit },
    ]);
    const spoofCtx = buildGuardianContext({ conversationId: spoofId, transcriptPath: spoofTranscript, stepIdx: 1 });
    assert.equal(spoofCtx.authorizationSource, 'missing_user_input');
    assert.equal(spoofCtx.delegationChain, null);
  } finally {
    rmSync(tmpBrain, { recursive: true, force: true });
  }
});

// 5. End-to-end hook + Sidecar Web UI & warm internal review IPC
await test('Sidecar HTTP auth, live settings toggle, rule tester, and warm /internal/review E2E', async () => {
  const tempData = mkdtempSync(join(tmpdir(), 'dg-data-'));
  const webToken = 'test-secret-token-12345';
  const testEnv = {
    ...process.env,
    DELETE_GUARD_DATA_DIR: tempData,
    ANTIGRAVITY_SIDECAR_WEB_PORT: '0', // not started when 0, let's pick a free port below
  };

  // Pick a random high port for web UI test
  const webPort = 43000 + Math.floor(Math.random() * 10000);
  testEnv.ANTIGRAVITY_SIDECAR_WEB_PORT = String(webPort);
  testEnv.ANTIGRAVITY_SIDECAR_UI_TOKEN = webToken;

  let mockOutcome = 'deny';
  const mockGuardian = {
    isRunning: () => true,
    stop: async () => {},
    review: async (_payload, _match, cfg) => ({
      ...mapAssessmentToDecision({
        outcome: mockOutcome,
        risk_level: mockOutcome === 'allow' ? 'low' : 'high',
        user_authorization: mockOutcome === 'allow' ? 'high' : 'low',
        rationale: mockOutcome === 'allow' ? 'User requested cleanup' : 'Unrequested delete',
      }, cfg),
      elapsedMs: 12,
      model: cfg.model,
      effort: cfg.effort,
    }),
  };

  const sidecar = await startSidecar({ env: testEnv, reviewClient: mockGuardian });
  try {
    // 401 without token
    const unauth = await fetch(`http://127.0.0.1:${webPort}/api/status`);
    assert.equal(unauth.status, 401);

    // 200 with token
    const authRes = await fetch(`http://127.0.0.1:${webPort}/api/status`, {
      headers: { 'x-sidecar-token': webToken },
    });
    assert.equal(authRes.status, 200);
    const statusJson = await authRes.json();
    assert.equal(statusJson.config.enableDestructiveFuse, true);
    assert.equal(statusJson.config.reviewOnAnyDelete, true);
    assert.equal(statusJson.config.unattendedMode, false);

    // E2E hook -> non-delete -> fast allow
    const fast = await evaluateHookPayload({
      toolCall: { name: 'run_command', args: { CommandLine: 'git status' } },
    }, { env: testEnv });
    assert.deepEqual(fast, { decision: 'allow' });

    // E2E hook -> Layer 1 fuse -> deny
    const fused = await evaluateHookPayload({
      toolCall: { name: 'run_command', args: { CommandLine: 'Remove-Item $dir -Recurse' } },
    }, { env: testEnv });
    assert.equal(fused.decision, 'deny');

    // E2E hook -> Layer 2 delete via warm Sidecar -> model deny -> attended force_ask
    const escalated = await evaluateHookPayload({
      toolCall: { name: 'run_command', args: { CommandLine: 'Remove-Item ./foo.txt' } },
    }, { env: testEnv });
    assert.equal(escalated.decision, 'force_ask');

    // Flip unattendedMode=true via Web UI API
    const patchRes = await fetch(`http://127.0.0.1:${webPort}/api/config`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-sidecar-token': webToken },
      body: JSON.stringify({ unattendedMode: true }),
    });
    assert.equal(patchRes.status, 200);
    assert.equal(readConfig(testEnv).unattendedMode, true);

    // E2E hook -> Layer 2 delete via warm Sidecar -> model deny -> unattended deny!
    const denied = await evaluateHookPayload({
      toolCall: { name: 'run_command', args: { CommandLine: 'Remove-Item ./foo.txt' } },
    }, { env: testEnv });
    assert.equal(denied.decision, 'deny');

    // Switch mock model outcome to allow -> plain allow (no permissionOverrides)
    mockOutcome = 'allow';
    const allowed = await evaluateHookPayload({
      toolCall: { name: 'run_command', args: { CommandLine: 'Remove-Item ./foo.txt' } },
    }, { env: testEnv });
    assert.equal(allowed.decision, 'allow');
    assert.equal('permissionOverrides' in allowed, false);

    // Verify audit counts recorded all 4 events
    const audit = readAuditSummary(20, testEnv);
    assert.equal(audit.stats.fuseBlocked, 1);
    assert.equal(audit.stats.modelEscalated, 1);
    assert.equal(audit.stats.unattendedDenied, 1);
    assert.equal(audit.stats.modelAllowed, 1);

    // Verify disabling switches works
    updateConfig({ enableDestructiveFuse: false, reviewOnAnyDelete: false }, testEnv);
    const bypassed = await evaluateHookPayload({
      toolCall: { name: 'run_command', args: { CommandLine: 'Remove-Item C:\\ -Recurse' } },
    }, { env: testEnv });
    assert.deepEqual(bypassed, { decision: 'allow' });
  } finally {
    await sidecar.close();
    rmSync(tempData, { recursive: true, force: true });
  }
});

// 6. Bundled native binary integrity & Codex auth check
await test('Bundled native/ag-guardian-host.exe SHA-256 verification and --check-auth work standalone', async () => {
  const paths = resolvePaths();
  const info = verifyGuardianBinary(paths);
  assert.equal(info.protocol, 'ag-guardian-v5');
  assert.equal(info.sha256.length, 64);

  const auth = await checkGuardianAuth(process.env, DEFAULT_CONFIG);
  assert.equal(auth.ok, true, `Expected ~/.codex credentials_found, got: ${JSON.stringify(auth)}`);
  assert.equal(auth.status, 'credentials_found');
});

console.log(`\nAll ${passed} test groups passed!`);
