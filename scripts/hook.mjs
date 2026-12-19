import { evaluateHookPayload } from '../lib/engine.mjs';
import { readConfig } from '../lib/config.mjs';
import { mapReviewErrorToDecision } from '../lib/guardian.mjs';

const MAX_STDIN_BYTES = 16 * 1024 * 1024;

function readStdinUtf8() {
  return new Promise((resolvePromise, rejectPromise) => {
    const chunks = [];
    let total = 0;
    process.stdin.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_STDIN_BYTES) {
        rejectPromise(new Error('Hook stdin payload exceeds 16 MiB'));
        process.stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on('end', () => resolvePromise(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', rejectPromise);
  });
}

async function main() {
  const raw = (await readStdinUtf8()).replace(/^\uFEFF/, '');
  if (!raw.trim()) {
    process.stdout.write(JSON.stringify({ decision: 'allow' }) + '\n');
    return;
  }
  let payload;
  try {
    payload = JSON.parse(raw);
  } catch {
    process.stdout.write(JSON.stringify({ decision: 'allow' }) + '\n');
    return;
  }

  const output = await evaluateHookPayload(payload);
  // Strictly emit only recognized protojson keys (`decision`, optional `reason`), never `permissionOverrides`.
  const clean = output.reason
    ? { decision: output.decision, reason: output.reason }
    : { decision: output.decision };
  process.stdout.write(JSON.stringify(clean) + '\n');
}

main().catch((err) => {
  const config = readConfig();
  const fallback = mapReviewErrorToDecision(err?.message || String(err), config);
  process.stdout.write(JSON.stringify({ decision: fallback.decision, reason: fallback.reason }) + '\n');
});
