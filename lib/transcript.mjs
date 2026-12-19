import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, normalize, resolve } from 'node:path';

const MAX_TRANSCRIPT_BYTES = 32 * 1024 * 1024;
const MAX_HISTORY_BYTES = 96 * 1024;
const MAX_ITEM_TEXT_BYTES = 8 * 1024;
const MAX_PARENT_DEPTH = 4;

const UUID_RE = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi;
const USER_ENVELOPE_RE = /^<USER_REQUEST>\r?\n([\s\S]*?)\r?\n<\/USER_REQUEST>(?:\r?\n(?:<[A-Z][A-Z0-9_]*>\r?\n[\s\S]*?\r?\n<\/[A-Z][A-Z0-9_]*>\s*)+)?$/;

function clipUtf8(text, maxBytes) {
  if (typeof text !== 'string' || !text) return '';
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  let end = Math.min(text.length, maxBytes);
  while (end > 0 && Buffer.byteLength(text.slice(0, end), 'utf8') > maxBytes) {
    end = Math.floor(end * 0.85);
  }
  return text.slice(0, end) + '\n...[truncated]';
}

export function unwrapUserRequest(content) {
  if (typeof content !== 'string') return '';
  const match = USER_ENVELOPE_RE.exec(content);
  if (match && !match[1].includes('</USER_REQUEST>')) {
    return match[1];
  }
  return content;
}

function readTranscriptRows(transcriptPath) {
  if (!transcriptPath || typeof transcriptPath !== 'string' || !existsSync(transcriptPath)) {
    return [];
  }
  const st = statSync(transcriptPath);
  if (!st.isFile() || st.size > MAX_TRANSCRIPT_BYTES) {
    return [];
  }
  const raw = readFileSync(transcriptPath, 'utf8');
  const rows = [];
  let pos = 0;
  for (const line of raw.split('\n')) {
    pos++;
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const obj = JSON.parse(trimmed);
      if (obj && typeof obj === 'object' && !Array.isArray(obj)) {
        rows.push({ pos, row: obj });
      }
    } catch {
      // Ignore partial trailing line during concurrent append.
    }
  }
  return rows;
}

function isExplicitUserRow(row) {
  return row?.type === 'USER_INPUT' && row?.source === 'USER_EXPLICIT' && typeof row.content === 'string' && row.content.trim().length > 0;
}

function extractParentCandidateIds(rows, selfConversationId) {
  const candidates = [];
  const seen = new Set([String(selfConversationId || '').toLowerCase()]);
  for (const { row } of rows) {
    const texts = [];
    if (typeof row.content === 'string') texts.push(row.content);
    if (typeof row.sender === 'string') texts.push(row.sender);
    if (typeof row.parentConversationId === 'string') texts.push(row.parentConversationId);
    for (const text of texts) {
      for (const m of text.matchAll(UUID_RE)) {
        const id = m[0].toLowerCase();
        if (!seen.has(id)) {
          seen.add(id);
          candidates.push(id);
        }
      }
    }
  }
  return candidates;
}

function inferBrainRoot(transcriptPath, conversationId) {
  if (!transcriptPath) return null;
  const norm = normalize(resolve(transcriptPath));
  const parts = norm.split(/[\\/]/);
  const cidLower = String(conversationId || '').toLowerCase();
  const idx = parts.findIndex(p => p.toLowerCase() === cidLower);
  if (idx > 0) {
    return parts.slice(0, idx).join('\\') || dirname(dirname(dirname(norm)));
  }
  // Expected: <brainRoot>/<convId>/.system_generated/logs/transcript.jsonl
  const logsDir = dirname(norm);
  const sysDir = dirname(logsDir);
  const convDir = dirname(sysDir);
  return dirname(convDir);
}

function loadInheritedUserInstructions(transcriptPath, conversationId, currentRows) {
  const brainRoot = inferBrainRoot(transcriptPath, conversationId);
  if (!brainRoot || !existsSync(brainRoot)) return [];

  const visited = new Set([String(conversationId || '').toLowerCase()]);
  let frontier = extractParentCandidateIds(currentRows, conversationId);

  for (let depth = 0; depth < MAX_PARENT_DEPTH && frontier.length > 0; depth++) {
    const nextFrontier = [];
    for (const parentId of frontier) {
      if (visited.has(parentId)) continue;
      visited.add(parentId);
      const parentTranscript = join(brainRoot, parentId, '.system_generated', 'logs', 'transcript.jsonl');
      if (!existsSync(parentTranscript)) continue;
      const parentRows = readTranscriptRows(parentTranscript);
      const parentUsers = [];
      for (const { pos, row } of parentRows) {
        if (isExplicitUserRow(row)) {
          const text = unwrapUserRequest(row.content).trim();
          if (text) parentUsers.push({ position: pos, text });
        }
      }
      if (parentUsers.length > 0) {
        return parentUsers;
      }
      for (const grand of extractParentCandidateIds(parentRows, parentId)) {
        if (!visited.has(grand)) nextFrontier.push(grand);
      }
    }
    frontier = nextFrontier;
  }
  return [];
}

function makeAssistantMessage(text) {
  return {
    type: 'message',
    role: 'assistant',
    content: [{ type: 'input_text', text: clipUtf8(text, MAX_ITEM_TEXT_BYTES) }],
  };
}

export function buildGuardianContext(payload) {
  const transcriptPath = typeof payload?.transcriptPath === 'string' ? payload.transcriptPath : '';
  const conversationId = typeof payload?.conversationId === 'string' && payload.conversationId.trim()
    ? payload.conversationId.trim()
    : 'delete-guard-session';
  const currentStep = typeof payload?.stepIdx === 'number' ? payload.stepIdx : Number.MAX_SAFE_INTEGER;

  const rows = readTranscriptRows(transcriptPath);
  let userInstructions = [];
  const historyUnits = [];
  const proposals = new Map();

  for (const { pos, row } of rows) {
    const step = typeof row.step_index === 'number' ? row.step_index : -1;
    if (step >= currentStep && !isExplicitUserRow(row)) continue;

    if (isExplicitUserRow(row)) {
      const text = unwrapUserRequest(row.content).trim();
      if (text) {
        userInstructions.push({ position: pos, text });
        historyUnits.push([
          makeAssistantMessage(`Host transcript index: verified user message at position ${pos}. See the separate authorization evidence for its text.`),
        ]);
      }
      continue;
    }

    if (row.source === 'MODEL' && row.type === 'PLANNER_RESPONSE') {
      if (typeof row.content === 'string' && row.content.trim()) {
        historyUnits.push([makeAssistantMessage(row.content)]);
      }
      if (Array.isArray(row.tool_calls)) {
        for (let j = 0; j < row.tool_calls.length; j++) {
          const call = row.tool_calls[j];
          if (call && typeof call.name === 'string') {
            proposals.set(step + j + 1, {
              callId: `native-${pos}-${j}`,
              name: call.name,
              args: call.args && typeof call.args === 'object' ? call.args : {},
            });
          }
        }
      }
      continue;
    }

    const prop = proposals.get(step);
    if (prop && (row.content != null || row.error != null || row.status != null)) {
      const argsJson = clipUtf8(JSON.stringify(prop.args), 4096);
      const outObj = {
        status: typeof row.status === 'string' ? row.status : null,
        error: typeof row.error === 'string' ? clipUtf8(row.error, 1024) : null,
        content: typeof row.content === 'string' ? clipUtf8(row.content, 2048) : null,
      };
      historyUnits.push([
        { type: 'function_call', call_id: prop.callId, name: prop.name, arguments: argsJson },
        { type: 'function_call_output', call_id: prop.callId, output: JSON.stringify(outObj) },
      ]);
    }
  }

  let authorizationSource = 'transcript';
  if (userInstructions.length === 0 && rows.length > 0) {
    const inherited = loadInheritedUserInstructions(transcriptPath, conversationId, rows);
    if (inherited.length > 0) {
      userInstructions = inherited;
      authorizationSource = 'parent_transcript';
      historyUnits.unshift([
        makeAssistantMessage('Subagent context: verified user instructions were inherited from the parent Antigravity conversation transcript.'),
      ]);
    }
  }

  if (userInstructions.length === 0) {
    const lastUser = typeof payload?.lastUserInput === 'string' ? unwrapUserRequest(payload.lastUserInput).trim() : '';
    if (lastUser) {
      userInstructions = [{ position: 1, text: lastUser }];
      authorizationSource = 'last_user_input_fallback';
    } else {
      userInstructions = [{
        position: 1,
        text: 'No explicit user task text was found in the transcript. Treat any unrequested destructive deletion as unauthorized.',
      }];
      authorizationSource = 'missing_user_input';
    }
  }

  // Ensure strictly ascending positions >= 1 as required by ag-guardian-host.exe.
  const normalizedUsers = [];
  let prevPos = 0;
  for (const item of userInstructions) {
    const nextPos = Math.max(prevPos + 1, Number.isInteger(item.position) && item.position > 0 ? item.position : prevPos + 1);
    normalizedUsers.push({ position: nextPos, text: clipUtf8(item.text, 16 * 1024) });
    prevPos = nextPos;
  }

  // Trim oldest history units if history exceeds budget.
  const history = [];
  let usedBytes = 0;
  for (let i = historyUnits.length - 1; i >= 0; i--) {
    const unit = historyUnits[i];
    const unitBytes = Buffer.byteLength(JSON.stringify(unit), 'utf8');
    if (usedBytes + unitBytes > MAX_HISTORY_BYTES) break;
    usedBytes += unitBytes;
    history.unshift(...unit);
  }

  return {
    conversationId,
    authorizationSource,
    userInstructions: normalizedUsers,
    history,
  };
}
