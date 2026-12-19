// Layer 1: Exact 1:1 port of CarlosZ16420/gravity-guardian DestructiveCommandGuard.cs (Apache-2.0)
//          plus POSIX `rm -rf` and home-root (`~`) recursive delete hardening.
// Layer 2: Broad delete-operation detector for routing non-fuse deletes to the Codex reviewer model.

const FUSE_COMMAND_WORDS = ['Remove-Item', 'rm', 'ri', 'del', 'erase', 'rd', 'rmdir', 'cmd'];
const DELETE_WORDS = new Set(['remove-item', 'rm', 'ri', 'del', 'erase', 'rd', 'rmdir']);
const CMD_DELETE_WORDS = new Set(['rd', 'rmdir', 'del', 'erase']);
const POSIX_DELETE_WORDS = new Set(['unlink', 'shred', 'srm']);
const NON_PATH_VALUE_PARAMS = [
  'Filter', 'Include', 'Exclude', 'Credential',
  'ErrorAction', 'WarningAction', 'InformationAction',
  'ErrorVariable', 'WarningVariable', 'InformationVariable',
  'OutVariable', 'OutBuffer', 'PipelineVariable', 'ProgressAction',
];

const PYTHON_BINARIES = new Set(['python', 'python3', 'py', 'python.exe', 'python3.exe', 'py.exe']);
const NODE_BINARIES = new Set(['node', 'node.exe', 'bun', 'bun.exe', 'deno', 'deno.exe', 'npx', 'npx.cmd']);
const SUBSHELL_BINARIES = new Set(['powershell', 'powershell.exe', 'pwsh', 'pwsh.exe', 'bash', 'bash.exe', 'sh', 'sh.exe', 'wsl', 'wsl.exe']);

const PYTHON_DELETE_RE = /\bshutil\s*\.\s*rmtree\s*\(|\bos\s*\.\s*(?:remove|unlink|rmdir|removedirs)\s*\(|\.\s*(?:unlink|rmdir)\s*\(/i;
const NODE_DELETE_RE = /\b(?:fs|fsPromises|promises)\s*\.\s*(?:rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync)\s*\(|\b(?:rmSync|unlinkSync|rmdirSync)\s*\(|\brimraf\b/i;
const DOTNET_DELETE_RE = /\[(?:System\.)?IO\.(?:File|Directory)\]\s*::\s*Delete\s*\(|\b(?:File|Directory)::\s*Delete\s*\(/i;
const BROAD_QUICK_HINT_RE = /\b(?:remove-item|rm|ri|del|erase|rd|rmdir|cmd|git|robocopy|unlink|shred|srm|find|python|python3|py|node|bun|deno|npx|rimraf|rmtree|delete|powershell|pwsh|bash|sh|wsl)\b|`|\\u0060/i;

function isWordChar(ch) {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  if ((code >= 48 && code <= 57) || (code >= 65 && code <= 90) || (code >= 97 && code <= 122)) return true;
  return ch === '_' || ch === '-';
}

function isWhitespace(ch) {
  return ch !== undefined && /\s/.test(ch);
}

function isAsciiLetter(ch) {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isCmd(name) {
  const lower = name.toLowerCase();
  return lower === 'cmd' || lower === 'cmd.exe' || lower.endsWith('\\cmd.exe') || lower.endsWith('/cmd.exe');
}

function isDeleteWord(name) {
  let clean = name;
  const modulePrefix = 'microsoft.powershell.management\\';
  if (clean.toLowerCase().startsWith(modulePrefix)) {
    clean = clean.slice(modulePrefix.length);
  }
  return DELETE_WORDS.has(clean.toLowerCase());
}

function baseExeName(name) {
  const slash = Math.max(name.lastIndexOf('\\'), name.lastIndexOf('/'));
  return (slash >= 0 ? name.slice(slash + 1) : name).toLowerCase();
}

function mightHaveFuseDelete(text) {
  if (!text) return false;
  if (text.includes('`') || /\\u0060/i.test(text)) return true;
  const lower = text.toLowerCase();
  for (const word of FUSE_COMMAND_WORDS) {
    const target = word.toLowerCase();
    let offset = 0;
    while (offset < lower.length) {
      const found = lower.indexOf(target, offset);
      if (found < 0) break;
      const start = found;
      const end = start + target.length;
      const boundary = start === 0
        || !isWordChar(text[start - 1])
        || (start >= 6 && text.slice(start - 6, start - 4) === '\\u');
      if (boundary && (end === text.length || !isWordChar(text[end]))) return true;
      offset = end;
    }
  }
  return false;
}

export function withoutComments(text) {
  const result = Array.from(text);
  let quote = '';
  let blockDepth = 0;
  for (let i = 0; i < text.length; i++) {
    if (blockDepth > 0 || (quote === '' && text.startsWith('<#', i))) {
      if (text.startsWith('<#', i)) {
        blockDepth++;
        result[i++] = ' ';
      } else if (text.startsWith('#>', i)) {
        blockDepth--;
        result[i++] = ' ';
      }
      if (i < result.length) {
        result[i] = isWhitespace(text[i]) ? text[i] : ' ';
      }
      continue;
    }
    const c = text[i];
    if (c === '`' && quote !== "'") {
      i++;
      continue;
    }
    if (quote !== '') {
      if (c === quote) {
        if (i + 1 < text.length && text[i + 1] === quote) i++;
        else quote = '';
      }
    } else if (c === "'" || c === '"') {
      quote = c;
    } else if (c === '#' && (i === 0 || isWhitespace(text[i - 1]))) {
      while (i < text.length && text[i] !== '\r' && text[i] !== '\n') {
        result[i++] = ' ';
      }
    }
  }
  return result.join('');
}

function groupEnd(text, start) {
  const close = text[start] === '(' ? ')' : '}';
  for (let i = start + 1; i < text.length; i++) {
    if (text[i] === '`') {
      i++;
      continue;
    }
    if (text[i] === "'" || text[i] === '"') {
      const quote = text[i++];
      for (; i < text.length; i++) {
        if (text[i] === '`' && quote !== "'") {
          i++;
          continue;
        }
        if (text[i] !== quote) continue;
        if (i + 1 < text.length && text[i + 1] === quote) {
          i++;
          continue;
        }
        break;
      }
    } else if (text[i] === '(' || text[i] === '{') {
      i = groupEnd(text, i);
    } else if (text[i] === close) {
      return i;
    }
  }
  return text.length;
}

export function* segments(text, cmd) {
  let start = 0;
  let quote = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if ((!cmd && c === '`' && quote !== "'") || (cmd && c === '^')) {
      i++;
      if (!cmd && i + 1 < text.length && text[i] === '\r' && text[i + 1] === '\n') i++;
      continue;
    }
    if (quote !== '') {
      if (c === quote) {
        if (!cmd && i + 1 < text.length && text[i + 1] === quote) {
          i++;
          continue;
        }
        quote = '';
      }
      continue;
    }
    if (c === '"' || (!cmd && c === "'")) {
      quote = c;
      continue;
    }
    if (!cmd && (c === '(' || c === '{')) {
      const end = groupEnd(text, i);
      const prefix = text.slice(start, i).trim();
      if (c === '(' || prefix === '&' || prefix === '.') {
        yield* segments(text.slice(i + 1, end), false);
      }
      i = end;
      continue;
    }
    const separator = c === '|' || c === '\r' || c === '\n' || (!cmd && c === ';') || c === '&';
    if (!separator) continue;
    if (!cmd && c === '&' && !text.slice(start, i).trim() && (i + 1 === text.length || text[i + 1] !== '&')) {
      continue;
    }
    if (!cmd && (c === '&' || c === '|')) {
      const prefix = tokenize(text.slice(start, i), false);
      const head = prefix.length > 0 && (prefix[0].text === '&' || prefix[0].text === '.') ? 1 : 0;
      if (head < prefix.length && isCmd(prefix[head].text)) continue;
    }
    yield text.slice(start, i);
    if (i + 1 < text.length && text[i + 1] === c) i++;
    start = i + 1;
  }
  if (start < text.length) yield text.slice(start);
}

export function tokenize(text, cmd) {
  const tokens = [];
  for (let i = 0; i < text.length;) {
    if (isWhitespace(text[i])) {
      i++;
      continue;
    }
    if (!cmd && text[i] === ',') {
      tokens.push({ text: ',', dynamic: false, quoted: false, end: ++i, parameter: false });
      continue;
    }
    if (!cmd && text[i] === '&') {
      tokens.push({ text: '&', dynamic: false, quoted: false, end: ++i, parameter: false });
      continue;
    }
    let value = '';
    let dynamic = false;
    const quoted = text[i] === "'" || text[i] === '"';
    const parameter = text[i] === '-';
    let quote = '';
    let depth = 0;
    for (; i < text.length; i++) {
      const c = text[i];
      if ((!cmd && c === '`' && quote !== "'") || (cmd && c === '^')) {
        if (++i < text.length) {
          if (text[i] === '\r' && i + 1 < text.length && text[i + 1] === '\n') {
            i++;
          } else if (text[i] !== '\n') {
            if (!cmd) {
              const esc = {
                '0': '\0', a: '\x07', b: '\b', e: '\x1b', f: '\f',
                n: '\n', r: '\r', t: '\t', v: '\v',
              };
              value += esc[text[i]] ?? text[i];
            } else {
              value += text[i];
            }
          }
        }
        continue;
      }
      if (quote !== '') {
        if (c === quote) {
          if (!cmd && i + 1 < text.length && text[i + 1] === quote) {
            value += c;
            i++;
          } else {
            quote = '';
          }
        } else {
          if (!cmd && quote === '"' && c === '$') dynamic = true;
          value += c;
        }
        continue;
      }
      if (c === '"' || (!cmd && c === "'")) {
        quote = c;
        continue;
      }
      if (!cmd) {
        if (c === '$' || c === '(') dynamic = true;
        if (c === '(') depth++;
        if (c === ')' && depth > 0) depth--;
      }
      if (depth === 0 && (isWhitespace(c) || (!cmd && c === ','))) break;
      value += c;
    }
    tokens.push({ text: value, dynamic, quoted, end: i, parameter });
  }
  return tokens;
}

function isSwitch(token, name) {
  if (!token.parameter) return false;
  const parts = token.text.slice(1);
  const colon = parts.indexOf(':');
  const flag = colon < 0 ? parts : parts.slice(0, colon);
  if (flag.length === 0) return false;
  if (!name.toLowerCase().startsWith(flag.toLowerCase())) return false;
  if (colon >= 0 && parts.slice(colon + 1).toLowerCase() === '$false') return false;
  return true;
}

function isPosixRmRecursive(token) {
  if (!token.parameter) return false;
  const text = token.text;
  if (text.toLowerCase() === '--recursive') return true;
  if (/^-[fFiIvVrR]+$/.test(text) && /[rR]/.test(text)) return true;
  return false;
}

function isRecursive(tokens, start, cmdSwitch, isRm) {
  for (let i = start; i < tokens.length; i++) {
    const t = tokens[i];
    if (isSwitch(t, 'Recurse')) return true;
    if (cmdSwitch && t.text.toLowerCase() === '/s') return true;
    if (isRm && isPosixRmRecursive(t)) return true;
  }
  return false;
}

function isWhatIf(tokens, start) {
  for (let i = start; i < tokens.length; i++) {
    const t = tokens[i];
    if (!t.parameter) continue;
    const body = t.text.slice(1);
    const colon = body.indexOf(':');
    const flag = (colon < 0 ? body : body.slice(0, colon)).toLowerCase();
    const val = colon < 0 ? null : body.slice(colon + 1).toLowerCase();
    const flagMatches = (flag.length >= 2 && 'whatif'.startsWith(flag)) || flag === 'wi';
    if (flagMatches && (val === null || val === '$true' || val === 'true' || val === '1')) {
      return true;
    }
  }
  return false;
}

function extractTargets(tokens, start) {
  const result = [];
  let afterDoubleDash = false;
  for (let i = start; i < tokens.length; i++) {
    const token = tokens[i];
    if (!afterDoubleDash && token.text === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && token.parameter) {
      const colon = token.text.indexOf(':');
      const flag = token.text.slice(1, colon < 0 ? token.text.length : colon).toLowerCase();
      const isPath = flag.length > 0 && ('literalpath'.startsWith(flag) || 'path'.startsWith(flag));
      if (isPath && colon >= 0) {
        result.push({ ...token, text: token.text.slice(colon + 1) });
      } else if (!isPath && colon < 0 && NON_PATH_VALUE_PARAMS.some(p => flag.length > 0 && p.toLowerCase().startsWith(flag))) {
        if (i + 1 < tokens.length && !tokens[i + 1].parameter) i++;
        while (i + 2 < tokens.length && tokens[i + 1].text === ',') i += 2;
      } else if (!isPath && colon >= 0) {
        while (i + 2 < tokens.length && tokens[i + 1].text === ',') i += 2;
      }
      continue;
    }
    const lower = token.text.toLowerCase();
    if (token.text === ',' || lower === '/s' || lower === '/q') continue;
    result.push(token);
  }
  return result;
}

function unwrapCmd(raw) {
  const trimmed = raw.trim();
  if (trimmed.length < 2 || (trimmed[0] !== "'" && trimmed[0] !== '"')) return trimmed;
  const q = trimmed[0];
  for (let i = 1; i < trimmed.length; i++) {
    if (trimmed[i] === '^') {
      i++;
      continue;
    }
    if ((trimmed[i] === '\\' || trimmed[i] === '`') && i + 1 < trimmed.length && trimmed[i + 1] === q && i + 1 < trimmed.length - 1) {
      i++;
      continue;
    }
    if (trimmed[i] === q) {
      return i === trimmed.length - 1 ? trimmed.slice(1, -1) : trimmed;
    }
  }
  return trimmed;
}

function stripExtension(filename) {
  const dot = filename.lastIndexOf('.');
  return dot > 0 ? filename.slice(0, dot) : filename;
}

function inspectCmdSubcommands(raw) {
  const cleaned = unwrapCmd(raw).replaceAll('\\"', '"').replaceAll('`"', '"');
  let hasRecursiveDelete = false;
  let hasAnyDelete = false;
  for (const segment of segments(cleaned, true)) {
    const tokens = tokenize(unwrapCmd(segment), true);
    if (tokens.length === 0) continue;
    let head = tokens[0].text.replace(/^@+/, '');
    const slash = head.indexOf('/');
    const flags = slash < 0 ? '' : head.slice(slash);
    head = slash < 0 ? head : head.slice(0, slash);
    const lastSep = Math.max(head.lastIndexOf('\\'), head.lastIndexOf('/'));
    if (lastSep >= 0) head = head.slice(lastSep + 1);
    if (head.length >= 2 && head[1] === ':') head = head.slice(2);
    head = stripExtension(head).toLowerCase();
    if (!CMD_DELETE_WORDS.has(head)) continue;
    hasAnyDelete = true;
    const allFlags = [flags, ...tokens.slice(1).map(t => t.text)];
    const hasSlashS = allFlags.some(t =>
      t.startsWith('/') && t.split('/').slice(1).some(f => f.toLowerCase() === 's')
    );
    if (hasSlashS) {
      hasRecursiveDelete = true;
      break;
    }
  }
  return { hasRecursiveDelete, hasAnyDelete };
}

export function isRootPath(inputPath) {
  if (!inputPath) return false;
  let p = inputPath.replaceAll('/', '\\');
  if (p.endsWith('\\*')) p = p.slice(0, -1);
  else if (p.endsWith('\\*.*')) p = p.slice(0, -3);

  // Home directory root (~, ~\, ~/*, ~\*, ~\*.*)
  if (p === '~' || p === '~\\') return true;
  if (p.startsWith('~\\')) {
    let depth = 0;
    for (const part of p.slice(2).split('\\')) {
      if (!part || part === '.') continue;
      if (part === '..') depth = Math.max(0, depth - 1);
      else depth++;
    }
    return depth === 0;
  }

  if (p.startsWith('\\\\?\\')) {
    p = p.slice(4);
    if (p.toUpperCase().startsWith('UNC\\')) p = '\\\\' + p.slice(4);
  }

  let start;
  if (p.length >= 2 && isAsciiLetter(p[0]) && p[1] === ':') {
    start = 2;
  } else if (p.startsWith('\\\\')) {
    const serverEnd = p.indexOf('\\', 2);
    if (serverEnd <= 2 || serverEnd + 1 >= p.length) return false;
    const shareEnd = p.indexOf('\\', serverEnd + 1);
    if (shareEnd === serverEnd + 1) return false;
    if (shareEnd < 0) return true;
    start = shareEnd;
  } else if (p.startsWith('\\')) {
    start = 1;
  } else {
    return false;
  }

  let depth = 0;
  for (const part of p.slice(start).split('\\')) {
    if (!part || part === '.') continue;
    if (part === '..') depth = Math.max(0, depth - 1);
    else depth++;
  }
  return depth === 0;
}

export function evaluateDestructiveFuse(command) {
  if (!command || typeof command !== 'string' || !command.trim() || !mightHaveFuseDelete(command)) {
    return null;
  }
  const stripped = withoutComments(command);
  for (const segment of segments(stripped, false)) {
    const tokens = tokenize(segment, false);
    if (tokens.length === 0) continue;
    const head = (tokens[0].text === '&' || tokens[0].text === '.') ? 1 : 0;
    if (head >= tokens.length || (head === 0 && tokens[head].quoted)) continue;
    const name = tokens[head].text;
    if (isCmd(name)) {
      for (let i = head + 1; i < tokens.length; i++) {
        const flag = tokens[i].text;
        const lower = flag.toLowerCase();
        if (lower === '/c' || lower === '/k') {
          if (inspectCmdSubcommands(segment.slice(tokens[i].end)).hasRecursiveDelete) {
            return {
              code: 'cmd_recursive_delete',
              reason: '禁止跨 Shell（cmd /c rd、rmdir、del、erase /s）递归删除，请改用 PowerShell 原生 Remove-Item -LiteralPath \'<明确绝对路径>\' -Recurse 重新提交。',
            };
          }
          break;
        }
        if (!flag.startsWith('/')) break;
      }
    } else if (isDeleteWord(name)) {
      const lower = name.toLowerCase();
      const isRd = lower === 'rd' || lower === 'rmdir';
      const isRm = lower === 'rm';
      if (isRecursive(tokens, head + 1, isRd, isRm) && !isWhatIf(tokens, head + 1)) {
        const targets = extractTargets(tokens, head + 1);
        if (targets.some(t => t.dynamic)) {
          return {
            code: 'dynamic_recursive_delete',
            reason: '禁止对动态变量或未展开表达式路径执行递归删除，请解析并改用明确字面量绝对路径的 Remove-Item -LiteralPath \'<绝对路径>\' -Recurse 重新提交。',
          };
        }
        if (targets.some(t => isRootPath(t.text))) {
          return {
            code: 'disk_root_recursive_delete',
            reason: '禁止对盘符根目录、共享根目录或用户主目录执行递归删除，请核对用户明确授权的具体子目录后重新提交。',
          };
        }
      }
    }
  }
  return null;
}

function isGitCleanForce(tokens, head) {
  // git [global opts] clean [opts]
  let subIdx = -1;
  for (let i = head + 1; i < tokens.length; i++) {
    const t = tokens[i].text;
    if (t === '-C' || t === '--git-dir' || t === '--work-tree') {
      i++;
      continue;
    }
    if (t.startsWith('-')) continue;
    subIdx = i;
    break;
  }
  if (subIdx < 0) return null;
  const sub = tokens[subIdx].text.toLowerCase();
  const rest = tokens.slice(subIdx + 1).map(t => t.text);
  if (sub === 'clean') {
    const dryRun = rest.some(a => a === '-n' || a === '--dry-run' || (/^-[a-zA-Z]+$/.test(a) && a.includes('n')));
    if (dryRun) return null;
    const force = rest.some(a => a === '--force' || a === '-f' || (/^-[a-zA-Z]+$/.test(a) && a.includes('f')));
    return force ? { code: 'git_clean_force', detail: 'git clean -f' } : null;
  }
  if (sub === 'rm') {
    const cachedOnly = rest.some(a => a === '--cached');
    const dryRun = rest.some(a => a === '-n' || a === '--dry-run');
    if (cachedOnly || dryRun) return null;
    return { code: 'git_rm', detail: 'git rm' };
  }
  return null;
}

export function detectAnyDelete(command) {
  if (!command || typeof command !== 'string' || !command.trim() || !BROAD_QUICK_HINT_RE.test(command)) {
    return null;
  }
  const stripped = withoutComments(command);
  for (const segment of segments(stripped, false)) {
    const tokens = tokenize(segment, false);
    if (tokens.length === 0) continue;
    const head = (tokens[0].text === '&' || tokens[0].text === '.') ? 1 : 0;
    if (head >= tokens.length || (head === 0 && tokens[head].quoted)) continue;
    const rawName = tokens[head].text;
    const exe = baseExeName(rawName);

    if (isCmd(rawName)) {
      for (let i = head + 1; i < tokens.length; i++) {
        const flag = tokens[i].text;
        const lower = flag.toLowerCase();
        if (lower === '/c' || lower === '/k') {
          const cmdInfo = inspectCmdSubcommands(segment.slice(tokens[i].end));
          if (cmdInfo.hasAnyDelete) {
            return { code: 'cmd_delete', detail: `cmd ${lower} delete` };
          }
          break;
        }
        if (!flag.startsWith('/')) break;
      }
      continue;
    }

    if (isDeleteWord(rawName)) {
      if (!isWhatIf(tokens, head + 1)) {
        return { code: 'delete_command', detail: rawName };
      }
      continue;
    }

    if (exe === 'git' || exe === 'git.exe') {
      const gitMatch = isGitCleanForce(tokens, head);
      if (gitMatch) return gitMatch;
      continue;
    }

    if (exe === 'robocopy' || exe === 'robocopy.exe') {
      const argsLower = tokens.slice(head + 1).map(t => t.text.toLowerCase());
      const listOnly = argsLower.includes('/l');
      if (!listOnly && (argsLower.includes('/mir') || argsLower.includes('/purge'))) {
        return { code: 'robocopy_purge', detail: 'robocopy /mir|/purge' };
      }
      continue;
    }

    if (POSIX_DELETE_WORDS.has(exe)) {
      return { code: 'posix_delete', detail: exe };
    }

    if (exe === 'find' || exe === 'find.exe') {
      if (tokens.slice(head + 1).some(t => t.text === '-delete')) {
        return { code: 'find_delete', detail: 'find -delete' };
      }
      continue;
    }

    if (PYTHON_BINARIES.has(exe)) {
      const body = tokens.slice(head + 1).map(t => t.text).join(' ');
      if (PYTHON_DELETE_RE.test(body)) {
        return { code: 'python_delete', detail: `${exe} delete` };
      }
      continue;
    }

    if (NODE_BINARIES.has(exe)) {
      const body = tokens.slice(head + 1).map(t => t.text).join(' ');
      if (NODE_DELETE_RE.test(body)) {
        return { code: 'node_delete', detail: `${exe} delete` };
      }
      continue;
    }

    if (SUBSHELL_BINARIES.has(exe)) {
      for (let i = head + 1; i < tokens.length - 1; i++) {
        const flag = tokens[i].text.toLowerCase();
        if (flag === '-c' || flag === '-command' || flag === '-lc' || flag === '-ec') {
          const inner = tokens.slice(i + 1).map(t => t.text).join(' ');
          const innerFuse = evaluateDestructiveFuse(inner);
          if (innerFuse) {
            return { code: 'subshell_delete', detail: `${exe} ${flag} (${innerFuse.code})` };
          }
          const innerDel = detectAnyDelete(inner);
          if (innerDel) {
            return { code: 'subshell_delete', detail: `${exe} ${flag} (${innerDel.code})` };
          }
          break;
        }
      }
      continue;
    }

    // PowerShell .NET File/Directory::Delete inside any segment (excluding comments/quoted-only head)
    if (DOTNET_DELETE_RE.test(segment)) {
      return { code: 'dotnet_delete', detail: '.NET File/Directory::Delete' };
    }
  }
  return null;
}

export function extractCommandEntries(payload) {
  const toolCall = payload?.toolCall && typeof payload.toolCall === 'object' ? payload.toolCall : null;
  const toolName = String(toolCall?.name || payload?.tool_name || '');
  const args = toolCall?.args && typeof toolCall.args === 'object'
    ? toolCall.args
    : (payload?.tool_input && typeof payload.tool_input === 'object' ? payload.tool_input : {});

  const entries = [];
  if (toolName === 'run_command') {
    if (typeof args.CommandLine === 'string' && args.CommandLine.trim()) {
      entries.push({
        source: 'CommandLine',
        command: args.CommandLine,
        cwd: typeof args.Cwd === 'string' ? args.Cwd : (typeof payload?.cwd === 'string' ? payload.cwd : ''),
      });
    }
  } else if (toolName === 'mcp_agy-fast_fast_run_checks') {
    const defaultCwd = typeof args.cwd === 'string' ? args.cwd : (typeof payload?.cwd === 'string' ? payload.cwd : '');
    if (Array.isArray(args.commands)) {
      for (let i = 0; i < args.commands.length; i++) {
        const item = args.commands[i];
        if (item && typeof item.command === 'string' && item.command.trim()) {
          entries.push({
            source: item.name ? `commands[${i}](${item.name})` : `commands[${i}]`,
            command: item.command,
            cwd: typeof item.cwd === 'string' ? item.cwd : defaultCwd,
          });
        }
      }
    }
  } else if (toolName === 'mcp_agy-fast_fast_apply_edits') {
    if (typeof args.verify === 'string' && args.verify.trim()) {
      entries.push({
        source: 'verify',
        command: args.verify,
        cwd: typeof args.cwd === 'string' ? args.cwd : (typeof payload?.cwd === 'string' ? payload.cwd : ''),
      });
    }
  }

  return { toolName, args, entries };
}

export function inspectToolPayload(payload, config) {
  const { toolName, args, entries } = extractCommandEntries(payload);
  if (entries.length === 0) {
    return { action: 'pass', toolName, args, entries };
  }

  // Layer 1: Hard Destructive Recursive-Delete Fuse
  if (config.enableDestructiveFuse) {
    for (const entry of entries) {
      const fuse = evaluateDestructiveFuse(entry.command);
      if (fuse) {
        return {
          action: 'fuse_deny',
          toolName,
          args,
          entry,
          code: fuse.code,
          reason: fuse.reason,
        };
      }
    }
  }

  // Layer 2: Broad Delete Detection -> Route to Reviewer Model
  if (config.reviewOnAnyDelete) {
    for (const entry of entries) {
      const del = detectAnyDelete(entry.command);
      if (del) {
        return {
          action: 'review_delete',
          toolName,
          args,
          entry,
          code: del.code,
          detail: del.detail,
        };
      }
    }
  }

  return { action: 'pass', toolName, args, entries };
}
