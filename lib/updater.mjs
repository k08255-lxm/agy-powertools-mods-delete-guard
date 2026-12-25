import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { join, resolve } from 'node:path';
import { PLUGIN_ID, resolvePaths } from './paths.mjs';

export const UPDATE_REPO = 'k08255-lxm/agy-powertools-mods-delete-guard';
export const LATEST_API_URL = `https://api.github.com/repos/${UPDATE_REPO}/releases/latest`;
export const TAG_API_PREFIX = `https://api.github.com/repos/${UPDATE_REPO}/releases/tags/`;
export const RELEASE_DOWNLOAD_PREFIX = `https://github.com/${UPDATE_REPO}/releases/download/`;
export const RELEASE_PAGE_PREFIX = `https://github.com/${UPDATE_REPO}/releases/`;

export const ALLOWED_TAG_RE = /^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const MAX_SUMS_BYTES = 64 * 1024;
const MAX_SOURCE_ZIP_BYTES = 20 * 1024 * 1024;
const MAX_FULL_ZIP_BYTES = 160 * 1024 * 1024;
const BINARY_ASSET_NAME = 'ag-guardian-host-win-x64.zip';

const MANAGED_ITEMS = Object.freeze([
  'plugin.json',
  'hooks.json',
  'LICENSE',
  'NOTICE',
  'PROVENANCE.md',
  'README.md',
  'install.ps1',
  'uninstall.ps1',
  'assets',
  'lib',
  'scripts',
  'sidecars',
  'skills',
  'native',
]);

function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function sha256File(filePath) {
  return sha256Buffer(readFileSync(filePath));
}

export function normalizeVersion(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().replace(/^v/i, '');
}

export function parseSemver(raw) {
  const clean = normalizeVersion(raw);
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/.exec(clean);
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] || '',
  };
}

export function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  for (const key of ['major', 'minor', 'patch']) {
    if (pa[key] !== pb[key]) return pa[key] > pb[key] ? 1 : -1;
  }
  if (pa.prerelease === pb.prerelease) return 0;
  if (!pa.prerelease) return 1;
  if (!pb.prerelease) return -1;
  return pa.prerelease > pb.prerelease ? 1 : -1;
}

export function isValidTag(tag) {
  return typeof tag === 'string' && ALLOWED_TAG_RE.test(tag);
}

export function isSafeReleasePageUrl(url) {
  if (typeof url !== 'string' || !url.startsWith(RELEASE_PAGE_PREFIX)) return false;
  if (url.includes('?') || url.includes('#') || url.includes('@')) return false;
  return true;
}

export function isSafeDownloadUrl(url, tag) {
  if (!isValidTag(tag) || typeof url !== 'string') return false;
  const expectedPrefix = `${RELEASE_DOWNLOAD_PREFIX}${tag}/`;
  if (!url.startsWith(expectedPrefix)) return false;
  if (url.includes('?') || url.includes('#') || url.includes('@')) return false;
  const filename = url.slice(expectedPrefix.length);
  return /^[A-Za-z0-9._-]+$/.test(filename);
}

export function parseSha256Sums(text) {
  const map = new Map();
  if (typeof text !== 'string') return map;
  const cleaned = text.replace(/^\uFEFF/, '');
  for (const line of cleaned.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const m = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(trimmed);
    if (!m) continue;
    const hash = m[1].toLowerCase();
    const name = m[2].trim().replace(/\\/g, '/');
    map.set(name, hash);
  }
  return map;
}

function findAsset(release, predicate) {
  if (!Array.isArray(release?.assets)) return null;
  return release.assets.find(
    (a) => a && typeof a.name === 'string' && typeof a.browser_download_url === 'string' && predicate(a.name),
  ) || null;
}

function parseAssetDigest(asset) {
  const raw = typeof asset?.digest === 'string' ? asset.digest.trim() : '';
  const m = /^sha256:([0-9a-fA-F]{64})$/.exec(raw);
  return m ? m[1].toLowerCase() : null;
}

export function readLocalBinaryProvenance(env = process.env, pluginRootOverride = null) {
  const paths = resolvePaths(env);
  const pluginRoot = pluginRootOverride ? resolve(pluginRootOverride) : paths.pluginRoot;
  const sourcePath = join(pluginRoot, 'native', 'SOURCE.json');
  const exePath = join(pluginRoot, 'native', 'ag-guardian-host.exe');
  try {
    const meta = JSON.parse(readFileSync(sourcePath, 'utf8'));
    return {
      upstreamRepo: 'https://github.com/CarlosZ16420/gravity-guardian',
      upstreamRelease: meta.version ? `v${meta.version}` : 'unknown',
      codexRepository: meta.repository || 'https://github.com/openai/codex.git',
      upstreamCommit: meta.upstreamCommit || '',
      protocol: meta.protocol || '',
      target: meta.target || '',
      builtAt: meta.builtAt || '',
      binarySha256: typeof meta.binarySha256 === 'string' ? meta.binarySha256.toLowerCase() : '',
      binaryPresent: existsSync(exePath),
    };
  } catch {
    return null;
  }
}

async function fetchWithTimeout(url, { fetchImpl = fetch, headers = {}, timeoutMs = 15000 } = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      method: 'GET',
      headers: {
        'User-Agent': `${PLUGIN_ID}/updater`,
        ...headers,
      },
      redirect: 'follow',
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

async function downloadBoundedBytes(url, tag, maxBytes, { fetchImpl = fetch, timeoutMs = 60000 } = {}) {
  if (!isSafeDownloadUrl(url, tag)) {
    throw new Error(`拒绝下载非白名单地址: ${url}`);
  }
  const res = await fetchWithTimeout(url, { fetchImpl, timeoutMs });
  if (!res.ok) {
    throw new Error(`下载失败 (HTTP ${res.status}): ${url}`);
  }
  const lenHeader = Number(res.headers?.get?.('content-length') || 0);
  if (lenHeader > maxBytes) {
    throw new Error(`下载文件超出大小上限 (${lenHeader} > ${maxBytes})`);
  }
  const ab = await res.arrayBuffer();
  const buf = Buffer.from(ab);
  if (buf.length > maxBytes) {
    throw new Error(`下载文件超出大小上限 (${buf.length} > ${maxBytes})`);
  }
  return buf;
}

export function safeExtractZipWindows(zipPath, destDir) {
  return new Promise((resolvePromise, rejectPromise) => {
    const script = [
      '$ErrorActionPreference = "Stop"',
      'Add-Type -AssemblyName System.IO.Compression.FileSystem',
      '$zipPath = $env:DG_ZIP_PATH',
      '$destDir = [System.IO.Path]::GetFullPath($env:DG_DEST_DIR)',
      'if (-not $destDir.EndsWith([System.IO.Path]::DirectorySeparatorChar)) { $destDir += [System.IO.Path]::DirectorySeparatorChar }',
      '[System.IO.Directory]::CreateDirectory($destDir) | Out-Null',
      '$zip = [System.IO.Compression.ZipFile]::OpenRead($zipPath)',
      'try {',
      '  if ($zip.Entries.Count -gt 500) { throw "ZIP entry count exceeds limit" }',
      '  [long]$totalBytes = 0',
      '  foreach ($entry in $zip.Entries) {',
      '    $name = $entry.FullName -replace "/", "\\"',
      '    if ([string]::IsNullOrEmpty($name) -or $name.EndsWith("\\")) { continue }',
      '    if ([System.IO.Path]::IsPathRooted($name) -or $name.Contains("..") -or $name.Contains(":")) { throw "Unsafe ZIP entry path: $name" }',
      '    if ($entry.Length -gt 209715200) { throw "ZIP entry too large: $name" }',
      '    $totalBytes += $entry.Length',
      '    if ($totalBytes -gt 314572800) { throw "ZIP uncompressed size exceeds limit" }',
      '    $target = [System.IO.Path]::GetFullPath((Join-Path $destDir $name))',
      '    if (-not $target.StartsWith($destDir, [System.StringComparison]::OrdinalIgnoreCase)) { throw "ZIP slip blocked: $name" }',
      '    $parent = [System.IO.Path]::GetDirectoryName($target)',
      '    [System.IO.Directory]::CreateDirectory($parent) | Out-Null',
      '    [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)',
      '  }',
      '} finally { $zip.Dispose() }',
    ].join('; ');

    execFile(
      'powershell.exe',
      ['-NoProfile', '-NonInteractive', '-Command', script],
      {
        env: { ...process.env, DG_ZIP_PATH: zipPath, DG_DEST_DIR: destDir },
        timeout: 60000,
        windowsHide: true,
        maxBuffer: 512 * 1024,
      },
      (err, _stdout, stderr) => {
        if (err) {
          rejectPromise(new Error(`解压失败: ${(stderr || err.message || '').trim().slice(0, 300)}`));
        } else {
          resolvePromise();
        }
      },
    );
  });
}

export async function checkForUpdate({ currentVersion, fetchImpl = fetch } = {}) {
  const res = await fetchWithTimeout(LATEST_API_URL, {
    fetchImpl,
    headers: { Accept: 'application/vnd.github+json' },
    timeoutMs: 10000,
  });
  if (res.status === 403 || res.status === 429) {
    return { status: 'rate-limited', currentVersion, error: 'GitHub API 请求过于频繁，请稍后重试。' };
  }
  if (res.status === 404) {
    return { status: 'no-release', currentVersion, error: '暂未找到已发布的正式版本。' };
  }
  if (!res.ok) {
    return { status: 'error', currentVersion, error: `检查更新失败 (HTTP ${res.status})` };
  }

  const release = await res.json();
  const tag = typeof release?.tag_name === 'string' ? release.tag_name.trim() : '';
  if (!isValidTag(tag)) {
    return { status: 'error', currentVersion, error: '远端版本号格式无效' };
  }
  const latestVersion = normalizeVersion(tag);
  const cmp = compareSemver(latestVersion, currentVersion);
  const releaseUrl = isSafeReleasePageUrl(release?.html_url)
    ? release.html_url
    : `${RELEASE_PAGE_PREFIX}tag/${tag}`;
  const sumsAsset = findAsset(release, (name) => name === 'SHA256SUMS.txt');
  const sourceAsset = findAsset(
    release,
    (name) => name === `${PLUGIN_ID}-${tag}-source.zip`,
  );
  const fullAsset = findAsset(
    release,
    (name) => name === `${PLUGIN_ID}-${tag}-win-x64.zip`,
  );
  const chosenAsset = sourceAsset || fullAsset;
  const canInstall = Boolean(
    cmp > 0
      && sumsAsset
      && isSafeDownloadUrl(sumsAsset.browser_download_url, tag)
      && chosenAsset
      && isSafeDownloadUrl(chosenAsset.browser_download_url, tag),
  );

  return {
    status: cmp > 0 ? 'available' : 'current',
    currentVersion,
    latestVersion,
    tag,
    releaseUrl,
    publishedAt: typeof release?.published_at === 'string' ? release.published_at : null,
    notes: typeof release?.body === 'string' ? release.body.slice(0, 4000) : '',
    canInstall,
    packageKind: sourceAsset ? 'source' : (fullAsset ? 'full' : null),
    packageName: chosenAsset ? chosenAsset.name : null,
    provenance: {
      repo: UPDATE_REPO,
      releaseUrl,
      downloadBaseUrl: `${RELEASE_DOWNLOAD_PREFIX}${tag}/`,
      packageUrl: chosenAsset && isSafeDownloadUrl(chosenAsset.browser_download_url, tag)
        ? chosenAsset.browser_download_url
        : null,
      packageSizeBytes: typeof chosenAsset?.size === 'number' ? chosenAsset.size : null,
      packageApiSha256: parseAssetDigest(chosenAsset),
      sumsUrl: sumsAsset && isSafeDownloadUrl(sumsAsset.browser_download_url, tag)
        ? sumsAsset.browser_download_url
        : null,
      verifySource: 'SHA256SUMS.txt + GitHub Release API digest',
    },
  };
}

function validateStagedPlugin(stageDir, expectedVersion) {
  const manifestPath = join(stageDir, 'plugin.json');
  if (!existsSync(manifestPath)) {
    throw new Error('更新包缺少 plugin.json');
  }
  const st = statSync(manifestPath);
  if (!st.isFile() || st.size > 32 * 1024) {
    throw new Error('更新包 plugin.json 无效或超出 32 KiB 限制');
  }
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  if (manifest?.name !== PLUGIN_ID) {
    throw new Error(`更新包插件 ID 不匹配: ${manifest?.name}`);
  }
  if (normalizeVersion(manifest?.version) !== normalizeVersion(expectedVersion)) {
    throw new Error(`更新包版本 (${manifest?.version}) 与目标版本 (${expectedVersion}) 不一致`);
  }
  const sourcePath = join(stageDir, 'native', 'SOURCE.json');
  if (!existsSync(sourcePath)) {
    throw new Error('更新包缺少 native/SOURCE.json');
  }
  const sourceMeta = JSON.parse(readFileSync(sourcePath, 'utf8'));
  const expectedBinarySha = typeof sourceMeta?.binarySha256 === 'string'
    ? sourceMeta.binarySha256.toLowerCase()
    : '';
  if (sourceMeta?.protocol !== 'ag-guardian-v5' || !SHA256_RE.test(expectedBinarySha)) {
    throw new Error('更新包 native/SOURCE.json 协议或哈希字段无效');
  }
  return { manifest, expectedBinarySha };
}

function replaceManagedItemsWithRollback(stageDir, pluginRoot, backupDir) {
  mkdirSync(backupDir, { recursive: true });
  const movedBack = [];
  try {
    for (const item of MANAGED_ITEMS) {
      const dst = join(pluginRoot, item);
      const bak = join(backupDir, item);
      if (existsSync(dst)) {
        cpSync(dst, bak, { recursive: true, force: true });
        movedBack.push(item);
      }
    }
    for (const item of MANAGED_ITEMS) {
      const src = join(stageDir, item);
      if (!existsSync(src)) continue;
      const dst = join(pluginRoot, item);
      if (existsSync(dst)) {
        rmSync(dst, { recursive: true, force: true });
      }
      cpSync(src, dst, { recursive: true, force: true });
    }
  } catch (err) {
    // Roll back every backed-up item
    for (const item of movedBack) {
      const dst = join(pluginRoot, item);
      const bak = join(backupDir, item);
      try {
        if (existsSync(dst)) rmSync(dst, { recursive: true, force: true });
        if (existsSync(bak)) cpSync(bak, dst, { recursive: true, force: true });
      } catch {}
    }
    throw err;
  }
}

export function createUpdater({ env = process.env, currentVersion, fetchImpl = fetch, extractZipFn = safeExtractZipWindows, pluginRootOverride = null } = {}) {
  let state = { status: 'idle', at: Date.now() };
  let busy = false;

  const setState = (next) => {
    state = { ...next, at: Date.now() };
  };

  const getStatus = () => ({ ...state });

  const check = async () => checkForUpdate({ currentVersion, fetchImpl });

  const install = async ({ tag, version }) => {
    if (busy) {
      return { ok: false, status: state.status, error: '已有更新任务正在进行中' };
    }
    if (!isValidTag(tag)) {
      throw new Error('目标版本标签格式无效');
    }
    const targetVersion = normalizeVersion(version || tag);
    if (compareSemver(targetVersion, currentVersion) <= 0) {
      throw new Error(`目标版本 v${targetVersion} 不高于当前版本 v${currentVersion}`);
    }

    busy = true;
    const paths = resolvePaths(env);
    const pluginRoot = pluginRootOverride ? resolve(pluginRootOverride) : paths.pluginRoot;
    const workRoot = join(paths.dataDir, 'update-tmp');
    const stageDir = join(workRoot, 'stage');
    const binStageDir = join(workRoot, 'bin-stage');
    const backupDir = join(workRoot, `backup-${Date.now()}`);

    const run = async () => {
      try {
        setState({ status: 'preparing', targetVersion, tag });
        rmSync(workRoot, { recursive: true, force: true });
        mkdirSync(workRoot, { recursive: true });
        mkdirSync(stageDir, { recursive: true });

        const metaRes = await fetchWithTimeout(`${TAG_API_PREFIX}${encodeURIComponent(tag)}`, {
          fetchImpl,
          headers: { Accept: 'application/vnd.github+json' },
          timeoutMs: 12000,
        });
        if (!metaRes.ok) {
          throw new Error(`读取 Release 元信息失败 (HTTP ${metaRes.status})`);
        }
        const release = await metaRes.json();
        if (release?.tag_name !== tag) {
          throw new Error('Release 标签不匹配');
        }

        const sumsAsset = findAsset(release, (name) => name === 'SHA256SUMS.txt');
        const sourceAsset = findAsset(release, (name) => name === `${PLUGIN_ID}-${tag}-source.zip`);
        const fullAsset = findAsset(release, (name) => name === `${PLUGIN_ID}-${tag}-win-x64.zip`);
        const chosenAsset = sourceAsset || fullAsset;
        if (!sumsAsset || !chosenAsset) {
          throw new Error('Release 缺少安装包或 SHA256SUMS.txt');
        }

        setState({ status: 'downloading', targetVersion, tag, packageName: chosenAsset.name });
        const sumsBuf = await downloadBoundedBytes(sumsAsset.browser_download_url, tag, MAX_SUMS_BYTES, { fetchImpl, timeoutMs: 15000 });
        const sumsMap = parseSha256Sums(sumsBuf.toString('utf8'));
        const expectedZipHash = sumsMap.get(chosenAsset.name);
        if (!expectedZipHash || !SHA256_RE.test(expectedZipHash)) {
          throw new Error(`SHA256SUMS.txt 中缺少 ${chosenAsset.name} 的校验值`);
        }

        const maxZipBytes = sourceAsset ? MAX_SOURCE_ZIP_BYTES : MAX_FULL_ZIP_BYTES;
        const zipBuf = await downloadBoundedBytes(chosenAsset.browser_download_url, tag, maxZipBytes, { fetchImpl, timeoutMs: 120000 });

        setState({ status: 'verifying', targetVersion, tag });
        const actualZipHash = sha256Buffer(zipBuf);
        if (actualZipHash !== expectedZipHash) {
          throw new Error(`安装包 SHA-256 校验失败（期望 ${expectedZipHash.slice(0, 12)}…，实际 ${actualZipHash.slice(0, 12)}…）`);
        }
        const apiZipDigest = parseAssetDigest(chosenAsset);
        if (apiZipDigest && apiZipDigest !== actualZipHash) {
          throw new Error(`安装包与 GitHub API digest 不一致（API ${apiZipDigest.slice(0, 12)}…，实际 ${actualZipHash.slice(0, 12)}…）`);
        }

        const zipPath = join(workRoot, chosenAsset.name);
        writeFileSync(zipPath, zipBuf);
        await extractZipFn(zipPath, stageDir);

        const { expectedBinarySha } = validateStagedPlugin(stageDir, targetVersion);

        // Reuse existing verified ag-guardian-host.exe whenever binarySha256 is unchanged
        let reusedBinary = false;
        const stagedExe = join(stageDir, 'native', 'ag-guardian-host.exe');
        const currentExe = join(pluginRoot, 'native', 'ag-guardian-host.exe');
        if (existsSync(stagedExe) && sha256File(stagedExe) === expectedBinarySha) {
          // Full package already contains verified exe
        } else if (existsSync(currentExe) && sha256File(currentExe) === expectedBinarySha) {
          mkdirSync(join(stageDir, 'native'), { recursive: true });
          cpSync(currentExe, stagedExe, { force: true });
          reusedBinary = true;
        } else {
          const binAsset = findAsset(release, (name) => name === BINARY_ASSET_NAME);
          const expectedBinZipHash = sumsMap.get(BINARY_ASSET_NAME);
          if (!binAsset || !expectedBinZipHash) {
            throw new Error(`需要更新审查引擎二进制，但 Release 缺少 ${BINARY_ASSET_NAME} 或其哈希`);
          }
          setState({ status: 'downloading', targetVersion, tag, packageName: BINARY_ASSET_NAME });
          const binZipBuf = await downloadBoundedBytes(binAsset.browser_download_url, tag, MAX_FULL_ZIP_BYTES, { fetchImpl, timeoutMs: 120000 });
          setState({ status: 'verifying', targetVersion, tag });
          if (sha256Buffer(binZipBuf) !== expectedBinZipHash) {
            throw new Error(`${BINARY_ASSET_NAME} SHA-256 校验失败`);
          }
          const binZipPath = join(workRoot, BINARY_ASSET_NAME);
          writeFileSync(binZipPath, binZipBuf);
          mkdirSync(binStageDir, { recursive: true });
          await extractZipFn(binZipPath, binStageDir);
          const extractedExe = join(binStageDir, 'ag-guardian-host.exe');
          if (!existsSync(extractedExe) || sha256File(extractedExe) !== expectedBinarySha) {
            throw new Error('解压后的 ag-guardian-host.exe 与 native/SOURCE.json 哈希不匹配');
          }
          mkdirSync(join(stageDir, 'native'), { recursive: true });
          cpSync(extractedExe, stagedExe, { force: true });
        }

        // Preserve or record local node.exe path so scripts/run-hook.cmd survives malformed Windows PATH across updates
        const stagedScriptsDir = join(stageDir, 'scripts');
        if (existsSync(stagedScriptsDir)) {
          const existingNodePathFile = join(pluginRoot, 'scripts', '.node-path');
          const stagedNodePathFile = join(stagedScriptsDir, '.node-path');
          if (existsSync(existingNodePathFile)) {
            cpSync(existingNodePathFile, stagedNodePathFile, { force: true });
          } else if (process.execPath && existsSync(process.execPath) && /node(\.exe)?$/i.test(process.execPath)) {
            writeFileSync(stagedNodePathFile, process.execPath, 'utf8');
          }
        }

        setState({ status: 'installing', targetVersion, tag });
        replaceManagedItemsWithRollback(stageDir, pluginRoot, backupDir);
        setState({
          status: 'completed',
          targetVersion,
          tag,
          packageName: chosenAsset.name,
          verifiedSha256: actualZipHash,
          reusedBinary,
          restartRequired: true,
        });
      } catch (err) {
        const message = String(err?.message || err).slice(0, 300);
        setState({
          status: 'failed',
          targetVersion,
          tag,
          error: message,
        });
      } finally {
        busy = false;
        try { rmSync(workRoot, { recursive: true, force: true }); } catch {}
      }
    };

    const done = run();
    return { ok: true, status: 'preparing', targetVersion, tag, _done: done };
  };

  return { check, install, getStatus };
}
