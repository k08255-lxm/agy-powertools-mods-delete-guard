[CmdletBinding()]
param(
  [string]$InstallDir = (Join-Path $HOME '.gemini\config\plugins\agy-powertools-mods-delete-guard'),
  [string]$ReleaseTag = 'v1.0.6',
  [string]$Repo = 'k08255-lxm/agy-powertools-mods-delete-guard',
  [switch]$SkipBinaryDownload
)

$ErrorActionPreference = 'Stop'
$SourceRoot = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==> Installing Delete Guard (Powertools Mod) into $InstallDir" -ForegroundColor Cyan

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

# Copy plugin files (excluding .git and dist)
$items = @(
  'plugin.json', 'hooks.json', 'LICENSE', 'NOTICE', 'PROVENANCE.md', 'README.md',
  'install.ps1', 'uninstall.ps1', 'assets', 'lib', 'scripts', 'sidecars', 'skills', 'native'
)
foreach ($item in $items) {
  $srcPath = Join-Path $SourceRoot $item
  if (Test-Path $srcPath) {
    $dstPath = Join-Path $InstallDir $item
    if (Test-Path $srcPath -PathType Container) {
      New-Item -ItemType Directory -Force -Path $dstPath | Out-Null
      Copy-Item -Path (Join-Path $srcPath '*') -Destination $dstPath -Recurse -Force
    } else {
      Copy-Item -Path $srcPath -Destination $dstPath -Force
    }
  }
}

# Record resolved node.exe path so cmd /c PreToolUse hooks keep working even if PATH is malformed or truncated
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if ($nodeCmd -and $nodeCmd.Source -and (Test-Path $nodeCmd.Source)) {
  $nodePathFile = Join-Path $InstallDir 'scripts\.node-path'
  [System.IO.File]::WriteAllText($nodePathFile, $nodeCmd.Source, [System.Text.UTF8Encoding]::new($false))
  Write-Host "  [OK] Recorded Node.js path for hook launcher: $($nodeCmd.Source)" -ForegroundColor Green
}

# Ensure native/ag-guardian-host.exe is present and SHA-256 verified against native/SOURCE.json
$sourceManifestPath = Join-Path $InstallDir 'native\SOURCE.json'
$manifest = Get-Content $sourceManifestPath -Raw | ConvertFrom-Json
$expectedSha = $manifest.binarySha256.ToLowerInvariant()
$targetExe = Join-Path $InstallDir 'native\ag-guardian-host.exe'

function Test-GuardianSha256([string]$Path, [string]$Expected) {
  if (-not (Test-Path $Path)) { return $false }
  $actual = (Get-FileHash $Path -Algorithm SHA256).Hash.ToLowerInvariant()
  return $actual -eq $Expected
}

if (Test-GuardianSha256 $targetExe $expectedSha) {
  Write-Host "  [OK] native/ag-guardian-host.exe verified (SHA-256 matches SOURCE.json)" -ForegroundColor Green
} else {
  # Reuse an already verified local gravity-guardian binary if present
  $localCandidate = Join-Path $HOME '.gemini\config\plugins\gravity-guardian\native\ag-guardian-host.exe'
  if (Test-GuardianSha256 $localCandidate $expectedSha) {
    Write-Host "  [OK] Copying verified local ag-guardian-host.exe from gravity-guardian..." -ForegroundColor Green
    Copy-Item -Force $localCandidate $targetExe
  } elseif (-not $SkipBinaryDownload) {
    $assetUrl = "https://github.com/$Repo/releases/download/$ReleaseTag/ag-guardian-host-win-x64.zip"
    $tmpZip = "$targetExe.download.zip"
    $tmpDir = "$targetExe.extract.tmp"
    Write-Host "  [DL] Downloading ag-guardian-host-win-x64.zip (~45 MB) from $assetUrl ..." -ForegroundColor Yellow
    try {
      Invoke-WebRequest -Uri $assetUrl -OutFile $tmpZip -UseBasicParsing
      if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
      Expand-Archive -Path $tmpZip -DestinationPath $tmpDir -Force
      $extracted = Join-Path $tmpDir 'ag-guardian-host.exe'
      if (-not (Test-GuardianSha256 $extracted $expectedSha)) {
        throw "SHA-256 mismatch for downloaded ag-guardian-host.exe! Expected $expectedSha"
      }
      Move-Item -Force $extracted $targetExe
      Write-Host "  [OK] Downloaded and SHA-256 verified native/ag-guardian-host.exe" -ForegroundColor Green
    } finally {
      if (Test-Path $tmpZip) { Remove-Item -Force $tmpZip }
      if (Test-Path $tmpDir) { Remove-Item -Recurse -Force $tmpDir }
    }
  } else {
    Write-Warning "native/ag-guardian-host.exe was skipped (-SkipBinaryDownload). Layer 1 hard fuse works locally; Layer 2 model review requires the binary."
  }
}

Write-Host ""
Write-Host "Install complete!" -ForegroundColor Green
Write-Host "  Plugin dir : $InstallDir"
Write-Host "  Data dir   : $(Join-Path $HOME '.gemini\antigravity\plugin_data\agy-powertools-mods-delete-guard')"
Write-Host "  Next step  : Restart or refresh Antigravity, then enable Delete Guard in Plugins / Powertools -> 设置 -> 高级功能 -> 插件的插件."
