[CmdletBinding()]
param(
  [string]$InstallDir = (Join-Path $HOME '.gemini\config\plugins\agy-powertools-mods-delete-guard'),
  [switch]$PurgeData
)

$ErrorActionPreference = 'Stop'

if (Test-Path $InstallDir) {
  Remove-Item -Recurse -Force $InstallDir
  Write-Host "[OK] Removed plugin directory: $InstallDir" -ForegroundColor Green
} else {
  Write-Host "[INFO] Plugin directory not found: $InstallDir" -ForegroundColor Yellow
}

$dataDir = Join-Path $HOME '.gemini\antigravity\plugin_data\agy-powertools-mods-delete-guard'
if ($PurgeData) {
  if (Test-Path $dataDir) {
    Remove-Item -Recurse -Force $dataDir
    Write-Host "[OK] Removed private data directory: $dataDir" -ForegroundColor Green
  }
} else {
  Write-Host "[INFO] Kept private config/logs at: $dataDir (pass -PurgeData to remove)" -ForegroundColor Cyan
}
