# Stop the background pcloud SSH tunnel watcher and its child ssh.exe process.
$ErrorActionPreference = 'SilentlyContinue'
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$PidFile = Join-Path $RepoRoot '.local\pcloud-tunnel.pid'
if (Test-Path -LiteralPath $PidFile) {
    $raw = (Get-Content -LiteralPath $PidFile -Raw).Trim()
    foreach ($part in ($raw -split ',')) {
        if ($part -match '^\d+$') {
            Stop-Process -Id ([int]$part) -Force
        }
    }
    Remove-Item -LiteralPath $PidFile -Force
}
