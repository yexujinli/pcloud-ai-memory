# Stop the background pcloud SSH tunnel watcher and its child ssh.exe process.
$ErrorActionPreference = 'SilentlyContinue'
$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$PidFile = Join-Path $RepoRoot '.local\pcloud-tunnel.pid'
if (Test-Path -LiteralPath $PidFile) {
    $raw = (Get-Content -LiteralPath $PidFile -Raw).Trim()
    $allowedNames = @('ssh', 'powershell', 'pwsh', 'wscript')
    foreach ($part in ($raw -split ',')) {
        if ($part -match '^\d+$') {
            $procId = [int]$part
            $proc = Get-Process -Id $procId -ErrorAction SilentlyContinue
            if ($proc -and ($proc.ProcessName -in $allowedNames)) {
                Stop-Process -Id $procId -Force
            }
        }
    }
    Remove-Item -LiteralPath $PidFile -Force
}
