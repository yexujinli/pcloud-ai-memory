# Keepalive SSH local port forward for pcloud (default 127.0.0.1:18080).
$ErrorActionPreference = 'SilentlyContinue'

$SshExe = if ($env:PCLOUD_SSH_EXE) { $env:PCLOUD_SSH_EXE } else { 'C:\Windows\System32\OpenSSH\ssh.exe' }
$KnownHosts = if ($env:PCLOUD_KNOWN_HOSTS) { $env:PCLOUD_KNOWN_HOSTS } else { Join-Path $env:USERPROFILE '.ssh\known_hosts' }
$TargetHost = if ($env:PCLOUD_SSH_TARGET) { $env:PCLOUD_SSH_TARGET.Trim() } else { 'pcloud-tunnel@YOUR_SERVER_IP' }
$LocalPort = if ($env:PCLOUD_LOCAL_PORT) { [int]$env:PCLOUD_LOCAL_PORT } else { 18080 }
$RemotePort = if ($env:PCLOUD_REMOTE_PORT) { [int]$env:PCLOUD_REMOTE_PORT } else { 18080 }

if (
    [string]::IsNullOrWhiteSpace($TargetHost) -or
    $TargetHost -in @('pcloud-tunnel@YOUR_SERVER_IP', 'root@YOUR_SERVER_IP') -or
    $TargetHost -match '^-' -or
    $TargetHost -match '[\s\x00-\x1f]'
) {
    Write-Error 'Set $env:PCLOUD_SSH_TARGET to a valid user@host (e.g. pcloud-tunnel@203.0.113.10) before starting the tunnel.'
    exit 2
}
if ($LocalPort -lt 1 -or $LocalPort -gt 65535 -or $RemotePort -lt 1 -or $RemotePort -gt 65535) {
    Write-Error 'PCLOUD_LOCAL_PORT and PCLOUD_REMOTE_PORT must be between 1 and 65535.'
    exit 2
}

$RepoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$LogFile = Join-Path $RepoRoot '.local\pcloud-tunnel.log'
$PidFile = Join-Path $RepoRoot '.local\pcloud-tunnel.pid'

$mutexCreated = $false
$mutex = New-Object System.Threading.Mutex($true, ('Local\PcloudSshTunnel' + $LocalPort), [ref]$mutexCreated)
if (-not $mutexCreated) {
    exit 0
}

function Write-Log([string]$Msg) {
    try {
        $dir = Split-Path -Parent $LogFile
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt 65536)) {
            Move-Item -LiteralPath $LogFile -Destination ($LogFile + '.1') -Force
        }
        $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
        Add-Content -LiteralPath $LogFile -Value "[$ts] $Msg" -Encoding UTF8
    } catch {}
}

function Test-LocalPortBusy([int]$Port) {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $ar = $c.BeginConnect('127.0.0.1', $Port, $null, $null)
        $ok = $ar.AsyncWaitHandle.WaitOne(400)
        if ($ok -and $c.Connected) {
            $c.EndConnect($ar)
            $c.Close()
            return $true
        }
        $c.Close()
    } catch {}
    return $false
}

Write-Log 'tunnel watcher started'
try {
    while ($true) {
        if (Test-LocalPortBusy $LocalPort) {
            Write-Log "local port $LocalPort already listening; waiting 10s"
            Start-Sleep -Seconds 10
            continue
        }
        $args = @(
            '-N',
            '-L', "127.0.0.1:${LocalPort}:127.0.0.1:${RemotePort}",
            '-L', "[::1]:${LocalPort}:127.0.0.1:${RemotePort}",
            '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=yes',
            '-o', ('"UserKnownHostsFile=' + $KnownHosts + '"'),
            '-o', 'ForwardAgent=no',
            '-o', 'ExitOnForwardFailure=yes',
            '-o', 'ServerAliveInterval=30',
            '-o', 'ServerAliveCountMax=3',
            '-o', 'ConnectTimeout=10',
            '--',
            $TargetHost
        )
        Write-Log 'connecting ssh tunnel...'
        $proc = Start-Process -FilePath $SshExe -ArgumentList $args -WindowStyle Hidden -PassThru
        try { "$PID,$($proc.Id)" | Set-Content -LiteralPath $PidFile -Encoding ASCII } catch {}
        $proc.WaitForExit()
        Write-Log ("ssh exited with code " + $proc.ExitCode + "; reconnecting in 5s")
        Start-Sleep -Seconds 5
    }
} finally {
    try { $mutex.ReleaseMutex() } catch {}
    $mutex.Dispose()
}
