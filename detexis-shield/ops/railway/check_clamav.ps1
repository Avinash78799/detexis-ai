# Check the installed private engine and the agent's actual view of its signatures.
[CmdletBinding()]
param([switch]$Repair)
$ErrorActionPreference = 'Stop'
$engine = 'detexis-shield-beta-clamav-1'
$agent = 'detexis-shield-av-agent'
foreach ($container in @($engine, $agent)) {
    $state = docker inspect --format '{{.State.Status}} {{json .HostConfig.PortBindings}} {{.HostConfig.NetworkMode}}' $container
    if ($LASTEXITCODE -ne 0 -or $state -notmatch '^(running|exited) (\{\}|null) detexis-shield-beta_') {
        throw "Check Docker Desktop, private networking and the installed $container container."
    }
    if ($state.StartsWith('exited ')) {
        if (!$Repair) { throw "$container is stopped. Use -Repair to start it." }
        docker start $container | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Failed to start $container" }
    }
}
$probe = @'
from app import malware
try:
    info = malware.engine_info('clamav')
    if malware.exchange('clamav', b'zINSTREAM\x00', b'Detexis harmless local verification') != 'stream: OK':
        raise SystemExit(1)
    print(info['engine'])
except (OSError, malware.ScanUnavailable):
    raise SystemExit(1)
'@
$deadline = (Get-Date).AddSeconds(180)
$reloaded = $false
do {
    $loaded = docker exec $agent python -c $probe
    if ($LASTEXITCODE -eq 0) {
        Write-Output "Local scan passed with $loaded"
        return
    }
    if (!$Repair) { break }
    $health = docker inspect --format '{{.State.Health.Status}}' $engine
    if ($health -eq 'healthy' -and !$reloaded) {
        $disk = docker exec $engine clamscan --version
        $active = docker exec $agent python -c "from app import malware; print(malware.exchange('clamav',b'zVERSION\x00'))"
        if ($LASTEXITCODE -eq 0 -and $disk -match '^ClamAV [^/]+/(\d+)/') {
            $latest = [long]$Matches[1]
            if ($active -match '^ClamAV [^/]+/(\d+)/' -and $latest -gt [long]$Matches[1]) {
                docker exec $engine clamdscan --reload
                $reloaded = $LASTEXITCODE -eq 0
            }
        }
    }
    Start-Sleep -Seconds 5
} while ((Get-Date) -lt $deadline)
throw 'The local scan could not be verified. Check freshclam and ClamAV logs. Keep file scanning unavailable until it passes.'
