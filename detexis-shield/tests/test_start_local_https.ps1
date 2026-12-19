$ErrorActionPreference = 'Stop'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('shield tls test ' + [guid]::NewGuid().ToString('N'))
$fixtureTools = Join-Path $fixture 'tools'
New-Item -ItemType Directory -Path $fixtureTools | Out-Null

function Invoke-RestMethod {
    param([string]$Uri, [int]$TimeoutSec)
    if ($Uri -ne 'http://127.0.0.1:8000/ready') { throw 'Unexpected readiness URL.' }
    @{ok = $true}
}

try {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../tools/start_local_https.ps1') -Destination $fixtureTools
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot '../tools/local_tls_ports.ps1') -Destination $fixtureTools
    Set-Content -LiteralPath (Join-Path $fixture '.computer.env') -Value '# Synthetic fixture'
    Set-Content -LiteralPath (Join-Path $fixtureTools 'native_command.ps1') -Value @'
function Invoke-ShieldNative {
    param([string]$Program, [string[]]$Arguments)
    if ($Program -ne 'docker') { throw 'Unexpected native program.' }
    if ($Arguments[0] -eq 'info') { return }
    if (($Arguments -join ' ') -eq 'start fixture-proxy') { $fixtureCalls.Add('start'); return }
    if ($Arguments[0] -eq 'inspect') {
        return '{"8443/tcp":[{"HostIp":"127.0.0.1","HostPort":"8443"},{"HostIp":"::1","HostPort":"8443"}]}'
    }
    $composeArgs = (($Arguments -join ' ') -split ' --profile localtls ', 2)[-1]
    switch -Exact ($composeArgs) {
        'config --quiet' { return }
        'ps --all --quiet localproxy' { if ($fixtureHasProxy) { 'fixture-proxy' }; return }
        'up -d --no-build --no-deps --no-recreate localproxy' { $fixtureCalls.Add('create'); return }
        'ps -q localproxy' { return 'fixture-proxy' }
    }
    if ($composeArgs -like 'cp fixture-proxy:*') {
        Set-Content -LiteralPath $Arguments[-1] -Value 'Synthetic certificate'
        return
    }
    throw "Unexpected Docker arguments: $composeArgs"
}
'@
    foreach ($fixtureHasProxy in @($true, $false)) {
        $fixtureCalls = [System.Collections.Generic.List[string]]::new()
        $exportDirectory = Join-Path $fixture "export-$fixtureHasProxy"
        & (Join-Path $fixtureTools 'start_local_https.ps1') -CertificateDirectory $exportDirectory | Out-Null
        $expected = if ($fixtureHasProxy) { 'start' } else { 'create' }
        if ($fixtureCalls.Count -ne 1 -or $fixtureCalls[0] -ne $expected) {
            throw "Expected exactly one proxy lifecycle action: $expected."
        }
        $certificate = @(Get-ChildItem -LiteralPath $exportDirectory -Filter '*.crt' -File)
        if ($certificate.Count -ne 1 -or (Get-Content -LiteralPath $certificate[0].FullName) -ne 'Synthetic certificate') {
            throw 'Expected exactly one exported certificate from the selected proxy.'
        }
    }
    Write-Output 'Existing proxies are started in place and new proxies are created without replacement.'
} finally {
    foreach ($folder in @('export-True', 'export-False', 'tools', '.')) {
        $target = Join-Path $fixture $folder
        if (Test-Path -LiteralPath $target -PathType Container) {
            Get-ChildItem -LiteralPath $target -File -Force | Remove-Item -Force
            Remove-Item -LiteralPath $target
        }
    }
}
