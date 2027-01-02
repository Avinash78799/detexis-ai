param([string]$Railway = "railway", [string]$Python = "python",
      [ValidateSet("0013", "0014", "0015")][string]$ExpectedRevision = "0015")
$ErrorActionPreference = "Stop"
$keyFile = Join-Path $HOME '.detexis-shield\railway\restore-key.dpapi'
$secure = Get-Content -LiteralPath $keyFile | ConvertTo-SecureString
try {
    $credentials = & $Railway bucket credentials --bucket shield-backups --json | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or !$credentials.bucketName) { throw "Bucket unavailable" }
    @{identity=[System.Net.NetworkCredential]::new('', $secure).Password; credentials=$credentials; expected_revision=$ExpectedRevision} |
        ConvertTo-Json -Depth 4 -Compress | & $Python "$PSScriptRoot\verify_cloud.py"
    if ($LASTEXITCODE -ne 0) { throw "Restore verification failed" }
} finally {
    $credentials = $null
    $secure.Dispose()
}
