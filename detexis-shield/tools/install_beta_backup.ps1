# Register only the current user's backup check. No credentials or elevation.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$Python)
$ErrorActionPreference = 'Stop'
$name = 'Detexis Shield - verified beta backup'
$pythonPath = (Resolve-Path -LiteralPath $Python).Path
if ([IO.Path]::GetFileName($pythonPath) -ne 'pythonw.exe') {
    throw 'Pass the path to pythonw.exe to run the task without opening a window.'
}
$toolPath = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'beta_ops.py')).Path
$owner = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$principal = New-ScheduledTaskPrincipal -UserId $owner -LogonType Interactive -RunLevel Limited
$action = New-ScheduledTaskAction -Execute $pythonPath -WorkingDirectory $PSScriptRoot -Argument ('-E -s -B "' + $toolPath + '" scheduled-backup')
$trigger = New-ScheduledTaskTrigger -Once -At ((Get-Date).AddMinutes(2)) -RepetitionInterval (New-TimeSpan -Hours 2)
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 45) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$description = 'Checks for a verified Shield beta backup every two hours. Rehearses restores and removes only verified scheduled sets after seven days. Never starts Docker or hosting.'
Register-ScheduledTask -TaskName $name -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Description $description
