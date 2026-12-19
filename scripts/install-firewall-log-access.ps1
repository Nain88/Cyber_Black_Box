#Requires -RunAsAdministrator
[CmdletBinding()]
param([Parameter(Mandatory)][ValidatePattern('^S-1-5-21-(\d+-){3}\d+$')][string]$SensorSid)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($identity.User.Value -ne $SensorSid) { throw 'Run as the Windows account used by the local collector.' }
$name = "Cyber Black Box - Firewall log read access - $SensorSid"
# Store the fixed action directly in Task Scheduler. Never run editable project files elevated on a timer.
$repair = @'
$ErrorActionPreference = 'Stop'
$folder = Join-Path ([Environment]::SystemDirectory) 'LogFiles\Firewall'
$file = Join-Path $folder 'pfirewall.log'
if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { exit 2 }
foreach ($path in @((Split-Path $folder),$folder,$file)) {
    if ((Get-Item -Force -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 3 }
}
$sid = [Security.Principal.SecurityIdentifier]::new('SENSOR_SID')
$rules = (Get-Acl -LiteralPath $file).GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
$read = [Security.AccessControl.FileSystemRights]::Read
foreach ($rule in $rules) {
    if ($rule.IdentityReference -eq $sid -and $rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band $read) -eq $read) { exit 0 }
}
& (Join-Path ([Environment]::SystemDirectory) 'icacls.exe') $file /grant ('*' + $sid.Value + ':(R)') /L
exit $LASTEXITCODE
'@ -replace 'SENSOR_SID',$SensorSid
$exe = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$action = New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -Command "' + $repair + '"') -WorkingDirectory ([Environment]::SystemDirectory)
$logon = New-ScheduledTaskTrigger -AtLogOn -User $identity.Name
$timer = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
$principal = New-ScheduledTaskPrincipal -UserId $SensorSid -RunLevel Highest -LogonType Interactive
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
$description = 'Restore read access only for the local collector user on pfirewall.log if Windows recreates the file.'
Register-ScheduledTask -TaskName $name -Action $action -Trigger @($logon,$timer) -Principal $principal -Settings $settings -Description $description -Force | Out-Null
Start-ScheduledTask -TaskName $name
