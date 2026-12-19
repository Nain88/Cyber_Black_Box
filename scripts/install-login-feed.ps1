#Requires -RunAsAdministrator
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
$sid=$me.User.Value
$root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CyberBlackBox-LoginFeed'
if (Test-Path -LiteralPath $root) { throw 'Review existing protected feed folder before reinstalling.' }
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetAccessRuleProtection($true,$false)
foreach($principal in @('S-1-5-18','S-1-5-32-544',$sid)){
    $rights=if($principal -eq $sid){'ReadAndExecute'}else{'FullControl'}
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($principal),$rights,'ContainerInherit,ObjectInherit','None','Allow'))
}
[IO.Directory]::CreateDirectory($root,$acl) | Out-Null
$start=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$taskBody=@'
$ErrorActionPreference='Stop'
$dir=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CyberBlackBox-LoginFeed'
if((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid feed folder'}
$dest=Join-Path $dir 'failures.json'
$filter="*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4625 and TimeCreated[@SystemTime >= 'START_UTC']]]"
$query=[System.Diagnostics.Eventing.Reader.EventLogQuery]::new('Security',[System.Diagnostics.Eventing.Reader.PathType]::LogName,$filter)
$query.ReverseDirection=$true
$reader=[System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
$items=New-Object 'System.Collections.Generic.List[string]'
try {
    while($items.Count -lt 512 -and ($event=$reader.ReadEvent())){
        try {$items.Add($event.ToXml())} finally {$event.Dispose()}
    }
} finally {$reader.Dispose()}
$items.Reverse()
$json=ConvertTo-Json -InputObject @{updated=[DateTime]::UtcNow.ToString('o');events=$items.ToArray()} -Compress
$tmp=Join-Path $dir ([guid]::NewGuid().ToString('N'))
[IO.File]::WriteAllText($tmp,$json,[Text.UTF8Encoding]::new($false))
if([IO.File]::Exists($dest)){[IO.File]::Replace($tmp,$dest,($dest+'.bak'));[IO.File]::Delete($dest+'.bak')}
else{[IO.File]::Move($tmp,$dest)}
'@ -replace 'START_UTC',$start
$script=Join-Path $root 'Read-4625.ps1'
[IO.File]::WriteAllText($script,$taskBody)
$exe=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$action=New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -File "'+$script+'"') -WorkingDirectory ([Environment]::SystemDirectory)
$timer=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$trigger=New-CimInstance -CimClass (Get-CimClass -Namespace Root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger) -ClientOnly
$trigger.Enabled=$true
$trigger.Subscription='<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[EventID=4625]]</Select></Query></QueryList>'
$principal=New-ScheduledTaskPrincipal -UserId $sid -RunLevel Highest -LogonType Interactive
$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
$name='Cyber Black Box - Windows failed login feed'
Register-ScheduledTask -TaskName $name -Action $action -Trigger @($timer,$trigger) -Principal $principal -Settings $settings -Description 'Local read-only feed of Windows Security 4625 records since enrollment for the Windows agent.' | Out-Null
Start-ScheduledTask -TaskName $name