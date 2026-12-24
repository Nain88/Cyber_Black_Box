#Requires -RunAsAdministrator
param([switch]$Upgrade)
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
$sid=$me.User.Value
$root=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CyberBlackBox-LoginFeed'
$name='Cyber Black Box - Windows failed login feed'
$script=Join-Path $root 'Read-4625.ps1'
if($Upgrade){
    $task=Get-ScheduledTask -TaskPath '\' -TaskName $name
    if($task.State -ne 'Disabled' -or $task.Principal.UserId -notin @($sid,$me.Name)){
        throw 'Disable the existing task and run as the original enrolling user.'
    }
    foreach($path in @($root,$script)){
        if((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected redirect'}
        $acl=Get-Acl -LiteralPath $path
        if($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-18','S-1-5-32-544',$sid)){throw 'Unexpected owner'}
        foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
            if($rule.AccessControlType -eq 'Allow' -and ($rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544',$sid) -or
               ($rule.IdentityReference.Value -eq $sid -and ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write)))){
                throw 'Unexpected feed permissions'
            }
        }
    }
    if([IO.File]::ReadAllText($script) -notmatch "(?:SystemTime >= '|enrolled = ')(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z)'"){throw 'Enrollment time unknown'}
    $start=$Matches[1]
}else{
    if (Test-Path -LiteralPath $root) { throw 'Review existing protected feed folder before reinstalling.' }
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach($principal in @('S-1-5-18','S-1-5-32-544',$sid)){
        $rights=if($principal -eq $sid){'ReadAndExecute'}else{'FullControl'}
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($principal),$rights,'ContainerInherit,ObjectInherit','None','Allow'))
    }
    [IO.Directory]::CreateDirectory($root,$acl) | Out-Null
    $start=[DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
}
$taskBody=@'
$ErrorActionPreference='Stop'
$dir=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'CyberBlackBox-LoginFeed'
if((Get-Item -LiteralPath $dir).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid feed folder'}
$dest=Join-Path $dir 'failures.json'
$enrolled = 'START_UTC'
function New-ReverseReader([string]$Filter){
    $query=[System.Diagnostics.Eventing.Reader.EventLogQuery]::new('Security',[System.Diagnostics.Eventing.Reader.PathType]::LogName,$Filter)
    $query.ReverseDirection=$true
    $reader=[System.Diagnostics.Eventing.Reader.EventLogReader]::new($query)
    $reader.BatchSize=1
    return $reader
}
# Read only record numbers for the channel boundary. Never serialize other events.
$upper=0L
$head=New-ReverseReader '*'
try {
    $latest=$head.ReadEvent()
    if($latest){try {$upper=[long]$latest.RecordId} finally {$latest.Dispose()}}
} finally {$head.Dispose()}
$items=New-Object 'System.Collections.Generic.List[string]'
$after=0L
if(Test-Path -LiteralPath $dest){
    $file=Get-Item -LiteralPath $dest
    if(($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.Length -gt 16MB){throw 'Invalid feed file'}
    $prior=[IO.File]::ReadAllText($dest) | ConvertFrom-Json
    if($prior.enrolled -eq ('since-'+$enrolled) -and $prior.last_record -match '^[1-9][0-9]*$' -and [long]$prior.last_record -le $upper){
        $after=[long]$prior.last_record
        foreach($xml in $prior.events){$items.Add($xml)}
    }
}
if($upper -gt $after){
    # Include a stop marker so a quiet minute does not scan the whole Security log.
    $criteria="Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4625 and TimeCreated[@SystemTime >= '$enrolled'] and EventRecordID > $after and EventRecordID <= $upper"
    $filter=if($after){"*[System[EventRecordID=$after or ($criteria)]]"}else{"*[System[$criteria]]"}
    $fresh=New-Object 'System.Collections.Generic.List[string]'
    $reader=New-ReverseReader $filter
    $previous=$null
    try {
        while($fresh.Count -lt 512 -and ($event=$reader.ReadEvent())){
            try {
                if($event.RecordId -le $after){break}
                if($event.RecordId -gt $upper -or $event.Id -ne 4625 -or $event.ProviderName -ne 'Microsoft-Windows-Security-Auditing'){throw 'Unexpected event'}
                # Only advance the feed cursor for a coherent reverse-ordered snapshot.
                if($event.RecordId -eq $previous){continue}
                if($null -ne $previous -and $event.RecordId -gt $previous){throw 'Unexpected event order'}
                $previous=$event.RecordId
                $fresh.Add($event.ToXml())
            } finally {$event.Dispose()}
        }
    } finally {$reader.Dispose()}
    $fresh.Reverse()
    $items.AddRange($fresh)
}
if($items.Count -gt 512){$items.RemoveRange(0,$items.Count-512)}
$json=ConvertTo-Json -InputObject @{updated=[DateTime]::UtcNow.ToString('o');events=$items.ToArray();last_record=[string]$upper;enrolled='since-'+$enrolled} -Compress
if([Text.Encoding]::UTF8.GetByteCount($json) -gt 16MB){throw 'Feed exceeds 16 MiB'}
$tmp=Join-Path $dir ([guid]::NewGuid().ToString('N'))
try {
    [IO.File]::WriteAllText($tmp,$json,[Text.UTF8Encoding]::new($false))
    if([IO.File]::Exists($dest)){[IO.File]::Replace($tmp,$dest,($dest+'.bak'));[IO.File]::Delete($dest+'.bak')}
    else{[IO.File]::Move($tmp,$dest)}
} finally {if([IO.File]::Exists($tmp)){[IO.File]::Delete($tmp)}}
'@ -replace 'START_UTC',$start
if($Upgrade){
    $tmp=Join-Path $root ([guid]::NewGuid().ToString('N'))
    $backup=$tmp+'.bak'
    [IO.File]::WriteAllText($tmp,$taskBody)
    [IO.File]::Replace($tmp,$script,$backup)
    Write-Host "Previous reader saved to $backup"
    # First scan can exceed the scheduled task's time limit.
    & $script
    Enable-ScheduledTask -TaskPath '\' -TaskName $name | Out-Null
    return
}
[IO.File]::WriteAllText($script,$taskBody)
$exe=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
$action=New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -File "'+$script+'"') -WorkingDirectory ([Environment]::SystemDirectory)
$timer=New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
$trigger=New-CimInstance -CimClass (Get-CimClass -Namespace Root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger) -ClientOnly
$trigger.Enabled=$true
$trigger.Subscription='<QueryList><Query Id="0" Path="Security"><Select Path="Security">*[System[EventID=4625]]</Select></Query></QueryList>'
$principal=New-ScheduledTaskPrincipal -UserId $sid -RunLevel Highest -LogonType Interactive
$settings=New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
Register-ScheduledTask -TaskName $name -Action $action -Trigger @($timer,$trigger) -Principal $principal -Settings $settings -Description 'Local read-only feed of Windows Security 4625 records since enrollment for the Windows agent.' | Out-Null
Start-ScheduledTask -TaskName $name
