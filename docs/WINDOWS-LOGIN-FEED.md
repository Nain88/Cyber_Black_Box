# Windows failed sign-in feed

Use this optional feed if the local Windows collector needs Security event 4625
and its normal account cannot read the Security log. The scheduled reader runs
under the enrolled administrator's interactive session. It consults the newest
Security record ID, then writes XML only for failed logons from
Microsoft-Windows-Security-Auditing since enrollment. The XML may contain
account names and IP addresses. Keep the feed folder protected.

## Install or upgrade

Use an elevated Windows PowerShell 5.1 session in the project root. On a new
machine, run the following command once.

~~~powershell
.\scripts\install-login-feed.ps1
~~~

For an existing installation, use the same account that enrolled the feed.
Plan a short maintenance window. Let an active task finish before proceeding.

~~~powershell
$name = 'Cyber Black Box - Windows failed login feed'
Get-ScheduledTask -TaskPath '\' -TaskName $name | Select-Object TaskName, State
~~~

When the task is idle, disable its triggers and run the upgrade.

~~~powershell
Disable-ScheduledTask -TaskPath '\' -TaskName $name
.\scripts\install-login-feed.ps1 -Upgrade
~~~

The upgrade checks the task identity, protected folder and reader permissions,
keeps the original enrollment timestamp, and saves the previous reader to a
backup path printed on screen. The first scan runs synchronously and may take
longer than subsequent reads. The upgrade re-enables the task after that scan
succeeds. If it fails, inspect the error and the task state before retrying.
Do not delete the feed or broaden its permissions to bypass a failed check.

## Check the result

Enable both `enable_events` and `login_feed_4625` in the collector configuration.
The task runs on failed sign-ins and every minute while its enrolled user is
signed in. Check its most recent result and the file age without printing XML.

~~~powershell
$name = 'Cyber Black Box - Windows failed login feed'
Get-ScheduledTaskInfo -TaskPath '\' -TaskName $name | Select-Object LastRunTime, LastTaskResult
Get-Item -LiteralPath "$env:ProgramData\CyberBlackBox-LoginFeed\failures.json" |
    Select-Object LastWriteTime, Length
~~~

A successful task run should report zero. The collector marks a feed older than
180 seconds stale. Check the interactive session, task history, and Security
audit configuration if no recent data appears. A fresh file can be empty when
no failed sign-in has been logged since enrollment.

## Behavior and limits

Each run stores the channel's latest record number together with at most 512
matching events in chronological order. Later runs stop at the prior boundary.
The same record number at that boundary is never forwarded a second time.
The file is refreshed even during quiet periods. An older feed without a
cursor is rebuilt from the retained Security log. A lower channel record
number also causes a rebuild. If the log is cleared and already exceeds the
previous record number before the next read, the reset may go undetected.

The feed has a 16 MiB limit. If more than 512 failures arrive between agent
reads, or older records have rotated out, some records may be unavailable.
Review the collector's capacity warnings. The feed is a temporary handoff,
and the original Windows Security log remains on the endpoint.
