param([string]$InterfaceAlias,[ValidateRange(30,86400)][int]$Seconds=900,[ValidateRange(16,4096)][int]$MaxMiB=256,[switch]$Continuous,[string]$OutputDir)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$adapters=@(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' })
if ($InterfaceAlias) {$adapters=@($adapters | Where-Object Name -eq $InterfaceAlias)}
if ($adapters.Count -ne 1) {throw 'Specify one active physical adapter using -InterfaceAlias, for example Wi-Fi. List available adapters with Get-NetAdapter.'}
$adapter=$adapters[0]
$device='\Device\NPF_'+([guid]$adapter.InterfaceGuid).ToString('B').ToUpperInvariant()
$captureArgs = @('--device',$device,'--label',$adapter.Name,'--seconds',$Seconds,'--max-mib',$MaxMiB)
if ($Continuous) { $captureArgs += '--continuous' }
if ($OutputDir) { $captureArgs += @('--output',(Resolve-Path -LiteralPath $OutputDir).Path) }
$attemptLimit = if ($Continuous) { 3 } else { 1 }
Push-Location -LiteralPath $root
try {
    for ($attempt=1; $attempt -le $attemptLimit; $attempt++) {
        & (Join-Path $root '.venv\Scripts\python.exe') -m deploy.suricata.windows_sensor @captureArgs
        $result = $LASTEXITCODE
        if ($result -eq 0) { exit 0 }
        if ($attempt -lt $attemptLimit) { Start-Sleep -Seconds (5 * $attempt) }
    }
} finally {
    Pop-Location
}
exit $result
