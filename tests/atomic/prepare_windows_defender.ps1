<#
.SYNOPSIS
Prepares Microsoft Defender on an ephemeral Windows CI runner before atomic tests.

.DESCRIPTION
-Mode pause:
  Disables Defender scheduled background tasks and stops Windows Update / BITS
  services at job start so a background 4.18.x platform update does not tear down
  Microsoft-Windows-Windows Defender/Operational (code 15007) mid-job.

-Mode prepare:
  Ensures WinDefend is running, excludes the workspace and TEMP directories (for
  EICAR/canary fixtures), verifies that Microsoft-Windows-Windows Defender/Operational
  actually advances on Add-MpPreference, and bounces the Event Log channel
  (wevtutil sl ... /e:false -> /e:true) if it is detached.
#>
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('pause', 'prepare')]
    [string]$Mode,

    [string[]]$ExclusionPaths = @()
)

$ErrorActionPreference = 'Continue'

if ($Mode -eq 'pause') {
    Get-ScheduledTask -TaskPath '\Microsoft\Windows\Windows Defender\' -ErrorAction SilentlyContinue |
        Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null
    foreach ($svc in 'UsoSvc', 'wuauserv', 'BITS') {
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
    }
    exit 0
}

$channel = 'Microsoft-Windows-Windows Defender/Operational'
Start-Service -Name WinDefend -ErrorAction SilentlyContinue
$status = Get-MpComputerStatus -ErrorAction SilentlyContinue
$before = (Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId
Write-Host "Defender version=$($status.AMProductVersion) engine=$($status.AMEngineVersion) service=$($status.AMServiceEnabled) before_record=$before"

$paths = @($ExclusionPaths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
if ($paths.Count -eq 0) {
    if ($env:GITHUB_WORKSPACE) { $paths += $env:GITHUB_WORKSPACE }
    if ($env:TEMP) { $paths += $env:TEMP }
}

if ($paths.Count -gt 0) {
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        try {
            Add-MpPreference -ExclusionPath $paths -ErrorAction Stop
            break
        } catch {
            Write-Host "Defender readiness attempt $attempt failed: $_"
            Start-Sleep -Seconds 3
        }
    }
}

Start-Sleep -Seconds 2
$after = (Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId
Write-Host "Defender Operational channel after workspace exclusion: record=$after"

if ($after -eq $before) {
    Write-Host "Defender Operational channel did not advance after Add-MpPreference; bouncing channel"
    wevtutil gl "$channel"
    Get-WinEvent -LogName $channel -MaxEvents 5 -ErrorAction SilentlyContinue |
        Format-Table RecordId, Id, TimeCreated, ProviderName -AutoSize | Out-String | Write-Host
    wevtutil sl "$channel" /e:false
    Start-Sleep -Seconds 1
    wevtutil sl "$channel" /e:true
    Start-Sleep -Seconds 1

    $probe = "C:\RustinelDefenderProbe-$PID"
    Add-MpPreference -ExclusionPath $probe -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    Remove-MpPreference -ExclusionPath $probe -ErrorAction SilentlyContinue
    $healed = (Get-WinEvent -LogName $channel -MaxEvents 1 -ErrorAction SilentlyContinue).RecordId
    Write-Host "Defender Operational channel after bounce + probe: record=$healed"
}
exit 0
