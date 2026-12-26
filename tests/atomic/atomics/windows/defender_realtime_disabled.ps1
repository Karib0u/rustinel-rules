# Atomic test - rule e06d7901-46b7-4fe9-a7cb-bbcab05ac0b1
#   "Microsoft Defender Real-Time Protection Disabled"  (windefend 5001)
#
# Turns real-time monitoring off for a few seconds and restores its prior state
# in `finally` so runners that start with real-time monitoring disabled do not
# leak active AMSI blocking into later atomic tests in the same shard.
$ErrorActionPreference = 'Continue'
$svc = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
if ($svc -and $svc.Status -ne 'Running') {
  Start-Service -Name WinDefend -ErrorAction SilentlyContinue
  for ($i = 0; $i -lt 10; $i++) {
    Start-Sleep -Seconds 1
    $svc.Refresh()
    if ($svc.Status -eq 'Running') { break }
  }
}

$prior = $null
try {
  $prior = (Get-MpPreference -ErrorAction Stop).DisableRealtimeMonitoring
  # Ensure real-time monitoring starts enabled so toggling to $true emits Event ID 5001.
  if ($prior -ne $false) {
    Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction Stop
    Start-Sleep -Seconds 1
  }
  Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
  Start-Sleep -Seconds 3
} catch {
  Write-Error "Set-MpPreference failed: $_"
} finally {
  if ($null -ne $prior) {
    Set-MpPreference -DisableRealtimeMonitoring $prior -ErrorAction SilentlyContinue
  }
}
exit 0
