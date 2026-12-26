# Atomic test - rule 3781aa92-44a2-4a03-a2d0-c8fb08e1110e
#   "Microsoft Defender Weakened via PowerShell Cmdlet"  (ps_module 4103)
#   and rule efac4650-a3aa-4dd9-9f6f-679bfcf14c16
#   "Microsoft Defender Exclusion Added"  (windefend 5007)
#
# Module Logging (4103) is off by default, so the script enables it for all
# modules, runs Add-MpPreference in a *new* powershell.exe (the policy is read at
# engine start), then removes the exclusion and restores the policy. The exclusion
# is a never-used folder name. Tamper Protection can block the change on some
# images; CI has shown it fires on hosted runners.
$ErrorActionPreference = 'Continue'
$key = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
$existed = Test-Path $key
# Unique path per run so retries always mutate Defender state and emit Event ID 5007.
$path = "C:\RustinelAtomicExclusion-$PID-$(Get-Date -Format 'HHmmssfff')"

try {
  # Wait briefly if WinDefend is restarting (for example during a background platform update).
  $svc = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
  if ($svc -and $svc.Status -ne 'Running') {
    Start-Service -Name WinDefend -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 10; $i++) {
      Start-Sleep -Seconds 1
      $svc.Refresh()
      if ($svc.Status -eq 'Running') { break }
    }
  }

  New-Item -Path "$key\ModuleNames" -Force -ErrorAction SilentlyContinue | Out-Null
  New-ItemProperty -Path $key -Name EnableModuleLogging -Value 1 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null
  New-ItemProperty -Path "$key\ModuleNames" -Name '*' -Value '*' -PropertyType String -Force -ErrorAction SilentlyContinue | Out-Null

  $cmd = @"
`$added = `$false
for (`$attempt = 1; `$attempt -le 2; `$attempt++) {
  try {
    Add-MpPreference -ExclusionPath '$path' -ErrorAction Stop
    `$added = `$true
    break
  } catch {
    Write-Error "Add-MpPreference attempt `$attempt failed: `$_"
    Start-Sleep -Seconds 3
  }
}
if (`$added) {
  Start-Sleep -Seconds 2
  Remove-MpPreference -ExclusionPath '$path' -ErrorAction SilentlyContinue
}
"@
  & powershell.exe -NoProfile -Command $cmd
  Start-Sleep -Seconds 2
} finally {
  Remove-MpPreference -ExclusionPath $path -ErrorAction SilentlyContinue
  if (-not $existed) { Remove-Item -Path $key -Recurse -Force -ErrorAction SilentlyContinue }
}
exit 0
