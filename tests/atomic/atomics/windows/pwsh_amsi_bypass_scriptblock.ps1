# Atomic test - rule 31ddbaff-1a32-4eb6-b7ce-647b59aeb901, PowerShell 7 variant
#   "AMSI Bypass Pattern in PowerShell ScriptBlock"  (ps_script 4104, PowerShellCore)
#
# Same content as amsi_bypass_scriptblock.ps1, run by pwsh.exe with the
# PowerShell 7 script block logging policy. The content sits in a branch that
# never executes, so AMSI is never touched.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\ps_logging_fixture.ps1"
Invoke-AtomicLoggedPowerShell -Engine pwsh -Logging ScriptBlock -ScriptText @'
if ($false) {
    [Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
}
Write-Output 'rustinel-atomic'
'@
exit 0
