# Atomic test - rule cfe00a5a-2825-4bf1-b248-4aecfe782bc2
#   "AMSI Bypass Pattern in PowerShell Module Logging"  (ps_module 4103)
#
# Runs an inline command in a fresh powershell.exe with module logging on. The
# reflection call sits in a branch that never executes, so AMSI is never
# touched; Get-Date produces the 4103 record whose ContextInfo carries the
# command line.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\ps_logging_fixture.ps1"
Invoke-AtomicLoggedPowerShell -Engine powershell -Logging Module -Command @'
if ($false) { [Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true) }; Get-Date | Out-Null
'@
exit 0
