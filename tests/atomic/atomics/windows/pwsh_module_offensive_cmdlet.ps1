# Atomic test - rule 92557796-ce11-410a-b976-dd63dd189b82, PowerShell 7 variant
#   "Known Offensive PowerShell Cmdlet Invoked"  (ps_module 4103)
#
# Runs a harmless function named Invoke-Mimikatz from a throwaway module in a
# fresh pwsh.exe (PowerShell 7) with module logging enabled. The function only
# writes text; no offensive tooling is involved. The module and policy are
# removed afterwards.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\ps_logging_fixture.ps1"
$dir = Join-Path $env:TEMP "RustinelAtomicOffensivePwsh-$([Guid]::NewGuid().ToString('N'))"
try {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $psm1 = Join-Path $dir 'RustinelAtomicOffensive.psm1'
    Set-Content -LiteralPath $psm1 -Value @'
function Invoke-Mimikatz { param([string]$Command) Write-Output 'rustinel atomic' }
Export-ModuleMember -Function Invoke-Mimikatz
'@
    Invoke-AtomicLoggedPowerShell -Engine pwsh -Logging Module -Command "Import-Module '$psm1' -Force; Invoke-Mimikatz -Command 'noop' | Out-Null"
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
