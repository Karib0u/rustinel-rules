# Atomic test - rule 61f46240-84be-4c20-9d24-f1a7c336ae88 (process_access).
# A fixture under %TEMP% requests PROCESS_QUERY_LIMITED_INFORMATION |
# PROCESS_DUP_HANDLE (0x1040) on LSASS and closes the handle at once. No handle
# is duplicated. The mask has no VM_READ, so the memory-read rule stays quiet.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process_access_fixture.ps1"
$fixture = New-AtomicAccessFixture
try {
    $lsass = (Get-Process -Name lsass).Id
    Invoke-AtomicFixture -Fixture $fixture -Arguments @('open', $lsass, '1040')
} finally {
    Remove-Item -LiteralPath (Split-Path $fixture) -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
