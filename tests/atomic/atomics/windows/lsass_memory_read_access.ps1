# Atomic test - rules d9e7303b-ff3b-44db-a0a9-2d8519103639 and
# 61f46240-84be-4c20-9d24-f1a7c336ae88 (process_access).
# A fixture under %TEMP% requests PROCESS_QUERY_LIMITED_INFORMATION |
# PROCESS_VM_READ (0x1010) on LSASS and closes the handle at once. No memory is
# read. The request is logged even when LSA protection denies it.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process_access_fixture.ps1"
$fixture = New-AtomicAccessFixture
try {
    $lsass = (Get-Process -Name lsass).Id
    Invoke-AtomicFixture -Fixture $fixture -Arguments @('open', $lsass, '1010')
} finally {
    Remove-Item -LiteralPath (Split-Path $fixture) -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
