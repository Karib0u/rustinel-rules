# Atomic test - rule d9e7303b-ff3b-44db-a0a9-2d8519103639 (process_access).
# A fixture requests PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ
# (0x1010) on LSASS and closes the handle at once. No memory is read. The
# request is logged even when LSA protection denies it. The fixture runs from
# a new directory at the system drive root, outside the user-writable paths of
# rule 61f46240: with the engine's default `best` match mode only one of the
# two equally severe LSASS rules would alert on the same event.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process_access_fixture.ps1"
$fixture = New-AtomicAccessFixture -Root "$env:SystemDrive\"
try {
    $lsass = (Get-Process -Name lsass).Id
    Invoke-AtomicFixture -Fixture $fixture -Arguments @('open', $lsass, '1010')
} finally {
    Remove-Item -LiteralPath (Split-Path $fixture) -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
