# Atomic test - rules 0f9c7357-b122-4cef-aace-fe67afb15315 (create_remote_thread)
# and feadba55-0a1e-47b4-adfe-658942238d11 (process_access).
# A copy of the inert fixture named explorer.exe sleeps as the target; this
# script starts it, so the injecting fixture is not its parent. The injecting
# fixture under %TEMP% opens it with VM_WRITE and CREATE_THREAD rights and starts
# a thread at kernel32!ExitThread, which returns immediately. The real Explorer
# and the target's memory are never touched.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process_access_fixture.ps1"
$fixture = New-AtomicAccessFixture
$dir = Split-Path $fixture
$target = $null
try {
    $decoy = Join-Path $dir 'explorer.exe'
    Copy-Item -LiteralPath $fixture -Destination $decoy
    $target = Start-Process -FilePath $decoy -ArgumentList 'sleep' -PassThru -WindowStyle Hidden
    Start-Sleep -Seconds 2
    Invoke-AtomicFixture -Fixture $fixture -Arguments @('inject', $target.Id)
} finally {
    if ($target -and -not $target.HasExited) { Stop-Process -Id $target.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
