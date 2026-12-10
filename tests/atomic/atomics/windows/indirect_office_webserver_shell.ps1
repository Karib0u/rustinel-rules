# Atomic test - rule 81056882-e532-4524-aa1b-8873b002ba21
#   "Indirect Shell Spawn From an Office Application or Server Ancestor"  (process_creation)
#
# Builds a benign three-process chain: winword.exe -> helper.exe -> powershell.exe
# using an inert compiled launcher. Because helper.exe sits between winword.exe
# and powershell.exe, the direct-parent Office rule stays quiet and the
# multi-hop AncestorImages rule fires.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process_ancestry_fixture.ps1"
$dir = Join-Path $env:TEMP "rustinel-ancestry-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
try {
    $base = New-AtomicAncestryLauncher -Directory $dir
    $office = Join-Path $dir 'winword.exe'
    $helper = Join-Path $dir 'helper.exe'
    Copy-Item -LiteralPath $base -Destination $office -Force
    Copy-Item -LiteralPath $base -Destination $helper -Force
    $ps = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    & $office $helper $ps '-NoProfile' '-Command' 'Write-Output rustinel-atomic' | Out-Null
    Start-Sleep -Seconds 2
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
