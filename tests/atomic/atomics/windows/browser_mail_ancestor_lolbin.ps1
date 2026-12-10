# Atomic test - rule f1dff495-c9be-4547-b3d1-a08d6280a168
#   "Script Host or LOLBin With a Browser or Mail-Client Ancestor"  (process_creation)
#
# Builds a benign three-process chain: chrome.exe -> helper.exe -> certutil.exe -?
# using an inert compiled launcher, exercising multi-hop AncestorImages without
# running a real browser or downloading anything.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\process_ancestry_fixture.ps1"
$dir = Join-Path $env:TEMP "rustinel-ancestry-$([Guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $dir -Force | Out-Null
try {
    $base = New-AtomicAncestryLauncher -Directory $dir
    $browser = Join-Path $dir 'chrome.exe'
    $helper = Join-Path $dir 'helper.exe'
    Copy-Item -LiteralPath $base -Destination $browser -Force
    Copy-Item -LiteralPath $base -Destination $helper -Force
    $certutil = Join-Path $env:SystemRoot 'System32\certutil.exe'
    & $browser $helper $certutil '-?' | Out-Null
    Start-Sleep -Seconds 2
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
