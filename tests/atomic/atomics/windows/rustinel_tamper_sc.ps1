# Atomic test - rule 1d799c4a-5bc0-45b2-b3cf-52c9b9d0e5eb
#   "Rustinel Agent Service Stop, Disable or Termination Attempt (Windows)"  (process_creation)
#
# Copies cmd.exe to sc.exe under %TEMP% and runs `/c echo stop Rustinel` so the
# command-line shape fires without touching any service or the running engine.
$ErrorActionPreference = 'SilentlyContinue'
$dir = Join-Path $env:TEMP "rustinel-tamper-atomic-$([Guid]::NewGuid().ToString('N'))"
$bin = Join-Path $dir 'sc.exe'
New-Item -ItemType Directory -Path $dir -Force | Out-Null
try {
    Copy-Item "$env:SystemRoot\System32\cmd.exe" $bin -Force
    & $bin /c echo stop Rustinel | Out-Null
    Start-Sleep -Seconds 2
} finally {
    Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
