# Atomic test - rule 1f3c2a7f-3aa6-4f52-966c-b2dd9d148884
#   "Rustinel Configuration or Rules Directory Modified by Unexpected Process (Windows)"  (file_event)
#
# Writes a throwaway file under C:\ProgramData\Rustinel\rules\ from PowerShell
# and cleans up whatever it created in finally. The atomic harness runs the
# engine from tests/atomic/.engine/, never from C:\ProgramData\Rustinel\.
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:ProgramData 'Rustinel'
$rulesDir = Join-Path $base 'rules'
$target = Join-Path $rulesDir "rustinel-atomic-tamper-$([Guid]::NewGuid().ToString('N')).yml"
$baseExisted = Test-Path -LiteralPath $base
$rulesExisted = Test-Path -LiteralPath $rulesDir
try {
    New-Item -ItemType Directory -Path $rulesDir -Force | Out-Null
    Set-Content -LiteralPath $target -Value '# rustinel atomic tamper test'
    Start-Sleep -Seconds 2
} finally {
    Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
    if (-not $baseExisted) {
        Remove-Item -LiteralPath $base -Recurse -Force -ErrorAction SilentlyContinue
    } elseif (-not $rulesExisted) {
        Remove-Item -LiteralPath $rulesDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
exit 0
