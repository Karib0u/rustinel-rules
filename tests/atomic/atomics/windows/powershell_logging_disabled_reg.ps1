# Atomic test - rule decfef75-6c4c-4745-931a-7ea63d930e39
#   "PowerShell Script Block or Module Logging Disabled via Registry"  (registry_set)
#
# Sets EnableScriptBlockLogging to 0 under the Windows PowerShell policy key
# and restores the prior registry state in finally.
$ErrorActionPreference = 'Stop'
$root = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
$key = Join-Path $root 'ScriptBlockLogging'
$name = 'EnableScriptBlockLogging'
$rootExisted = Test-Path -LiteralPath $root
$keyExisted = Test-Path -LiteralPath $key
$prior = $null
if ($keyExisted) {
    $prior = (Get-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue).$name
}
try {
    New-Item -Path $key -Force | Out-Null
    Set-ItemProperty -LiteralPath $key -Name $name -Value 0 -Type DWord
    Start-Sleep -Seconds 2
} finally {
    if (-not $rootExisted) {
        Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
    } elseif (-not $keyExisted) {
        Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
    } elseif ($null -eq $prior) {
        Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
    } else {
        Set-ItemProperty -LiteralPath $key -Name $name -Value $prior -Type DWord
    }
}
exit 0
