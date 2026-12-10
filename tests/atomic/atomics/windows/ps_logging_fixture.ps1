# Shared helper: run PowerShell content with script block or module logging on.
#
# Logging is off by default. The policy is read when an engine starts, so the
# helper enables it, starts a fresh powershell.exe (Windows PowerShell 5.1) or
# pwsh.exe (PowerShell 7), then restores the prior policy. PowerShell 7 reads
# its own policy key, and its PowerShellCore event provider must be registered
# for its events to decode, so the helper registers it when it is missing.
#
# -ScriptText runs a script file (script block logging records its text).
# -Command runs inline: module logging records it as the Host Application in
# ContextInfo. Use single quotes only, so the command line survives as typed.
function Get-AtomicPwsh {
    $pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source
    if (-not $pwsh) {
        $candidate = Join-Path $env:ProgramFiles 'PowerShell\7\pwsh.exe'
        if (Test-Path -LiteralPath $candidate) { $pwsh = $candidate }
    }
    if (-not $pwsh) { throw 'PowerShell 7 (pwsh.exe) is not installed' }
    return $pwsh
}

function Invoke-AtomicLoggedPowerShell {
    param(
        [ValidateSet('powershell', 'pwsh')][string]$Engine,
        [ValidateSet('ScriptBlock', 'Module')][string]$Logging,
        [string]$ScriptText,
        [string]$Command
    )
    $root = if ($Engine -eq 'pwsh') {
        'HKLM:\SOFTWARE\Policies\Microsoft\PowerShellCore'
    } else {
        'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    }
    $key = Join-Path $root "${Logging}Logging"
    $value = "Enable${Logging}Logging"
    $rootExisted = Test-Path -LiteralPath $root
    $keyExisted = Test-Path -LiteralPath $key
    $prior = $null
    if ($keyExisted) {
        $prior = (Get-ItemProperty -LiteralPath $key -Name $value -ErrorAction SilentlyContinue).$value
    }
    $names = Join-Path $key 'ModuleNames'
    $namesExisted = Test-Path -LiteralPath $names
    $hadWildcard = $namesExisted -and $null -ne (Get-ItemProperty -LiteralPath $names -Name '*' -ErrorAction SilentlyContinue)

    $exe = if ($Engine -eq 'pwsh') { Get-AtomicPwsh } else { 'powershell.exe' }
    $dir = Join-Path $env:TEMP "rustinel-pslog-$([Guid]::NewGuid().ToString('N'))"
    try {
        if ($Engine -eq 'pwsh') {
            & $exe -NoProfile -Command 'if (-not (Get-WinEvent -ListProvider PowerShellCore -ErrorAction SilentlyContinue)) { & (Join-Path $PSHOME ''RegisterManifest.ps1'') }' | Out-Null
        }
        New-Item -Path $key -Force | Out-Null
        Set-ItemProperty -LiteralPath $key -Name $value -Value 1 -Type DWord
        if ($Logging -eq 'Module') {
            New-Item -Path $names -Force | Out-Null
            Set-ItemProperty -LiteralPath $names -Name '*' -Value '*' -Type String
        }
        if ($Command) {
            & $exe -NoProfile -ExecutionPolicy Bypass -Command $Command | Out-Null
        } else {
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $file = Join-Path $dir 'probe.ps1'
            Set-Content -LiteralPath $file -Value $ScriptText
            & $exe -NoProfile -ExecutionPolicy Bypass -File $file | Out-Null
        }
        Start-Sleep -Seconds 3
    } finally {
        if (-not $rootExisted) {
            Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
        } elseif (-not $keyExisted) {
            Remove-Item -LiteralPath $key -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            if ($null -eq $prior) {
                Remove-ItemProperty -LiteralPath $key -Name $value -ErrorAction SilentlyContinue
            } else {
                Set-ItemProperty -LiteralPath $key -Name $value -Value $prior -Type DWord
            }
            if ($Logging -eq 'Module' -and -not $namesExisted) {
                Remove-Item -LiteralPath $names -Recurse -Force -ErrorAction SilentlyContinue
            } elseif ($Logging -eq 'Module' -and -not $hadWildcard) {
                Remove-ItemProperty -LiteralPath $names -Name '*' -ErrorAction SilentlyContinue
            }
        }
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
