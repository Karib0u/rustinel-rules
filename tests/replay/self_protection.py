"""Replay PowerShell-logging blinding and Rustinel self-protection rules."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases

WIN_PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
WIN_SC = r"C:\Windows\System32\sc.exe"
WIN_RUSTINEL = r"C:\Program Files\Rustinel\rustinel.exe"
WIN_CFG = r"C:\ProgramData\Rustinel\config.toml"
WIN_RULE = r"C:\ProgramData\Rustinel\rules\sigma\windows\rule.yml"

PS_SB_KEY = (
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell"
    r"\ScriptBlockLogging\EnableScriptBlockLogging"
)
PWSH_MOD_KEY = r"HKLM\SOFTWARE\Policies\Microsoft\PowerShellCore\ModuleLogging\EnableModuleLogging"

CASES = {
    "registry_set_win_powershell_logging_disabled": [
        (
            "Windows PowerShell ScriptBlock logging set to 0",
            [{"Image": WIN_PS, "TargetObject": PS_SB_KEY, "Details": "DWORD (0x00000000)"}],
            1,
        ),
        (
            "PowerShell 7 module logging set to 0",
            [{"Image": WIN_PS, "TargetObject": PWSH_MOD_KEY, "Details": "DWORD (0x00000000)"}],
            1,
        ),
        (
            "Windows PowerShell ScriptBlock logging enabled (1)",
            [{"Image": WIN_PS, "TargetObject": PS_SB_KEY, "Details": "DWORD (0x00000001)"}],
            0,
        ),
        (
            "unrelated registry value set to 0",
            [
                {
                    "Image": WIN_PS,
                    "TargetObject": (
                        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System\EnableSmartScreen"
                    ),
                    "Details": "DWORD (0x00000000)",
                }
            ],
            0,
        ),
    ],
    "proc_creation_win_rustinel_tamper": [
        ("sc stop Rustinel", [{"Image": WIN_SC, "CommandLine": "sc.exe stop Rustinel"}], 1),
        (
            "sc config Rustinel disabled",
            [{"Image": WIN_SC, "CommandLine": "sc.exe config Rustinel start= disabled"}],
            1,
        ),
        (
            "taskkill /f /im rustinel.exe",
            [
                {
                    "Image": r"C:\Windows\System32\taskkill.exe",
                    "CommandLine": "taskkill.exe /f /im rustinel.exe",
                }
            ],
            1,
        ),
        (
            "PowerShell Stop-Service Rustinel",
            [{"Image": WIN_PS, "CommandLine": "powershell.exe -c Stop-Service Rustinel"}],
            1,
        ),
        (
            "rustinel service uninstall",
            [{"Image": WIN_RUSTINEL, "CommandLine": "rustinel.exe service uninstall"}],
            1,
        ),
        ("sc query Rustinel", [{"Image": WIN_SC, "CommandLine": "sc.exe query Rustinel"}], 0),
        (
            "rustinel service status",
            [{"Image": WIN_RUSTINEL, "CommandLine": "rustinel.exe service status"}],
            0,
        ),
        ("sc stop Spooler", [{"Image": WIN_SC, "CommandLine": "sc.exe stop Spooler"}], 0),
        (
            "sc.exe located under a directory naming rustinel stopping another service",
            [
                {
                    "Image": r"C:\Users\runner\AppData\Local\Temp\rustinel-scstop-atomic\sc.exe",
                    "CommandLine": (
                        r"C:\Users\runner\AppData\Local\Temp\rustinel-scstop-atomic\sc.exe "
                        r"/c echo stop Sysmon"
                    ),
                }
            ],
            0,
        ),
    ],
    "file_event_win_rustinel_config_or_rules_tamper": [
        (
            "PowerShell editing Rustinel config.toml",
            [{"Image": WIN_PS, "TargetFilename": WIN_CFG}],
            1,
        ),
        (
            "PowerShell writing Rustinel rules dir",
            [{"Image": WIN_PS, "TargetFilename": WIN_RULE}],
            1,
        ),
        (
            "lookalike rustinel.exe in Downloads editing config",
            [{"Image": r"C:\Users\alice\Downloads\rustinel.exe", "TargetFilename": WIN_CFG}],
            1,
        ),
        (
            "lookalike Program Files subtree in Temp editing config",
            [
                {
                    "Image": r"C:\Windows\Temp\Program Files\Rustinel\rustinel.exe",
                    "TargetFilename": WIN_CFG,
                }
            ],
            1,
        ),
        (
            "installed Rustinel writing config",
            [{"Image": WIN_RUSTINEL, "TargetFilename": WIN_CFG}],
            0,
        ),
        (
            "installed Rustinel writing rules",
            [{"Image": WIN_RUSTINEL, "TargetFilename": WIN_RULE}],
            0,
        ),
        (
            "Windows System kernel lazy-writer flushing staged pack files",
            [
                {
                    "Image": "System",
                    "TargetFilename": (
                        r"C:\ProgramData\Rustinel\rules\staging\install-4304"
                        r"\extracted\sigma\rule.yml"
                    ),
                }
            ],
            0,
        ),
        (
            "Windows System kernel lazy-writer flushing config.toml",
            [{"Image": "System", "TargetFilename": WIN_CFG}],
            0,
        ),
    ],
    "proc_creation_lnx_ebpf_or_rustinel_tamper": [
        (
            "bpftool prog detach",
            [{"Image": "/usr/sbin/bpftool", "CommandLine": "bpftool prog detach id 42"}],
            1,
        ),
        (
            "systemctl stop rustinel",
            [{"Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop rustinel.service"}],
            1,
        ),
        (
            "systemctl mask rustinel",
            [{"Image": "/usr/bin/systemctl", "CommandLine": "systemctl mask rustinel"}],
            1,
        ),
        (
            "pkill -9 rustinel",
            [{"Image": "/usr/bin/pkill", "CommandLine": "pkill -9 rustinel"}],
            1,
        ),
        (
            "rustinel service stop",
            [{"Image": "/opt/rustinel/rustinel", "CommandLine": "rustinel service stop"}],
            1,
        ),
        (
            "bpftool prog list read-only",
            [{"Image": "/usr/sbin/bpftool", "CommandLine": "bpftool prog list"}],
            0,
        ),
        (
            "systemctl status rustinel",
            [{"Image": "/usr/bin/systemctl", "CommandLine": "systemctl status rustinel"}],
            0,
        ),
        (
            "systemctl stop nginx",
            [{"Image": "/usr/bin/systemctl", "CommandLine": "systemctl stop nginx"}],
            0,
        ),
        (
            "systemctl located under a directory naming rustinel stopping auditd",
            [
                {
                    "Image": "/opt/rustinel_atomic_systemctl.d/systemctl",
                    "CommandLine": (
                        "/opt/rustinel_atomic_systemctl.d/systemctl -c 'sleep 1; :' stop auditd"
                    ),
                }
            ],
            0,
        ),
    ],
    "file_event_lnx_rustinel_config_or_rules_tamper": [
        (
            "bash editing /etc/rustinel/config.toml",
            [{"Image": "/usr/bin/bash", "TargetFilename": "/etc/rustinel/config.toml"}],
            1,
        ),
        (
            "python modifying managed rules dir",
            [{"Image": "/usr/bin/python3", "TargetFilename": "/var/lib/rustinel/rules/a.yml"}],
            1,
        ),
        (
            "sed editing systemd unit",
            [{"Image": "/usr/bin/sed", "TargetFilename": "/etc/systemd/system/rustinel.service"}],
            1,
        ),
        (
            "lookalike /tmp/rustinel editing config",
            [{"Image": "/tmp/rustinel", "TargetFilename": "/etc/rustinel/config.toml"}],
            1,
        ),
        (
            "lookalike /tmp/dpkg editing systemd unit",
            [{"Image": "/tmp/dpkg", "TargetFilename": "/etc/systemd/system/rustinel.service"}],
            1,
        ),
        (
            "installed /opt/rustinel/rustinel updating rules",
            [
                {
                    "Image": "/opt/rustinel/rustinel",
                    "TargetFilename": "/var/lib/rustinel/rules/a.yml",
                }
            ],
            0,
        ),
        (
            "system dpkg updating systemd unit",
            [{"Image": "/usr/bin/dpkg", "TargetFilename": "/etc/systemd/system/rustinel.service"}],
            0,
        ),
    ],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    engine = parser.parse_args().engine.resolve()
    rules = {artifact.path.stem: artifact for artifact in lib.load_all_artifacts()}
    for rule, cases in CASES.items():
        artifact = rules[rule]
        negatives = [
            (entry["reason"], [entry["fields"]], 0)
            for entry in artifact.meta["rustinel"]["negatives"]
        ]
        check_cases(engine, artifact, cases + negatives)


if __name__ == "__main__":
    main()
