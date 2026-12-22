"""Replay Chapter 4 Windows Security, Defender, Application, and WMI channel detections."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases

REMOTE = "198.51.100.20"
WIN_FAIL = {"EventID": "4625", "IpAddress": REMOTE, "TargetUserName": "alice"}
WIN_OK = {"EventID": "4624", "LogonType": "3", "IpAddress": REMOTE, "TargetUserName": "alice"}

CASES = {
    "security_win_audit_policy_changed_general": [
        (
            "interactive admin modifies audit policy",
            [{"EventID": "4719", "SubjectUserName": "admin", "AuditPolicyChanges": "%%8449"}],
            1,
        ),
    ],
    "security_win_ad_gpo_or_adminsdholder_modified": [
        (
            "AdminSDHolder DACL modified",
            [
                {
                    "EventID": "5136",
                    "ObjectDN": "CN=AdminSDHolder,CN=System,DC=corp,DC=local",
                    "AttributeLDAPDisplayName": "nTSecurityDescriptor",
                }
            ],
            1,
        ),
        (
            "GPO machine extensions modified",
            [
                {
                    "EventID": "5136",
                    "ObjectDN": "CN={31B2F340},CN=Policies,CN=System,DC=corp,DC=local",
                    "AttributeLDAPDisplayName": "gPCMachineExtensionNames",
                }
            ],
            1,
        ),
    ],
    "security_win_uac_weakened_asrep_or_nopass": [
        (
            "DONT_REQ_PREAUTH enabled",
            [{"EventID": "4738", "TargetUserName": "svc", "UserAccountControl": "%%2096"}],
            1,
        ),
        (
            "PASSWD_NOTREQD enabled",
            [{"EventID": "4738", "TargetUserName": "svc", "UserAccountControl": "%%2082"}],
            1,
        ),
    ],
    "security_win_samaccountname_trailing_dollar_rename": [
        (
            "computer account renamed without trailing dollar",
            [
                {
                    "EventID": "4781",
                    "OldTargetUserName": "FAKEHOST$",
                    "NewTargetUserName": "DC01",
                }
            ],
            1,
        ),
        (
            "user account renamed to trailing dollar",
            [
                {
                    "EventID": "4781",
                    "OldTargetUserName": "alice",
                    "NewTargetUserName": "DC01$",
                }
            ],
            1,
        ),
    ],
    "security_win_smb_admin_share_or_svcctl_abuse": [
        (
            "remote svcctl pipe access",
            [
                {
                    "EventID": "5145",
                    "ShareName": r"\\*\IPC$",
                    "RelativeTargetName": "svcctl",
                    "AccessList": "%%4416",
                    "IpAddress": "10.0.0.50",
                }
            ],
            1,
        ),
        (
            "executable dropped to ADMIN$",
            [
                {
                    "EventID": "5145",
                    "ShareName": r"\\*\ADMIN$",
                    "RelativeTargetName": "PSEXESVC.exe",
                    "AccessList": "%%4417",
                    "IpAddress": "10.0.0.50",
                }
            ],
            1,
        ),
    ],
    "security_win_wfp_filter_blinding_edrsilencer": [
        (
            "WFP block filter targeting Rustinel",
            [
                {
                    "EventID": "5447",
                    "Action": "Block",
                    "FilterName": "Outbound Policy",
                    "Conditions": r"C:\Program Files\Rustinel\rustinel.exe",
                }
            ],
            1,
        ),
        (
            "EDRSilencer filter name",
            [
                {
                    "EventID": "5447",
                    "Action": "Block",
                    "FilterName": "EDRSilencer Block",
                    "Conditions": "any",
                }
            ],
            1,
        ),
    ],
    "security_win_hunting_external_device_recognized": [
        (
            "USB disk attached",
            [
                {
                    "EventID": "6416",
                    "ClassName": "DiskDrive",
                    "DeviceDescription": "USB Mass Storage",
                }
            ],
            1,
        ),
    ],
    "security_win_failed_logon_then_remote_success": [
        ("4625 followed by 4624 from same IP", [(0, WIN_FAIL), (5, WIN_OK)], 1),
        ("reversed order 4624 then 4625", [(0, WIN_OK), (5, WIN_FAIL)], 0),
        (
            "different source IPs",
            [(0, WIN_FAIL), (5, WIN_OK | {"IpAddress": "198.51.100.21"})],
            0,
        ),
        ("outside 10m window", [(0, WIN_FAIL), (605, WIN_OK)], 0),
    ],
    "windefend_win_malware_detected_or_remediated": [
        (
            "Defender 1116 detection",
            [{"EventID": "1116", "ThreatName": "HackTool:Win32/Mimikatz"}],
            1,
        ),
        ("Defender 1117 remediation", [{"EventID": "1117", "ThreatName": "Trojan:Win32/Agent"}], 1),
    ],
    "windefend_win_behavior_monitoring_or_rtp_failure": [
        (
            "Defender 1015 behavior alert",
            [{"EventID": "1015", "ThreatName": "Behavior:Win32/LSASS"}],
            1,
        ),
        (
            "Defender 3002 RTP failure",
            [{"EventID": "3002", "Feature_Name": "Behavior Monitoring"}],
            1,
        ),
    ],
    "windefend_win_security_config_weakened": [
        (
            "DisableBehaviorMonitoring set to 0x1",
            [
                {
                    "EventID": "5007",
                    "NewValue": (
                        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection"
                        r"\DisableBehaviorMonitoring = 0x1"
                    ),
                }
            ],
            1,
        ),
        (
            "SpynetReporting set to 0x0",
            [
                {
                    "EventID": "5007",
                    "NewValue": (
                        r"HKLM\SOFTWARE\Microsoft\Windows Defender\Spynet\SpynetReporting = 0x0"
                    ),
                }
            ],
            1,
        ),
    ],
    "windefend_win_hunting_quarantine_restored": [
        ("Defender 1009 restore", [{"EventID": "1009", "Path": r"file:_C:\Users\Public\t.exe"}], 1),
    ],
    "application_win_esent_ntds_ifm_copy": [
        (
            "ntds.dit attached in C:\\Temp",
            [
                {
                    "Provider_Name": "ESENT",
                    "EventID": "326",
                    "Data": r"ntdsutil (2100) Attached database C:\Temp\ifm\ntds.dit",
                }
            ],
            1,
        ),
    ],
    "application_win_mssql_xp_cmdshell_enabled": [
        (
            "MSSQL 15457 xp_cmdshell enabled",
            [
                {
                    "Provider_Name": "MSSQLSERVER",
                    "EventID": "15457",
                    "Data": "Configuration option 'xp_cmdshell' changed from 0 to 1.",
                }
            ],
            1,
        ),
    ],
    "application_win_exchange_ecp_proxyshell": [
        (
            "Exchange ECP New-MailboxExportRequest",
            [
                {
                    "Provider_Name": "MSExchange Control Panel",
                    "EventID": "4",
                    "Data": (
                        "Cmdlet failed: New-MailboxExportRequest"
                        r" -FilePath \\127.0.0.1\c$\a.aspx"
                    ),
                }
            ],
            1,
        ),
    ],
    "application_win_security_product_uninstalled": [
        (
            "MsiInstaller removed Rustinel",
            [
                {
                    "Provider_Name": "MsiInstaller",
                    "EventID": "1034",
                    "Data": "Windows Installer removed the product. Product Name: Rustinel Agent.",
                }
            ],
            1,
        ),
    ],
    "application_win_windows_backup_catalog_deleted": [
        (
            "Backup catalog deleted 524",
            [
                {
                    "Provider_Name": "Microsoft-Windows-Backup",
                    "EventID": "524",
                    "Data": "The backup catalog was successfully deleted.",
                }
            ],
            1,
        ),
    ],
    "wmi_win_unusual_provider_path": [
        (
            "WMI provider DLL in ProgramData",
            [
                {
                    "EventID": "5857",
                    "ProviderName": "EvilProv",
                    "ProviderPath": r"C:\ProgramData\evilprov.dll",
                }
            ],
            1,
        ),
    ],
    "wmi_win_hunting_temporary_consumer_registered": [
        (
            "non-SYSTEM temporary Win32_ProcessStartTrace consumer",
            [
                {
                    "EventID": "5860",
                    "User": r"CORP\alice",
                    "Query": "SELECT * FROM Win32_ProcessStartTrace",
                }
            ],
            1,
        ),
    ],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    engine = parser.parse_args().engine.resolve()
    artifacts = {artifact.path.stem: artifact for artifact in lib.load_all_artifacts()}
    for name, cases in CASES.items():
        artifact = artifacts[name]
        negatives = []
        for entry in artifact.meta["rustinel"]["negatives"]:
            fields = dict(entry["fields"])
            count = int(fields.pop("count", 1))
            negatives.append((entry["reason"], [(i, fields) for i in range(count)], 0))
        check_cases(engine, artifact, cases + negatives)


if __name__ == "__main__":
    main()
