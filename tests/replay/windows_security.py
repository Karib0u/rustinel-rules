"""Replay Windows AD, lockout and password-spray fixtures with the pinned engine."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases, without

DCSYNC = {
    "EventID": "4662",
    "Properties": "%%7688 {1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}",
    "SubjectUserName": "directory_operator",
}
KERBEROAST = {
    "EventID": "4769",
    "TicketEncryptionType": "0x17",
    "Status": "0x0",
    "ServiceName": "svc_reports",
}
ASREP = {"EventID": "4768", "PreAuthType": "0", "Status": "0x0", "TargetUserName": "alice"}
SHADOW = {
    "EventID": "5136",
    "AttributeLDAPDisplayName": "msDS-KeyCredentialLink",
    "SubjectUserName": "directory_operator",
}
LOCKOUT = {"EventID": "4740", "TargetUserName": "alice"}
FAILED = {"EventID": "4625", "IpAddress": "192.0.2.10", "TargetUserName": "alice"}
PTH_TYPE9 = {
    "EventID": "4624",
    "LogonType": "9",
    "LogonProcessName": "seclogo",
    "AuthenticationPackageName": "Negotiate",
    "TargetUserName": "alice",
}
PTH_NTLMV1 = {
    "EventID": "4624",
    "LogonType": "3",
    "LogonProcessName": "NtLmSsp",
    "AuthenticationPackageName": "NTLM",
    "LmPackageName": "NTLM V1",
    "TargetUserName": "alice",
}
RDP_LOGON = {
    "EventID": "4624",
    "LogonType": "10",
    "IpAddress": "198.51.100.20",
    "TargetUserName": "alice",
}
EXPLICIT_CRED = {
    "EventID": "4648",
    "ProcessName": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
    "TargetUserName": "admin",
    "TargetServerName": "dc01.corp.example",
}
KRB_FAIL = {
    "EventID": "4771",
    "Status": "0x18",
    "TargetUserName": "alice",
    "IpAddress": "198.51.100.20",
}
NTLM_FAIL = {
    "EventID": "4776",
    "Status": "0xc000006a",
    "TargetUserName": "alice",
    "Workstation": "WKSTN01",
}

# Advanced rule negatives are also read from rustinel.negatives by both checks.
SECURITY_CASES = {
    "security_win_dcsync_replication": [
        (DCSYNC, True),
        (DCSYNC | {"Properties": "%%7688\n{1131F6AD-9C07-11D1-F79F-00C04FC2DCD2}"}, True),
        (DCSYNC | {"Properties": "%%7688 {89e95b76-444d-4c62-991a-0facbeda640c}"}, True),
        (DCSYNC | {"SubjectUserName": "other_MSOL_123456"}, True),
        (DCSYNC | {"EventID": "4663"}, False),
    ],
    "security_win_kerberoasting_rc4": [
        (KERBEROAST, True),
        (KERBEROAST | {"EventID": "4768"}, False),
    ],
    "security_win_asrep_roasting": [(ASREP, True), (ASREP | {"EventID": "4771"}, False)],
    "security_win_shadow_credentials": [(SHADOW, True), (SHADOW | {"EventID": "5137"}, False)],
    "security_win_hunting_account_lockout": [
        (LOCKOUT, True),
        (LOCKOUT | {"EventID": "4625"}, False),
    ],
    "security_win_hunting_failed_logon": [
        (FAILED, True),
        (FAILED | {"IpAddress": "2001:db8::10"}, True),
        (FAILED | {"IpAddress": "::ffff:192.0.2.10"}, True),
        (FAILED | {"EventID": "4624"}, False),
        (FAILED | {"EventID": "4776"}, False),
        (without(FAILED, "IpAddress"), False),
        (without(FAILED, "TargetUserName"), False),
        (FAILED | {"TargetUserName": "-"}, False),
        (FAILED | {"TargetUserName": ""}, False),
        *[
            (FAILED | {"IpAddress": ip}, False)
            for ip in (
                "",
                "-",
                "not-an-ip",
                "127.0.0.2",
                "::1",
                "::ffff:127.0.0.2",
                "0.0.0.0",
                "::",
            )
        ],
    ],
    "security_win_pass_the_hash_logon": [
        (PTH_TYPE9, True),
        (PTH_NTLMV1, True),
        (PTH_TYPE9 | {"LogonProcessName": "User32"}, False),
        (PTH_NTLMV1 | {"LmPackageName": "NTLM V2"}, False),
        (PTH_NTLMV1 | {"TargetUserName": "ANONYMOUS LOGON"}, False),
        (PTH_NTLMV1 | {"TargetUserName": "SRV01$"}, False),
        (PTH_TYPE9 | {"EventID": "4625"}, False),
    ],
    "security_win_hunting_rdp_remote_logon": [
        (RDP_LOGON, True),
        (RDP_LOGON | {"IpAddress": "2001:db8::20"}, True),
        (RDP_LOGON | {"LogonType": "2"}, False),
        (RDP_LOGON | {"IpAddress": "127.0.0.1"}, False),
        (RDP_LOGON | {"IpAddress": "::1"}, False),
        (RDP_LOGON | {"IpAddress": "-"}, False),
        (RDP_LOGON | {"EventID": "4625"}, False),
    ],
    "security_win_hunting_explicit_cred_script_host": [
        (EXPLICIT_CRED, True),
        (EXPLICIT_CRED | {"ProcessName": r"C:\Program Files\PowerShell\7\pwsh.exe"}, True),
        (EXPLICIT_CRED | {"ProcessName": r"C:\Windows\System32\wscript.exe"}, True),
        (EXPLICIT_CRED | {"ProcessName": r"C:\Windows\System32\rundll32.exe"}, True),
        (EXPLICIT_CRED | {"ProcessName": r"C:\Windows\System32\winlogon.exe"}, False),
        (EXPLICIT_CRED | {"TargetUserName": "WKSTN01$"}, False),
        (EXPLICIT_CRED | {"EventID": "4624"}, False),
    ],
    "security_win_hunting_kerberos_ntlm_auth_failure": [
        (KRB_FAIL, True),
        (KRB_FAIL | {"Status": "0x6"}, True),
        (NTLM_FAIL, True),
        (NTLM_FAIL | {"Status": "0x0"}, False),
        (NTLM_FAIL | {"Status": "0x00000000"}, False),
        (KRB_FAIL | {"Status": "0x25"}, False),
        (KRB_FAIL | {"TargetUserName": "SRV01$"}, False),
        (NTLM_FAIL | {"TargetUserName": "-"}, False),
        (without(KRB_FAIL, "TargetUserName"), False),
        (KRB_FAIL | {"EventID": "4768"}, False),
    ],
}

LOCKOUT_CASES = [
    ("third lockout within one hour", [LOCKOUT, (1800, LOCKOUT), (3599, LOCKOUT)], 1),
    ("only two lockouts", [LOCKOUT, LOCKOUT], 0),
    ("different username", [LOCKOUT, LOCKOUT, LOCKOUT | {"TargetUserName": "bob"}], 0),
    ("missing username", [LOCKOUT, LOCKOUT, without(LOCKOUT, "TargetUserName")], 0),
    ("third lockout after one hour", [LOCKOUT, (1800, LOCKOUT), (3601, LOCKOUT)], 0),
]

USERS = [FAILED | {"TargetUserName": f"account-{i}"} for i in range(10)]
SPRAY_CASES = [
    ("ten distinct accounts in five minutes", [*USERS[:9], (299, USERS[9])], 1),
    ("nine distinct accounts", USERS[:9], 0),
    ("duplicate username is counted once", [*USERS[:9], USERS[0]], 0),
    ("separate source IP", [*USERS[:9], USERS[9] | {"IpAddress": "192.0.2.20"}], 0),
    ("loopback source IP", [event | {"IpAddress": "::ffff:127.0.0.2"} for event in USERS], 0),
    ("tenth failure after five minutes", [*USERS[:9], (301, USERS[9])], 0),
    ("tenth event is a successful logon", [*USERS[:9], USERS[9] | {"EventID": "4624"}], 0),
    ("tenth event has a placeholder username", [*USERS[:9], USERS[9] | {"TargetUserName": "-"}], 0),
]

BRUTE_SOURCE_CASES = [
    ("ten failures from one IP in five minutes", [(i * 29, FAILED) for i in range(10)], 1),
    ("nine failures from one IP", [FAILED] * 9, 0),
    (
        "ten failures split across two IPs",
        [FAILED] * 5 + [FAILED | {"IpAddress": "192.0.2.20"}] * 5,
        0,
    ),
    ("tenth failure after five minutes", [(i * 34, FAILED) for i in range(10)], 0),
]

BRUTE_ACCOUNT_CASES = [
    (
        "ten failures for one account across different IPs",
        [(i * 29, FAILED | {"IpAddress": f"192.0.2.{10 + i}"}) for i in range(10)],
        1,
    ),
    ("nine failures for one account", [FAILED] * 9, 0),
    (
        "ten failures split across two accounts",
        [FAILED] * 5 + [FAILED | {"TargetUserName": "bob"}] * 5,
        0,
    ),
    ("tenth failure after five minutes", [(i * 34, FAILED) for i in range(10)], 0),
]

KRB_NTLM_BURST_CASES = [
    (
        "ten mixed 4771 and 4776 failures for one account",
        [(i * 29, KRB_FAIL if i % 2 == 0 else NTLM_FAIL) for i in range(10)],
        1,
    ),
    ("nine 4771 failures", [KRB_FAIL] * 9, 0),
    ("ten 4776 successes stay quiet", [NTLM_FAIL | {"Status": "0x0"}] * 10, 0),
    (
        "ten failures split across two accounts",
        [KRB_FAIL] * 5 + [NTLM_FAIL | {"TargetUserName": "bob"}] * 5,
        0,
    ),
    ("tenth failure after five minutes", [(i * 34, KRB_FAIL) for i in range(10)], 0),
]


def security_cases(rule, metadata):
    return SECURITY_CASES[rule] + [
        (entry["fields"], False) for entry in metadata.get("rustinel", {}).get("negatives", [])
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    engine = parser.parse_args().engine.resolve()
    rules = {artifact.path.stem: artifact for artifact in lib.load_all_artifacts()}
    for rule in SECURITY_CASES:
        artifact = rules[rule]
        cases = [
            (str(fields), [fields], int(fires))
            for fields, fires in security_cases(rule, artifact.meta)
        ]
        check_cases(engine, artifact, cases)
    check_cases(engine, rules["security_win_account_lockout_burst"], LOCKOUT_CASES)
    check_cases(engine, rules["security_win_password_spray_burst"], SPRAY_CASES)
    check_cases(engine, rules["security_win_bruteforce_source_burst"], BRUTE_SOURCE_CASES)
    check_cases(engine, rules["security_win_bruteforce_account_burst"], BRUTE_ACCOUNT_CASES)
    check_cases(engine, rules["security_win_kerberos_ntlm_bruteforce_burst"], KRB_NTLM_BURST_CASES)


if __name__ == "__main__":
    main()
