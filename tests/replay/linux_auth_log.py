"""Replay the Linux SSH and sudo authentication-log detections (Rustinel v1.12.0)."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases, without

REMOTE = "198.51.100.20"
FAILED = {
    "EventID": "2",
    "Outcome": "failure",
    "SourceIp": REMOTE,
    "SourcePort": "50022",
    "TargetUserName": "deploy",
    "AuthenticationMethod": "password",
    "Program": "sshd",
}
INVALID = {
    "EventID": "3",
    "Outcome": "failure",
    "SourceIp": REMOTE,
    "SourcePort": "50023",
    "TargetUserName": "oracle",
    "InvalidUser": "true",
    "Program": "sshd",
}
ACCEPTED = FAILED | {"EventID": "1", "Outcome": "success"}
PAM_FAILURE = FAILED | {"EventID": "4", "Service": "sshd"}
SUDO_REFUSED = {
    "EventID": "8",
    "Outcome": "failure",
    "SubjectUserName": "www-data",
    "Reason": "user NOT in sudoers",
    "USER": "root",
    "COMMAND": "/bin/bash",
    "Program": "sudo",
}


def burst(fields, count, step=1):
    return [(i * step, fields) for i in range(count)]


def spray(count, step=1, source=REMOTE):
    return [
        (i * step, INVALID | {"TargetUserName": f"user{i}", "SourceIp": source})
        for i in range(count)
    ]


CASES = {
    "auth_lnx_sshd_failed_login": [
        ("failed password", [FAILED], 1),
        ("invalid user", [INVALID], 1),
        ("IPv6 source", [FAILED | {"SourceIp": "2001:db8::20"}], 1),
        ("successful login", [ACCEPTED], 0),
        ("PAM failure line", [PAM_FAILURE], 0),
        ("loopback source", [FAILED | {"SourceIp": "127.0.0.1"}], 0),
        ("IPv6 loopback source", [FAILED | {"SourceIp": "::1"}], 0),
        ("no source address", [without(FAILED, "SourceIp")], 0),
    ],
    "auth_lnx_sshd_bruteforce_burst": [
        ("ten failures in five minutes", burst(FAILED, 10, step=29), 1),
        ("ten invalid-user connections", burst(INVALID, 10), 1),
        ("nine failures", burst(FAILED, 9), 0),
        ("ten failures spread past the window", burst(FAILED, 10, step=34), 0),
        (
            "ten failures from two addresses",
            burst(FAILED, 5) + burst(FAILED | {"SourceIp": "198.51.100.21"}, 5),
            0,
        ),
        ("ten successes", burst(ACCEPTED, 10), 0),
        ("ten PAM failure lines", burst(PAM_FAILURE, 10), 0),
    ],
    "auth_lnx_sshd_password_spray": [
        ("five distinct users", spray(5), 1),
        ("five distinct users over nine minutes", spray(5, step=134), 1),
        ("four distinct users", spray(4), 0),
        ("one user many times", burst(INVALID, 12), 0),
        (
            "five users from different addresses",
            [
                (i, INVALID | {"TargetUserName": f"user{i}", "SourceIp": f"198.51.100.{30 + i}"})
                for i in range(5)
            ],
            0,
        ),
        ("five users spread past the window", spray(5, step=151), 0),
    ],
    "auth_lnx_sudo_not_in_sudoers": [
        ("service account not in sudoers", [SUDO_REFUSED], 1),
        ("wrong password", [SUDO_REFUSED | {"Reason": "3 incorrect password attempts"}], 0),
        ("refusal for another reason", [SUDO_REFUSED | {"Reason": "unknown user nobody2"}], 0),
        ("no reason", [without(SUDO_REFUSED, "Reason")], 0),
    ],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    engine = parser.parse_args().engine.resolve()
    rules = {artifact.path.stem: artifact for artifact in lib.load_all_artifacts()}
    for rule, cases in CASES.items():
        artifact = rules[rule]
        negatives = []
        for entry in artifact.meta["rustinel"]["negatives"]:
            fields = dict(entry["fields"])
            count = int(fields.pop("count", 1))
            negatives.append((entry["reason"], burst(fields, count), 0))
        check_cases(engine, artifact, cases + negatives)


if __name__ == "__main__":
    main()
