"""Replay Linux v1.13.0 kernel-truth detections (memfd, unlinked, SUID, ExecPath, PTY)."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases

FPM = "/usr/sbin/php-fpm8.2"
SSH = ["/usr/bin/bash", "/usr/sbin/sshd"]

CASES = {
    "proc_creation_lnx_memfd_fileless_execution": [
        (
            "memfd payload from python",
            [
                {
                    "Image": "memfd:payload",
                    "ExecPath": "/proc/self/fd/3",
                    "ExecMemfd": True,
                    "ParentImage": "/usr/bin/python3.12",
                    "CommandLine": "payload",
                }
            ],
            1,
        ),
        (
            "runc init memfd stays silent",
            [
                {
                    "Image": "memfd:runc_cloned",
                    "ExecPath": "/proc/self/fd/3",
                    "ExecMemfd": True,
                    "ParentImage": "/usr/bin/runc",
                    "CommandLine": "runc init",
                }
            ],
            0,
        ),
        (
            "on-disk binary stays silent",
            [{"Image": "/usr/bin/curl", "ExecPath": "/usr/bin/curl", "ExecMemfd": False}],
            0,
        ),
    ],
    "proc_creation_lnx_unlinked_binary_execution": [
        (
            "deleted binary in /tmp",
            [
                {
                    "Image": "/tmp/dropper (deleted)",
                    "ExecPath": "/proc/self/fd/4",
                    "ExecUnlinked": True,
                    "ExecMemfd": False,
                    "ParentImage": "/usr/bin/python3.12",
                }
            ],
            1,
        ),
        (
            "memfd excluded for dedicated rule",
            [{"Image": "memfd:p", "ExecUnlinked": True, "ExecMemfd": True}],
            0,
        ),
        (
            "systemd-executor excluded",
            [
                {
                    "Image": "/usr/lib/systemd/systemd-executor",
                    "ExecPath": "/proc/self/fd/15",
                    "ExecUnlinked": True,
                    "ExecMemfd": False,
                }
            ],
            0,
        ),
    ],
    "proc_creation_lnx_webserver_tree_suid_exec": [
        (
            "php-fpm descendant runs SUID binary",
            [
                {
                    "Image": "/usr/bin/pkexec",
                    "ExecSuid": True,
                    "ExecSgid": False,
                    "AncestorImages": ["/usr/bin/sh", FPM],
                }
            ],
            1,
        ),
        (
            "nginx descendant runs SGID binary",
            [
                {
                    "Image": "/usr/bin/custom_sgid",
                    "ExecSuid": False,
                    "ExecSgid": True,
                    "AncestorImages": ["/usr/sbin/nginx"],
                }
            ],
            1,
        ),
        (
            "postfix postdrop excluded",
            [
                {
                    "Image": "/usr/sbin/postdrop",
                    "ExecSgid": True,
                    "AncestorImages": ["/usr/sbin/sendmail", FPM],
                }
            ],
            0,
        ),
        (
            "SSH admin running sudo stays silent",
            [{"Image": "/usr/bin/sudo", "ExecSuid": True, "AncestorImages": SSH}],
            0,
        ),
    ],
    "proc_creation_lnx_webserver_staging_exec": [
        (
            "shebang script in /tmp via ExecPath",
            [
                {
                    "Image": "/usr/bin/bash",
                    "ExecPath": "/tmp/probe.sh",
                    "AncestorImages": [FPM],
                }
            ],
            1,
        ),
        (
            "ELF binary in /dev/shm via Image",
            [
                {
                    "Image": "/dev/shm/implant",
                    "ExecPath": "/dev/shm/implant",
                    "AncestorImages": ["/usr/bin/sh", "/usr/bin/node"],
                }
            ],
            1,
        ),
        (
            "SSH admin script in /tmp stays silent",
            [{"Image": "/usr/bin/bash", "ExecPath": "/tmp/ok.sh", "AncestorImages": SSH}],
            0,
        ),
    ],
    "proc_creation_lnx_service_interactive_pty": [
        (
            "shell with ControllingTty under php-fpm",
            [
                {
                    "Image": "/usr/bin/bash",
                    "ControllingTty": "pts/1",
                    "CommandLine": "bash -i",
                    "AncestorImages": ["/usr/bin/python3.12", FPM],
                }
            ],
            1,
        ),
        (
            "python pty.spawn under postgres",
            [
                {
                    "Image": "/usr/bin/python3.12",
                    "CommandLine": "python3 -c 'import pty; pty.spawn(\"/bin/sh\")'",
                    "AncestorImages": ["/usr/lib/postgresql/16/bin/postgres"],
                }
            ],
            1,
        ),
        (
            "script -qc under nginx",
            [
                {
                    "Image": "/usr/bin/script",
                    "CommandLine": "script -qc /bin/bash /dev/null",
                    "AncestorImages": ["/usr/sbin/nginx"],
                }
            ],
            1,
        ),
        (
            "non-interactive shell helper under php-fpm stays silent",
            [
                {
                    "Image": "/usr/bin/sh",
                    "CommandLine": "sh -c /opt/app/healthcheck.sh",
                    "AncestorImages": [FPM],
                }
            ],
            0,
        ),
    ],
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    engine = parser.parse_args().engine.resolve()
    rules = {artifact.path.stem: artifact for artifact in lib.load_all_artifacts()}
    for name, cases in CASES.items():
        artifact = rules[name]
        negatives = [
            (entry["reason"], [entry["fields"]], 0)
            for entry in artifact.meta["rustinel"]["negatives"]
        ]
        check_cases(engine, artifact, cases + negatives)


if __name__ == "__main__":
    main()
