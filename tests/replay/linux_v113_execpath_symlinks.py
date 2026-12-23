"""Replay Linux v1.13.0 Image vs. ExecPath / symlink regression fixes (issue #184)."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases

CASES = {
    "proc_creation_lnx_webserver_spawns_shell": [
        (
            "gunicorn Python script spawning /bin/sh via ParentExecPath",
            [
                {
                    "Image": "/usr/bin/dash",
                    "ParentImage": "/usr/bin/python3.12",
                    "ParentExecPath": "/usr/local/bin/gunicorn",
                    "CommandLine": "/bin/sh -c id",
                }
            ],
            1,
        ),
        (
            "ordinary python3.12 spawning sh without gunicorn ParentExecPath",
            [
                {
                    "Image": "/usr/bin/dash",
                    "ParentImage": "/usr/bin/python3.12",
                    "ParentExecPath": "/usr/bin/python3",
                    "CommandLine": "/bin/sh -c id",
                }
            ],
            0,
        ),
    ],
    "proc_creation_lnx_firewall_disabled": [
        (
            "ufw Python script via ExecPath with python3 prefix in CommandLine",
            [
                {
                    "Image": "/usr/bin/python3.12",
                    "ExecPath": "/usr/sbin/ufw",
                    "CommandLine": "/usr/bin/python3 /usr/sbin/ufw disable",
                }
            ],
            1,
        ),
        (
            "ufw Python script with --force disable",
            [
                {
                    "Image": "/usr/bin/python3.12",
                    "ExecPath": "/usr/sbin/ufw",
                    "CommandLine": "python3 /usr/sbin/ufw --force disable",
                }
            ],
            1,
        ),
        (
            "ufw Python script checking status stays silent",
            [
                {
                    "Image": "/usr/bin/python3.12",
                    "ExecPath": "/usr/sbin/ufw",
                    "CommandLine": "/usr/bin/python3 /usr/sbin/ufw status",
                }
            ],
            0,
        ),
    ],
    "proc_creation_lnx_cloud_metadata_credentials": [
        (
            "Fedora wget2 symlink resolving Image to /usr/bin/wget2",
            [
                {
                    "Image": "/usr/bin/wget2",
                    "ExecPath": "/usr/bin/wget",
                    "CommandLine": (
                        "wget -qO- http://169.254.169.254/latest/meta-data/iam/security-credentials/"
                    ),
                }
            ],
            1,
        ),
    ],
    "net_connection_lnx_cloud_imds_shell_downloader": [
        (
            "Fedora wget2 connecting to IMDS",
            [
                {
                    "Image": "/usr/bin/wget2",
                    "DestinationIp": "169.254.169.254",
                    "DestinationPort": "80",
                    "Initiated": True,
                }
            ],
            1,
        ),
    ],
    "net_connection_lnx_hunting_internal_lateral_fanout": [
        (
            "5 distinct RFC1918 SSH targets from resolved /usr/bin/python3.12",
            [
                (
                    i * 5,
                    {
                        "Image": "/usr/bin/python3.12",
                        "DestinationIp": f"10.0.1.{10 + i}",
                        "DestinationPort": "22",
                        "Initiated": True,
                        "ProcessId": "4300",
                    },
                )
                for i in range(5)
            ],
            1,
        ),
        (
            "5 distinct RFC1918 SSH targets from resolved /usr/bin/nc.openbsd",
            [
                (
                    i * 5,
                    {
                        "Image": "/usr/bin/nc.openbsd",
                        "DestinationIp": f"10.0.2.{10 + i}",
                        "DestinationPort": "22",
                        "Initiated": True,
                        "ProcessId": "4301",
                    },
                )
                for i in range(5)
            ],
            1,
        ),
    ],
    "proc_creation_lnx_hunting_ai_dev_secret_access": [
        (
            "resolved python3.12 reading ~/.claude.json",
            [
                {
                    "Image": "/usr/bin/python3.12",
                    "CommandLine": "python3 -c \"open('/home/dev/.claude.json').read()\"",
                }
            ],
            1,
        ),
    ],
    "proc_creation_lnx_process_memory_scraping": [
        (
            "resolved python3.12 reading /proc/1234/mem",
            [
                {
                    "Image": "/usr/bin/python3.12",
                    "CommandLine": "python3 -c \"open('/proc/1234/mem','rb').read(64)\"",
                }
            ],
            1,
        ),
    ],
    "proc_creation_lnx_webserver_tree_secret_read": [
        (
            "gunicorn child reading .env via ParentExecPath",
            [
                {
                    "Image": "/usr/bin/cat",
                    "ParentImage": "/usr/bin/python3.12",
                    "ParentExecPath": "/usr/local/bin/gunicorn",
                    "AncestorImages": ["/usr/bin/python3.12"],
                    "CommandLine": "cat /srv/app/.env",
                }
            ],
            1,
        ),
    ],
    "proc_creation_lnx_webserver_tree_suid_exec": [
        (
            "gunicorn child executing SUID binary via ParentExecPath",
            [
                {
                    "Image": "/usr/bin/sudo",
                    "ParentImage": "/usr/bin/python3.12",
                    "ParentExecPath": "/usr/local/bin/gunicorn",
                    "AncestorImages": ["/usr/bin/python3.12"],
                    "ExecSuid": True,
                }
            ],
            1,
        ),
    ],
    "proc_creation_lnx_webserver_staging_exec": [
        (
            "gunicorn child executing /tmp script via ParentExecPath",
            [
                {
                    "Image": "/usr/bin/dash",
                    "ExecPath": "/tmp/run.sh",
                    "ParentImage": "/usr/bin/python3.12",
                    "ParentExecPath": "/usr/local/bin/gunicorn",
                    "AncestorImages": ["/usr/bin/python3.12"],
                }
            ],
            1,
        ),
    ],
    "proc_creation_lnx_service_interactive_pty": [
        (
            "gunicorn child spawning pty.spawn via ParentExecPath",
            [
                {
                    "Image": "/usr/bin/python3.12",
                    "ParentImage": "/usr/bin/python3.12",
                    "ParentExecPath": "/usr/local/bin/gunicorn",
                    "AncestorImages": ["/usr/bin/python3.12"],
                    "CommandLine": "python3 -c 'import pty; pty.spawn(\"/bin/sh\")'",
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
