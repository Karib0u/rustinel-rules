"""Replay v1.12.0 process-ancestry rules (GrandparentImage / AncestorImages)."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases, without

PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD = r"C:\Windows\System32\cmd.exe"
CERTUTIL = r"C:\Windows\System32\certutil.exe"
RUNDLL = r"C:\Windows\System32\rundll32.exe"
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
OUTLOOK = r"C:\Program Files\Microsoft Office\root\Office16\OUTLOOK.EXE"
WINWORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
W3WP = r"C:\Windows\System32\inetsrv\w3wp.exe"
HELPER = r"C:\Users\alice\AppData\Local\Temp\helper.exe"
EXPLORER = r"C:\Windows\explorer.exe"

BROWSER_CHAIN = {
    "Image": CERTUTIL,
    "CommandLine": "certutil.exe -?",
    "ParentImage": HELPER,
    "GrandparentImage": CHROME,
    "AncestorImages": [HELPER, CHROME, EXPLORER],
}
OFFICE_CHAIN = {
    "Image": PS,
    "CommandLine": "powershell.exe -NoProfile -Command Get-Date",
    "ParentImage": HELPER,
    "GrandparentImage": WINWORD,
    "AncestorImages": [HELPER, WINWORD, EXPLORER],
}
SUDO_GTFO = {
    "Image": "/usr/bin/sh",
    "CommandLine": "/bin/sh -c id",
    "EffectiveUserId": "0",
    "RealUserId": "0",
    "ParentImage": "/usr/bin/find",
    "GrandparentImage": "/usr/bin/sudo",
    "AncestorImages": ["/usr/bin/find", "/usr/bin/sudo", "/usr/bin/bash"],
}

CASES = {
    "proc_creation_win_browser_mail_ancestor_lolbin": [
        ("multi-hop Chrome -> helper -> certutil", [BROWSER_CHAIN], 1),
        (
            "direct Outlook -> powershell",
            [
                {
                    "Image": PS,
                    "CommandLine": "powershell.exe -NoProfile",
                    "ParentImage": OUTLOOK,
                    "AncestorImages": [OUTLOOK, EXPLORER],
                }
            ],
            1,
        ),
        (
            "Edge -> cmd -> rundll32 payload",
            [
                {
                    "Image": RUNDLL,
                    "CommandLine": r"rundll32.exe C:\Users\Public\p.dll,Run",
                    "ParentImage": CMD,
                    "AncestorImages": [
                        CMD,
                        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                    ],
                }
            ],
            1,
        ),
        (
            "browser invoking rundll32 printui stays quiet",
            [
                BROWSER_CHAIN
                | {
                    "Image": RUNDLL,
                    "CommandLine": "rundll32.exe printui.dll,PrintUIEntry /p",
                }
            ],
            0,
        ),
        (
            "no browser or mail ancestor",
            [BROWSER_CHAIN | {"AncestorImages": [HELPER, EXPLORER]}],
            0,
        ),
        ("ancestor unresolved", [without(BROWSER_CHAIN, "AncestorImages")], 0),
    ],
    "proc_creation_win_indirect_office_webserver_shell": [
        ("Word -> helper -> PowerShell", [OFFICE_CHAIN], 1),
        (
            "IIS w3wp -> python -> cmd",
            [
                {
                    "Image": CMD,
                    "CommandLine": "cmd.exe /c whoami",
                    "ParentImage": r"C:\Python312\python.exe",
                    "AncestorImages": [r"C:\Python312\python.exe", W3WP],
                }
            ],
            1,
        ),
        (
            "direct Word -> PowerShell excluded for direct rule",
            [
                {
                    "Image": PS,
                    "CommandLine": "powershell.exe -NoProfile",
                    "ParentImage": WINWORD,
                    "AncestorImages": [WINWORD, EXPLORER],
                }
            ],
            0,
        ),
        (
            "direct w3wp -> cmd excluded for direct rule",
            [
                {
                    "Image": CMD,
                    "CommandLine": "cmd.exe /c whoami",
                    "ParentImage": W3WP,
                    "AncestorImages": [W3WP],
                }
            ],
            0,
        ),
        ("non-shell child of Office helper", [OFFICE_CHAIN | {"Image": CERTUTIL}], 0),
        (
            "no Office or server ancestor",
            [OFFICE_CHAIN | {"AncestorImages": [HELPER, EXPLORER]}],
            0,
        ),
    ],
    "proc_creation_lnx_sudo_gtfobins_shell_escape": [
        ("sudo -> find -> root sh", [SUDO_GTFO], 1),
        (
            "sudo-rs -> vim -> root bash",
            [
                SUDO_GTFO
                | {
                    "Image": "/usr/bin/bash",
                    "ParentImage": "/usr/bin/vim.basic",
                    "GrandparentImage": "/usr/bin/sudo-rs",
                }
            ],
            1,
        ),
        (
            "sudo.ws -> python3 -> root dash",
            [
                SUDO_GTFO
                | {
                    "Image": "/usr/bin/dash",
                    "ParentImage": "/usr/bin/python3",
                    "GrandparentImage": "/usr/bin/sudo.ws",
                }
            ],
            1,
        ),
        (
            "sudo -> versioned python3.12 (v1.13 resolved symlink) -> root dash",
            [
                SUDO_GTFO
                | {
                    "Image": "/usr/bin/dash",
                    "ParentImage": "/usr/bin/python3.12",
                    "GrandparentImage": "/usr/bin/sudo",
                }
            ],
            1,
        ),
        ("non-root effective UID", [SUDO_GTFO | {"EffectiveUserId": "1000"}], 0),
        (
            "direct sudo -> bash without GTFOBins utility",
            [SUDO_GTFO | {"ParentImage": "/usr/bin/sudo"}],
            0,
        ),
        ("non-sudo grandparent", [SUDO_GTFO | {"GrandparentImage": "/usr/bin/bash"}], 0),
        ("grandparent unresolved", [without(SUDO_GTFO, "GrandparentImage")], 0),
        (
            "sudo -> tar -> /bin/sh -c gzip compression helper stays quiet",
            [
                SUDO_GTFO
                | {
                    "Image": "/usr/bin/dash",
                    "CommandLine": "/bin/sh -c gzip",
                    "ParentImage": "/usr/bin/tar",
                    "GrandparentImage": "/usr/bin/sudo",
                }
            ],
            0,
        ),
        (
            "sudo -> tar -> /bin/sh -c gzip; id command injection still alerts",
            [
                SUDO_GTFO
                | {
                    "Image": "/usr/bin/dash",
                    "CommandLine": "/bin/sh -c gzip; id",
                    "ParentImage": "/usr/bin/tar",
                    "GrandparentImage": "/usr/bin/sudo",
                }
            ],
            1,
        ),
        (
            "sudo -> tar --checkpoint-action=exec=/bin/sh still alerts",
            [
                SUDO_GTFO
                | {
                    "Image": "/usr/bin/dash",
                    "CommandLine": "/bin/sh",
                    "ParentImage": "/usr/bin/tar",
                    "GrandparentImage": "/usr/bin/sudo",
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
