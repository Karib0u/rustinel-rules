"""Replay Windows process-access and remote-thread detections (Rustinel v1.12.0)."""

import argparse
from pathlib import Path

from advanced_negatives import lib
from windows_correlations import check_cases, without

LSASS = r"C:\Windows\System32\lsass.exe"
TEMP_DIR = "C:\\Users\\runner\\AppData\\Local\\Temp\\rustinel-atomic\\"
DUMPER = TEMP_DIR + "fixture.exe"
DECOY = TEMP_DIR + "explorer.exe"
RUNDLL = r"C:\Windows\System32\rundll32.exe"
USER_CHROME = r"C:\Users\alice\AppData\Local\Google\Chrome\Application\chrome.exe"

LSASS_READ = {"SourceImage": DUMPER, "TargetImage": LSASS, "DesiredAccess": "0x1010"}
INJECT = {"SourceImage": DUMPER, "TargetImage": DECOY, "DesiredAccess": "0x42a"}
THREAD = {
    "SourceImage": DUMPER,
    "SourceProcessId": "4100",
    "TargetImage": DECOY,
    "TargetParentProcessId": "3000",
}
LSASS_THREAD = THREAD | {"TargetImage": LSASS, "TargetParentProcessId": "600"}

# (case, events, expected alerts). Masks are lowercase hex, as the engine
# reports DesiredAccess.
CASES = {
    "proc_access_win_lsass_memory_read": [
        ("query plus VM read from a temp fixture", [LSASS_READ], 1),
        ("comsvcs MiniDump through rundll32", [LSASS_READ | {"SourceImage": RUNDLL}], 1),
        ("PROCESS_ALL_ACCESS", [LSASS_READ | {"DesiredAccess": "0x1fffff"}], 1),
        ("legacy PROCESS_ALL_ACCESS", [LSASS_READ | {"DesiredAccess": "0x1f0fff"}], 1),
        ("VM read alone", [LSASS_READ | {"DesiredAccess": "0x10"}], 1),
        ("query information plus VM read", [LSASS_READ | {"DesiredAccess": "0x410"}], 1),
        ("MAXIMUM_ALLOWED", [LSASS_READ | {"DesiredAccess": "0x2000000"}], 1),
        ("GENERIC_ALL", [LSASS_READ | {"DesiredAccess": "0x10000000"}], 1),
        ("GENERIC_READ", [LSASS_READ | {"DesiredAccess": "0x80000000"}], 1),
        ("GENERIC_WRITE without read", [LSASS_READ | {"DesiredAccess": "0x40000000"}], 0),
        ("source image unresolved", [without(LSASS_READ, "SourceImage")], 1),
        ("uppercase target path", [LSASS_READ | {"TargetImage": LSASS.upper()}], 1),
        ("query limited information only", [LSASS_READ | {"DesiredAccess": "0x1000"}], 0),
        ("handle duplication without VM read", [LSASS_READ | {"DesiredAccess": "0x1040"}], 0),
        ("VM write without VM read", [LSASS_READ | {"DesiredAccess": "0x1020"}], 0),
        ("Task Manager", [LSASS_READ | {"SourceImage": r"C:\Windows\System32\Taskmgr.exe"}], 0),
        (
            "WMI provider host",
            [LSASS_READ | {"SourceImage": r"C:\Windows\System32\wbem\WmiPrvSE.exe"}],
            0,
        ),
        (
            "Task Manager name outside System32",
            [LSASS_READ | {"SourceImage": TEMP_DIR + "Taskmgr.exe"}],
            1,
        ),
        (
            "Task Manager in a lookalike Windows\\System32 subtree",
            [LSASS_READ | {"SourceImage": TEMP_DIR + r"Windows\System32\Taskmgr.exe"}],
            1,
        ),
        ("another target process", [LSASS_READ | {"TargetImage": DECOY}], 0),
        ("target image unresolved", [without(LSASS_READ, "TargetImage")], 0),
    ],
    "proc_access_win_lsass_user_writable_source": [
        ("handle duplication from temp", [LSASS_READ | {"DesiredAccess": "0x1040"}], 1),
        ("VM read from temp", [LSASS_READ], 1),
        ("from ProgramData", [LSASS_READ | {"SourceImage": r"C:\ProgramData\x\a.exe"}], 1),
        ("from Windows Temp", [LSASS_READ | {"SourceImage": r"C:\Windows\Temp\a.exe"}], 1),
        ("query only from temp", [LSASS_READ | {"DesiredAccess": "0x1000"}], 0),
        ("query and synchronize from temp", [LSASS_READ | {"DesiredAccess": "0x101400"}], 0),
        ("System32 source", [LSASS_READ | {"SourceImage": RUNDLL}], 0),
        ("source image unresolved", [without(LSASS_READ, "SourceImage")], 0),
    ],
    "proc_access_win_injection_rights_sensitive_target": [
        ("write and create thread on Explorer", [INJECT], 1),
        ("all access on Explorer", [INJECT | {"DesiredAccess": "0x1fffff"}], 1),
        (
            "all access on Winlogon",
            [INJECT | {"TargetImage": r"C:\Windows\System32\winlogon.exe"}],
            1,
        ),
        (
            "all access on a per-user browser",
            [INJECT | {"TargetImage": r"C:\Program Files\Google\Chrome\Application\chrome.exe"}],
            1,
        ),
        ("create thread without write", [INJECT | {"DesiredAccess": "0x40a"}], 0),
        ("write without create thread", [INJECT | {"DesiredAccess": "0x428"}], 0),
        (
            "dropped payload named chrome.exe targeting Chrome",
            [
                INJECT
                | {
                    "SourceImage": r"C:\Users\alice\Downloads\chrome.exe",
                    "TargetImage": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                    "DesiredAccess": "0x1fffff",
                }
            ],
            1,
        ),
        (
            "dropped payload named chrome.exe targeting Explorer",
            [
                INJECT
                | {
                    "SourceImage": r"C:\Users\alice\Downloads\chrome.exe",
                    "DesiredAccess": "0x1fffff",
                }
            ],
            1,
        ),
        (
            "per-user browser opening Winlogon",
            [
                INJECT
                | {
                    "SourceImage": USER_CHROME,
                    "TargetImage": r"C:\Windows\System32\winlogon.exe",
                    "DesiredAccess": "0x1fffff",
                }
            ],
            1,
        ),
        ("installed source", [INJECT | {"SourceImage": r"C:\Program Files\a\a.exe"}], 0),
        ("unrelated target", [INJECT | {"TargetImage": r"C:\Windows\System32\notepad.exe"}], 0),
    ],
    "create_remote_thread_win_sensitive_target": [
        ("thread in a decoy Explorer", [THREAD], 1),
        ("thread in Winlogon", [THREAD | {"TargetImage": r"C:\Windows\System32\winlogon.exe"}], 1),
        ("target parent unresolved", [without(THREAD, "TargetParentProcessId")], 1),
        ("creator starts the initial thread", [THREAD | {"TargetParentProcessId": "4100"}], 0),
        ("installed source", [THREAD | {"SourceImage": r"C:\Program Files\a\a.exe"}], 0),
        ("unrelated target", [THREAD | {"TargetImage": r"C:\Windows\System32\notepad.exe"}], 0),
        ("source image unresolved", [without(THREAD, "SourceImage")], 0),
    ],
    "create_remote_thread_win_lsass": [
        ("thread in LSASS from temp", [LSASS_THREAD], 1),
        ("thread in LSASS from System32 rundll32", [LSASS_THREAD | {"SourceImage": RUNDLL}], 1),
        ("source image unresolved", [without(LSASS_THREAD, "SourceImage")], 1),
        (
            "kernel thread pool worker",
            [LSASS_THREAD | {"SourceImage": "System", "SourceProcessId": "4"}],
            0,
        ),
        ("System name with another process ID", [LSASS_THREAD | {"SourceImage": "System"}], 1),
        (
            "Wininit name outside System32",
            [LSASS_THREAD | {"SourceImage": TEMP_DIR + "wininit.exe"}],
            1,
        ),
        (
            "Wininit in a lookalike Windows\\System32 subtree",
            [LSASS_THREAD | {"SourceImage": TEMP_DIR + r"Windows\System32\wininit.exe"}],
            1,
        ),
        (
            "creator starts the initial thread",
            [LSASS_THREAD | {"TargetParentProcessId": "4100"}],
            0,
        ),
        ("CSRSS", [LSASS_THREAD | {"SourceImage": r"C:\Windows\System32\csrss.exe"}], 0),
        ("another target", [LSASS_THREAD | {"TargetImage": DECOY}], 0),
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
