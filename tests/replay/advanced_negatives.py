"""Replay documented negative examples for Advanced and promoted Sigma rules.

Each rule lists `rustinel.negatives`: benign events (an installer, a package
manager, an administrator's read-only command) that must stay silent.
They sit next to `rustinel.tuning`, which names the fields an operator filters
on. This replays every negative against its own rule with the real engine, so a
loosened pattern fails here instead of in a customer's alert queue.
"""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "tools"))
import lib  # noqa: E402

PROVIDER = {"linux": "ebpf", "macos": "esf", "windows": "etw"}

# Sigma logsource category or service -> (replay category, event id).
EVENT_SHAPE = {
    "process_creation": ("Process", 1),
    "file_event": ("File", 11),
    "file_delete": ("File", 23),
    "file_rename": ("File", 71),
    "network_connection": ("Network", 3),
    "registry_set": ("Registry", 13),
    "ps_script": ("Scripting", 4104),
    "service_creation": ("Service", 7045),
    "driver_load": ("DriverLoad", 6),
    "image_load": ("ImageLoad", 7),
    "dns_query": ("Dns", 22),
    "registry_delete": ("Registry", 12),
    "ps_module": ("PowerShellModule", 4103),
    "ps_classic_start": ("PowerShellClassicStart", 400),
    "wmi": ("Wmi", 5861),
    "wmi_event": ("Wmi", 11),
    "security": ("Security", 4698),
    "windefend": ("Defender", 5007),
    "application": ("Application", 1),
    "process_access": ("ProcessAccess", 5),
    "create_remote_thread": ("RemoteThread", 8),
    "auth": ("AuthLog", 0),
    "sshd": ("AuthLog", 0),
    "sudo": ("AuthLog", 0),
}
# Channels addressed by service alone: the rule selects on EventID, so each
# negative names the record it stands for.
EVENT_ID_FROM_FIELDS = {"Security", "Defender", "Application", "Wmi", "AuthLog"}


# Normalized registry value-set and image-load events carry their action code.
OPCODE = {"Registry": 39, "DriverLoad": 10, "ImageLoad": 10}
# Remote-thread replay records carry these as integers.
TYPED_PROCESS_IDS = (
    "SourceProcessId",
    "TargetProcessId",
    "SourceParentProcessId",
    "TargetParentProcessId",
    "NewThreadId",
)
# Linux auth log records carry the writing program family in the opcode, which
# decides `service: sshd` and `service: sudo` routing (0 is any other writer).
AUTH_PROGRAM_OPCODE = {"auth": 0, "sshd": 1, "sudo": 2}
PROVIDER_OVERRIDES = {("macos", "Dns"): "bpf", ("linux", "AuthLog"): "journald"}
DELETE_OPCODE = 38


def sigma_rules_with_required_negatives():
    artifacts = lib.load_all_artifacts()
    rules = {art.id: art for art in lib.advanced_sigma_rules(lib.load_packs(), artifacts)}
    rules.update(
        (art.id, art)
        for art in artifacts
        if art.kind == "sigma" and art.meta.get("status") in lib.PROMOTED_SIGMA_STATUSES
    )
    return sorted(rules.values(), key=lambda art: art.rel_path)


def logsource(artifact):
    """The artifact's logsource; a correlation takes its base rule's."""
    if "logsource" in artifact.meta:
        return artifact.meta["logsource"]
    return logsource(correlation_bases(artifact)[0])


def event_shape(artifact):
    source = logsource(artifact)
    return EVENT_SHAPE[source.get("category") or source.get("service")]


def build_events(artifact, negatives):
    platform = logsource(artifact)["product"]
    category, event_id = event_shape(artifact)
    timestamp = "2026-10-08T08:00:00Z"
    opcode = OPCODE.get(category, 1)
    if logsource(artifact).get("category") == "registry_delete":
        opcode = DELETE_OPCODE
    if category == "AuthLog":
        opcode = AUTH_PROGRAM_OPCODE[logsource(artifact)["service"]]
    events = []
    for index, negative in enumerate(negatives, 1):
        fields = {"ProcessId": str(index), **negative["fields"]}
        # `count` repeats an example from one process, to sit just under a
        # correlation threshold.
        count = int(fields.pop("count", 1))
        if category == "RemoteThread":
            # Thread-start records type their process IDs and have no ProcessId.
            fields.pop("ProcessId")
            fields.setdefault("SourceProcessId", str(index))
            fields.setdefault("TargetProcessId", str(10000 + index))
            for name in TYPED_PROCESS_IDS:
                if name in fields:
                    fields[name] = int(fields[name])
        record_id = event_id
        if category in EVENT_ID_FROM_FIELDS:
            fields.setdefault("EventID", str(event_id))
            record_id = int(fields["EventID"])
        for _ in range(count):
            events.append(
                {
                    "event_time": timestamp,
                    "ingest_seq": len(events) + 1,
                    "platform": platform,
                    "provider": PROVIDER_OVERRIDES.get((platform, category), PROVIDER[platform]),
                    "category": category,
                    "event_id": record_id,
                    "opcode": opcode,
                    "fields": dict(fields),
                }
            )
    return events


def negative_index(alert, negatives):
    """The 1-based negative an alert came from.

    Most events report their ProcessId as `process.pid`. Process-access and
    remote-thread alerts have no such field, so map the replay sequence back.
    """
    if "process.pid" in alert:
        return int(alert["process.pid"])
    sequence = int(alert["edr.event.ingest_seq"])
    for index, negative in enumerate(negatives, 1):
        sequence -= int(negative["fields"].get("count", 1))
        if sequence <= 0:
            return index
    raise RuntimeError(f"alert sequence beyond the negatives: {alert['edr.event.ingest_seq']}")


def correlation_bases(artifact):
    ids = (artifact.meta.get("correlation") or {}).get("rules") or []
    if not ids:
        return []
    index = {a.id: a for a in lib.load_all_artifacts()}
    return [index[i] for i in ids]


def replay(engine, artifact, events):
    platform = logsource(artifact)["product"]
    with tempfile.TemporaryDirectory(prefix="rustinel-advanced-negatives-") as directory:
        root = Path(directory)
        rules = root / "sigma"
        rules.mkdir()
        shutil.copyfile(artifact.path, rules / artifact.path.name)
        # A correlation counts the matches of its base rules, so they load too.
        for base in correlation_bases(artifact):
            shutil.copyfile(base.path, rules / base.path.name)
        payload = root / "cases.ndjson"
        data = "".join(json.dumps(event) + "\n" for event in events).encode()
        payload.write_bytes(data)
        version = json.loads((REPO / "compatibility/engine.json").read_text())["version"]
        payload.with_suffix(".manifest.json").write_text(
            json.dumps(
                {
                    "schema_version": 2,
                    "payload": payload.name,
                    "rustinel_version": version,
                    "platform": platform,
                    "started_at": events[0]["event_time"],
                    "ended_at": events[-1]["event_time"],
                    "status": "complete",
                    "events": {
                        "received": len(events),
                        "written": len(events),
                        "lost": 0,
                        "source_lost": 0,
                    },
                    "payload_bytes": len(data),
                    "payload_sha256": hashlib.sha256(data).hexdigest(),
                }
            )
        )
        config = root / "config.toml"
        config.write_text(
            f"[scanner]\nsigma_rules_path = {json.dumps(str(rules))}\n"
            'sigma_match_mode = "all"\nyara_enabled = false\n'
            "[ioc]\nenabled = false\n[dedup]\nenabled = false\n"
            f"[logging]\ndirectory = {json.dumps(str(root / 'logs'))}\n"
            f"[alerts]\ndirectory = {json.dumps(str(root / 'logs'))}\n"
        )
        output = root / "alerts.ndjson"
        subprocess.run(
            [str(engine), "replay", str(payload), "--config", str(config), "--output", str(output)],
            check=True,
            timeout=60,
            capture_output=True,
        )
        return [json.loads(line) for line in output.read_text().splitlines()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", required=True, type=Path)
    parser.add_argument("--platform", choices=sorted(PROVIDER), help="only this platform")
    args = parser.parse_args()
    engine = args.engine.resolve()
    failures = []
    rules = cases = 0
    for artifact in sigma_rules_with_required_negatives():
        platform = logsource(artifact)["product"]
        if args.platform and platform != args.platform:
            continue
        negatives = (artifact.meta.get("rustinel") or {}).get("negatives") or []
        if not negatives:
            failures.append(f"{artifact.path.name}: no rustinel.negatives")
            continue
        alerts = replay(engine, artifact, build_events(artifact, negatives))
        title = artifact.meta["title"]
        fired = sorted(
            {negative_index(alert, negatives) for alert in alerts if alert["rule.name"] == title}
        )
        for index in fired:
            failures.append(
                f"{title}: benign example {index} alerted: {negatives[index - 1]['reason']}"
            )
        rules += 1
        cases += len(negatives)
    if failures:
        raise RuntimeError("\n".join(failures))
    print(f"Passed {cases} negative examples across {rules} Sigma rules.")


if __name__ == "__main__":
    main()
