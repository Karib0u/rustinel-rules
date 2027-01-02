"""Shared helpers for rustinel-rules tooling.

Loads the canonical detection sources — Sigma rules, YARA rules and IOC sets —
plus the pack manifests, and resolves the cumulative (`extends`) membership of
each pack.

Each detection artifact (Sigma rule, YARA rule, IOC set) lives **once** under
`rules/` and carries a stable `id`. Packs reference those ids and never copy
content. A pack materializes (see ``build_packs.py``) into exactly the layout the
Rustinel engine loads:

    sigma/         recursive dir of Sigma .yml      -> scanner.sigma_rules_path
    yara/          recursive dir of YARA .yar       -> scanner.yara_rules_path
    ioc/hashes.txt  ips.txt  domains.txt  paths_regex.txt
                                                    -> [ioc].*_path

Non-production content lives under `preview/` with the same layout and is loaded
only on request (``load_preview_artifacts``). Because pack resolution indexes the
`rules/` tree alone, a preview or test-only artifact can never end up in a built
pack; ``validate.py`` turns an attempted reference into a hard error.

Requires PyYAML (see tools/requirements.txt).
"""

from __future__ import annotations

import json
import re
import tomllib
from functools import lru_cache
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = REPO_ROOT / "rules"
PREVIEW_DIR = REPO_ROOT / "preview"
PREVIEW_REGISTER_PATH = PREVIEW_DIR / "preview.yml"
PACKS_DIR = REPO_ROOT / "packs"
SCHEMA_DIR = REPO_ROOT / "schemas"
PACK_SCHEMA_PATH = SCHEMA_DIR / "pack.schema.json"
IOC_SCHEMA_PATH = SCHEMA_DIR / "ioc.schema.json"
PREVIEW_SCHEMA_PATH = SCHEMA_DIR / "preview.schema.json"
ATTACK_MAP_PATH = REPO_ROOT / "tools" / "attack_techniques.json"
DIST_DIR = REPO_ROOT / "dist"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
# Test-only content is flattened here, deliberately outside dist/ so no release
# artifact can carry it. tests/atomic/run_atomics.py overlays it onto the staged
# pack at run time.
FIXTURES_DIR = REPO_ROOT / "build" / "fixtures"

_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-]+)?$")


@lru_cache(maxsize=1)
def release_version() -> str:
    """The detection-content release version, from pyproject.toml.

    One source, read everywhere. Pack manifests, archive names, index.json and
    catalog.json all derive from this, so a build cannot emit two versions; the
    previous hard-coded defaults in the build and catalog scripts had drifted a
    full release behind the last published tag.
    """
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    version = str((data.get("project") or {}).get("version") or "").strip()
    if not _SEMVER_RE.match(version):
        raise SystemExit(
            f"[lib] pyproject.toml [project].version is {version!r}, "
            f"which is not a MAJOR.MINOR.PATCH version"
        )
    return version


PROMOTED_SIGMA_STATUSES = ("test", "stable")

# Canonical source globs, one per artifact kind.
SIGMA_GLOB = "sigma/**/*.yml"
YARA_GLOB = "yara/**/*.yar"
IOC_GLOB = "ioc/**/*.yml"
SURICATA_GLOB = "suricata/**/*.rules"

# IOC indicator types, in the order they are emitted. These map 1:1 onto the
# flat files the Rustinel `[ioc]` config consumes.
IOC_TYPES: tuple[str, ...] = ("hashes", "ips", "domains", "paths_regex")


class Artifact:
    """A single canonical detection source: a Sigma rule, YARA rule or IOC set.

    `kind` is one of "sigma" | "yara" | "ioc". `meta` holds the parsed document
    (Sigma/IOC) or extracted fields (YARA); `raw` is the original file text.
    """

    def __init__(self, artifact_id: str, kind: str, path: Path, meta: dict, raw: str):
        self.id = artifact_id
        self.kind = kind
        self.path = path
        self.meta = meta
        self.raw = raw

    @property
    def rel_path(self) -> str:
        return str(self.path.relative_to(REPO_ROOT))

    @property
    def indicators(self) -> dict[str, list[tuple[str, str | None]]]:
        """Normalized IOC indicators (empty for non-IOC artifacts)."""
        return parse_ioc_indicators(self.meta) if self.kind == "ioc" else {t: [] for t in IOC_TYPES}


# --------------------------------------------------------------------------- #
# Loaders
# --------------------------------------------------------------------------- #


def load_sigma_rules(root: Path | None = None) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for path in sorted((root or RULES_DIR).glob(SIGMA_GLOB)):
        raw = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw) or {}
        rule_id = str(doc.get("id", "")).strip()
        artifacts.append(Artifact(rule_id, "sigma", path, doc, raw))
    return artifacts


_YARA_RULE_RE = re.compile(r"\brule\s+([A-Za-z_][A-Za-z0-9_]*)")
_YARA_META_RE = re.compile(r"meta:\s*(.*?)\n\s*(?:strings|condition)\s*:", re.DOTALL)
_YARA_KV_RE = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:"([^"]*)"|(\S+))', re.MULTILINE)


def parse_yara_meta(raw: str) -> dict[str, str]:
    block = _YARA_META_RE.search(raw)
    return (
        {key: bare or quoted for key, quoted, bare in _YARA_KV_RE.findall(block[1])}
        if block
        else {}
    )


def load_yara_rules(root: Path | None = None) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for path in sorted((root or RULES_DIR).glob(YARA_GLOB)):
        raw = path.read_text(encoding="utf-8")
        name = _YARA_RULE_RE.search(raw)
        meta = parse_yara_meta(raw)
        if name:
            meta["rule_name"] = name.group(1)
        rule_id = (meta.get("id") or meta.get("rule_name", "")).strip()
        artifacts.append(Artifact(rule_id, "yara", path, meta, raw))
    return artifacts


def load_ioc_sets(root: Path | None = None) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for path in sorted((root or RULES_DIR).glob(IOC_GLOB)):
        raw = path.read_text(encoding="utf-8")
        doc = yaml.safe_load(raw) or {}
        set_id = str(doc.get("id", "")).strip()
        artifacts.append(Artifact(set_id, "ioc", path, doc, raw))
    return artifacts


_SURICATA_META_RE = re.compile(r"^#\s*@([a-z_]+)\s*:\s*(.+?)\s*$")
_SURICATA_MITRE_RE = re.compile(r"\bmitre_technique_id\s+(T\d{4}(?:_\d{3})?)", re.IGNORECASE)


def parse_suricata_meta(raw: str) -> dict:
    """Parse `# @key: value` header comments and inline MITRE metadata from a .rules file."""
    meta: dict = {}
    techniques: list[str] = []
    for line in raw.splitlines():
        stripped = line.strip()
        m = _SURICATA_META_RE.match(stripped)
        if m:
            key, val = m.group(1).lower(), m.group(2).strip()
            if key in ("attack", "references", "telemetry", "os"):
                items = [item.strip() for item in val.split(",") if item.strip()]
                meta.setdefault(key, []).extend(items)
            else:
                meta[key] = val
            continue
        if stripped and not stripped.startswith("#"):
            for tm in _SURICATA_MITRE_RE.finditer(stripped):
                tid = tm.group(1).upper().replace("_", ".")
                if tid not in techniques:
                    techniques.append(tid)
    if techniques:
        existing = [str(t).strip().upper() for t in (meta.get("attack") or [])]
        for tid in techniques:
            if tid not in existing:
                existing.append(tid)
        meta["attack"] = existing
    return meta


def load_suricata_rules(root: Path | None = None) -> list[Artifact]:
    artifacts: list[Artifact] = []
    for path in sorted((root or RULES_DIR).glob(SURICATA_GLOB)):
        raw = path.read_text(encoding="utf-8")
        meta = parse_suricata_meta(raw)
        rule_id = str(meta.get("id") or path.stem).strip()
        artifacts.append(Artifact(rule_id, "suricata", path, meta, raw))
    return artifacts


def load_all_artifacts(root: Path | None = None) -> list[Artifact]:
    """Every canonical artifact under `root` (default: the production rules/ tree).

    Pass PREVIEW_DIR to load non-production content. The two trees are never
    merged here: packs resolve against production artifacts only, which is what
    keeps preview and test-only content out of every built pack.
    """
    return (
        load_sigma_rules(root)
        + load_yara_rules(root)
        + load_ioc_sets(root)
        + load_suricata_rules(root)
    )


def load_preview_artifacts() -> list[Artifact]:
    return load_all_artifacts(PREVIEW_DIR) if PREVIEW_DIR.is_dir() else []


def load_preview_register() -> dict:
    """The preview/preview.yml register: why each non-production artifact is there."""
    if not PREVIEW_REGISTER_PATH.is_file():
        return {"schema": "rustinel-rules/preview@1", "entries": []}
    return yaml.safe_load(PREVIEW_REGISTER_PATH.read_text(encoding="utf-8")) or {}


def preview_entries_by_id() -> dict[str, dict]:
    return {
        str(entry.get("id")): entry
        for entry in (load_preview_register().get("entries") or [])
        if entry.get("id")
    }


def artifacts_by_id() -> dict[str, Artifact]:
    index: dict[str, Artifact] = {}
    for artifact in load_all_artifacts():
        if artifact.id:
            index[artifact.id] = artifact
    return index


# --------------------------------------------------------------------------- #
# IOC + ATT&CK helpers (shared by validate.py and build_packs.py)
# --------------------------------------------------------------------------- #


def parse_ioc_indicators(doc: dict) -> dict[str, list[tuple[str, str | None]]]:
    """Normalize an IOC set's `indicators` block into {type: [(value, comment)]}.

    Each entry may be a bare scalar (the value) or a mapping {value, comment}.
    Unknown indicator types are ignored here and flagged by validation.
    """
    result: dict[str, list[tuple[str, str | None]]] = {t: [] for t in IOC_TYPES}
    indicators = doc.get("indicators")
    if not isinstance(indicators, dict):
        return result
    for ioc_type, entries in indicators.items():
        if ioc_type not in IOC_TYPES or not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, dict):
                value = str(entry.get("value", "")).strip()
                comment = entry.get("comment")
                comment = str(comment).strip() if comment else None
            else:
                value = str(entry).strip()
                comment = None
            if value:
                result[ioc_type].append((value, comment))
    return result


ATTACK_TAG_PREFIX = "attack."
ATTACK_TECHNIQUE_RE = re.compile(r"T[0-9]{4}(?:\.[0-9]{3})?", re.IGNORECASE)
ATTACK_SOFTWARE_RE = re.compile(r"S[0-9]{4}", re.IGNORECASE)


@lru_cache(maxsize=1)
def load_attack_metadata() -> dict:
    return json.loads(ATTACK_MAP_PATH.read_text(encoding="utf-8"))


def sigma_attack_tags(meta: dict) -> set[str]:
    tags = meta.get("tags")
    if not isinstance(tags, list):
        return set()
    return {
        tag.lower().removeprefix(ATTACK_TAG_PREFIX)
        for tag in tags
        if isinstance(tag, str) and tag.lower().startswith(ATTACK_TAG_PREFIX)
    }


def artifact_attack_techniques(artifact: Artifact) -> set[str]:
    """Normalized technique IDs declared by the artifact."""
    if artifact.kind == "sigma":
        return {
            tag.upper()
            for tag in sigma_attack_tags(artifact.meta)
            if ATTACK_TECHNIQUE_RE.fullmatch(tag)
        }
    if artifact.kind == "yara":
        technique = artifact.meta.get("attack")
        return {technique.strip().upper()} if isinstance(technique, str) else set()
    attack = artifact.meta.get("attack")
    if not isinstance(attack, list):
        return set()
    return {t.strip().upper() for t in attack if isinstance(t, str)}


def artifact_attack_software(artifact: Artifact) -> set[str]:
    if artifact.kind == "sigma":
        return {
            tag.upper()
            for tag in sigma_attack_tags(artifact.meta)
            if ATTACK_SOFTWARE_RE.fullmatch(tag)
        }
    if artifact.kind == "yara":
        software = artifact.meta.get("software")
        return {software.strip().upper()} if isinstance(software, str) else set()
    return set()


def sigma_rustinel_metadata(meta: dict) -> dict:
    rustinel = meta.get("rustinel")
    return rustinel if isinstance(rustinel, dict) else {}


def artifact_behavioral_techniques(artifact: Artifact) -> set[str]:
    """ATT&CK coverage claims, excluding contextual technique IDs on YARA signatures."""
    return set() if artifact.kind == "yara" else artifact_attack_techniques(artifact)


# --------------------------------------------------------------------------- #
# Engine version requirements
# --------------------------------------------------------------------------- #

# The oldest engine any pack claims to support. Platform baselines raise this
# when the platform itself landed later; individual capabilities may raise it
# again below.
BASELINE_ENGINE = "1.0.2"

PLATFORM_BASELINE_ENGINES: dict[str, tuple[str, str]] = {
    "windows": (BASELINE_ENGINE, "Windows support is present at the v1.0.2 baseline"),
    "linux": (BASELINE_ENGINE, "Linux support is present at the v1.0.2 baseline"),
    "macos": (
        "1.1.0",
        "macOS process, file, network and DNS collection was introduced in v1.1.0",
    ),
}

# Sigma correlation rules (event_count, value_count, temporal, ...) arrived in
# v1.5.0, whatever their referenced rules select on.
CORRELATION_MIN_ENGINE = ("1.5.0", "Sigma correlation rules need v1.5.0")

# Channels that arrived in one release. A rule on them needs that release even
# when it selects only on EventID, which has no field-contract row.
CHANNEL_MIN_ENGINES: dict[tuple[str, str], tuple[str, str]] = {
    ("windows", "windefend"): ("1.9.0", "the Defender Operational channel arrived in v1.9.0"),
    ("windows", "application"): ("1.9.0", "the Application channel arrived in v1.9.0"),
    ("windows", "ps_classic_start"): (
        "1.9.0",
        "classic PowerShell engine-start events arrived in v1.9.0",
    ),
    ("windows", "driver_load"): ("1.11.0", "the driver_load channel arrived in v1.11.0"),
    ("windows", "antivirus"): ("1.11.0", "antivirus routing arrived in v1.11.0"),
    ("linux", "auditd"): ("1.11.0", "the auditd field view arrived in v1.11.0"),
    ("windows", "process_access"): ("1.12.0", "the process_access channel arrived in v1.12.0"),
    ("windows", "create_remote_thread"): (
        "1.12.0",
        "the create_remote_thread channel arrived in v1.12.0",
    ),
    ("linux", "auth_log"): ("1.12.0", "the auth_log channel arrived in v1.12.0"),
    ("", "tls_handshake"): ("1.15.0", "TLS handshake inspection arrived in v1.15.0"),
    ("", "ssh_handshake"): ("1.15.0", "SSH handshake inspection arrived in v1.15.0"),
    ("linux", "tls_handshake"): ("1.15.0", "Linux TLS handshake inspection arrived in v1.15.0"),
    ("linux", "ssh_handshake"): ("1.15.0", "Linux SSH handshake inspection arrived in v1.15.0"),
    ("windows", "tls_handshake"): ("1.15.0", "Windows TLS handshake inspection arrived in v1.15.0"),
    ("windows", "ssh_handshake"): ("1.15.0", "Windows SSH handshake inspection arrived in v1.15.0"),
    ("macos", "tls_handshake"): ("1.15.0", "macOS TLS handshake inspection arrived in v1.15.0"),
    ("macos", "ssh_handshake"): ("1.15.0", "macOS SSH handshake inspection arrived in v1.15.0"),
}

# `since` describes field availability. The contract's Channel rows can date
# back to the start of Security collection even for IDs added in v1.11.0.
SECURITY_EVENTS_ADDED_IN_1_11 = {
    "4661",
    "4662",
    "4672",
    "4673",
    "4740",
    "4742",
    "4768",
    "4769",
    "4799",
    "5137",
    "5140",
    "5141",
    "5379",
}

# Field -> first release that populates it comes from the vendored engine
# field contract (`since`, schema 2 and later); see engine_contract.py. Platform
# baselines above stay here because the contract does not express when a
# platform itself landed.

# Sub-categories that share a parent's field contract.
_CATEGORY_PARENTS = {
    "file_create": "file_event",
    "file_delete": "file_event",
    "file_rename": "file_event",
    "file_change": "file_event",
    "registry_add": "registry_event",
    "registry_set": "registry_event",
    "registry_delete": "registry_event",
    "dns": "dns_query",
}

# Log sources that name a Windows event-log service instead of a category. The
# engine routes `product: windows, service: security` (no category) to the
# Security channel, which the field contract files under category "security".
# Since v1.9.0 it routes `service: windefend` (Defender Operational) and
# `service: application` the same way, and `service: powershell-classic` with
# no category to the classic engine-start events (`ps_classic_start`).
# `wmi` (Operational 5857-5861) shares the contract rows of `wmi_event`.
# Since v1.12.0, `product: linux` with `service: auth`, `sshd` or `sudo` routes to
# the journald authentication records filed under contract category `auth_log`.
_SERVICE_CATEGORIES = {
    ("windows", "security"): "security",
    ("windows", "windefend"): "windefend",
    ("windows", "application"): "application",
    ("windows", "wmi"): "wmi_event",
    ("windows", "powershell-classic"): "ps_classic_start",
    ("linux", "auditd"): "auditd",
    ("linux", "auth"): "auth_log",
    ("linux", "sshd"): "auth_log",
    ("linux", "sudo"): "auth_log",
}


def is_correlation(meta) -> bool:
    """True for a Sigma correlation document (a `correlation:` block instead of
    `logsource` and `detection`)."""
    return isinstance(meta, dict) and isinstance(meta.get("correlation"), dict)


def correlation_rule_ids(meta) -> list[str]:
    """The rule references of a correlation document, in order."""
    rules = (meta.get("correlation") or {}).get("rules") if is_correlation(meta) else None
    return [str(r).strip() for r in rules] if isinstance(rules, list) else []


def logsource_category(logsource: dict) -> str:
    """The category a Sigma log source routes to: its own `category`, or the one
    a service-only log source implies. Empty when neither applies."""
    category = str(logsource.get("category") or "").strip().lower()
    if category:
        return category
    product = str(logsource.get("product") or "").strip().lower()
    service = str(logsource.get("service") or "").strip().lower()
    return _SERVICE_CATEGORIES.get((product, service), "")


def contract_category(logsource: dict) -> str:
    """The field-contract category for a log source, with sub-categories
    (file_create, registry_set, dns, ...) folded into the parent they share."""
    category = logsource_category(logsource)
    return _CATEGORY_PARENTS.get(category, category)


def contract_key(logsource: dict) -> tuple[str, str]:
    """Resolve the platform and category used in the contract indexes."""
    product = str(logsource.get("product") or "").strip().lower()
    category = contract_category(logsource)
    if not product and category == "antivirus":
        product = "windows"  # Product-less Sigma rules route to Defender detections.
    return product, category


def parse_version(version: str) -> tuple[int, ...]:
    """'1.4.10' -> (1, 4, 10). Used only to order the versions in this repo."""
    parts = []
    for chunk in str(version).strip().lstrip("v").split("."):
        digits = "".join(c for c in chunk if c.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def max_version(*versions: str) -> str:
    return max(versions, key=parse_version)


def constraint_floor(constraint: str) -> str | None:
    """The version in a '>=X.Y.Z' constraint, or None if it isn't that shape."""
    text = str(constraint or "").strip()
    if not text.startswith(">="):
        return None
    return text[2:].strip().lstrip("v") or None


def platform_baseline_engine(platform: str) -> tuple[str, str | None]:
    """Return the first engine release supporting a platform and the reason."""
    requirement = PLATFORM_BASELINE_ENGINES.get(str(platform or "").lower())
    if requirement is None:
        return BASELINE_ENGINE, None
    return requirement


def detection_fields(detection: dict) -> set[str]:
    """Every field name a Sigma rule's selections reference, modifiers stripped."""
    fields: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                fields.add(str(key).split("|", 1)[0])
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for name, selection in (detection or {}).items():
        if name in ("condition", "timeframe"):
            continue
        walk(selection)
    return fields


def selected_event_ids(detection: dict) -> set[str]:
    """Literal EventID selections, excluding expressions with modifiers."""
    ids: set[str] = set()

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "EventID":
                    for item in value if isinstance(value, list) else [value]:
                        if isinstance(item, (int, str)) and not isinstance(item, bool):
                            ids.add(str(item).strip())
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    for name, selection in detection.items():
        if name not in ("condition", "timeframe"):
            walk(selection)
    return ids


@lru_cache(maxsize=1)
def _vendored_field_since() -> dict:
    import engine_contract  # engine_contract imports this module

    return engine_contract.load_field_since()


def artifact_min_engine(
    artifact: Artifact, field_since: dict | None = None
) -> tuple[str, list[str]]:
    """The oldest engine that can run this artifact, plus why it is not the baseline.

    Each selected field raises the floor to the first release the engine field
    contract says populates it (`field_since`, defaulting to the vendored
    contract). A rule may also state `rustinel.min_engine` directly, for a
    requirement the contract cannot see (a correlation rule needs v1.5.0
    whatever its fields are). The declared value only ever raises the result.
    IOC sets may declare min_engine when their intended telemetry arrived
    after the IOC format itself.
    """
    if field_since is None:
        field_since = _vendored_field_since()
    minimum = BASELINE_ENGINE
    reasons: list[str] = []

    # A correlation's own floor; its referenced rules are pack members, so the
    # pack floor already covers whatever they select on.
    if artifact.kind == "sigma" and is_correlation(artifact.meta):
        minimum, reason = CORRELATION_MIN_ENGINE
        reasons.append(reason)

    if artifact.kind == "sigma" and isinstance(artifact.meta, dict):
        logsource = artifact.meta.get("logsource") or {}
        product, category = contract_key(logsource)
        platform_minimum, platform_reason = platform_baseline_engine(product)
        if parse_version(platform_minimum) > parse_version(minimum):
            minimum = platform_minimum
            if platform_reason:
                reasons.append(platform_reason)
        channel_minimum = CHANNEL_MIN_ENGINES.get((product, category))
        if channel_minimum and parse_version(channel_minimum[0]) > parse_version(minimum):
            minimum = channel_minimum[0]
            reasons.append(channel_minimum[1])
        detection = artifact.meta.get("detection") or {}
        if (product, category) == ("windows", "security"):
            new_ids = selected_event_ids(detection) & SECURITY_EVENTS_ADDED_IN_1_11
            if new_ids:
                minimum = max_version(minimum, "1.11.0")
                reasons.append(f"Security EventID {', '.join(sorted(new_ids))}: added in v1.11.0")

        available = field_since.get((product, category), {})
        for field in sorted(detection_fields(detection)):
            version = available.get(field)
            # Fields present from the platform baseline do not explain anything.
            if version is None or parse_version(version) <= parse_version(platform_minimum):
                continue
            if parse_version(version) > parse_version(minimum):
                minimum = version
            reasons.append(f"{field}: populated from v{version} (engine field contract)")

        declared = str(sigma_rustinel_metadata(artifact.meta).get("min_engine") or "").strip()
        if declared:
            if parse_version(declared) > parse_version(minimum):
                minimum = declared
            reasons.append(f"declared rustinel.min_engine: {declared}")
    elif artifact.kind == "ioc" and isinstance(artifact.meta, dict):
        declared = artifact.meta.get("min_engine")
        if isinstance(declared, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", declared):
            minimum = max_version(minimum, declared)
            reasons.append(f"declared IOC min_engine: {declared}")
    elif artifact.kind == "suricata" and isinstance(artifact.meta, dict):
        minimum = max_version(minimum, "1.15.0")
        reasons.append("Suricata-lite detection engine arrived in v1.15.0")
        declared = artifact.meta.get("min_engine")
        if isinstance(declared, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", declared):
            minimum = max_version(minimum, declared)
            reasons.append(f"declared Suricata min_engine: {declared}")

    return minimum, reasons


def pack_min_engine(
    resolved_ids, artifact_index, platform: str | None = None, field_since: dict | None = None
) -> tuple[str, dict[str, list[str]]]:
    """A pack's floor: the newest engine any of its members needs."""
    minimum, _ = platform_baseline_engine(platform or "")
    drivers: dict[str, list[str]] = {}
    for artifact_id in resolved_ids:
        artifact = artifact_index.get(artifact_id)
        if artifact is None:
            continue
        rule_min, reasons = artifact_min_engine(artifact, field_since)
        if parse_version(rule_min) > parse_version(minimum):
            minimum = rule_min
        if reasons:
            drivers[artifact_id] = reasons
    return minimum, drivers


def advanced_sigma_rules(packs: list[dict], artifacts: list[Artifact]) -> list[Artifact]:
    """Sigma rules that ship in an Advanced pack and are not already Essential."""
    by_id = {p["id"]: p for p in packs if "id" in p}
    index = {a.id: a for a in artifacts if a.id}
    essential: set[str] = set()
    for pack in packs:
        if pack.get("level") == "essential":
            essential |= set(resolve_pack_rules(pack, by_id))
    found: dict[str, Artifact] = {}
    for pack in packs:
        if pack.get("level") != "advanced":
            continue
        for rule_id in resolve_pack_rules(pack, by_id):
            artifact = index.get(rule_id)
            if artifact is not None and artifact.kind == "sigma" and rule_id not in essential:
                found[rule_id] = artifact
    return sorted(found.values(), key=lambda a: a.rel_path)


def active_response_eligible(pack: dict) -> bool:
    """Whether alerts from a pack may drive automated active response.

    Hunting packs are analyst-driven and never eligible; the manifest states it
    explicitly (validation enforces that), and other levels default to eligible.
    """
    declared = pack.get("active_response_eligible")
    if isinstance(declared, bool):
        return declared
    return pack.get("level") != "hunting"


def artifact_test_status(artifact: Artifact) -> str | None:
    """Declared test evidence of a rule. IOC sets without a declaration are omitted."""
    if artifact.kind == "sigma":
        value = sigma_rustinel_metadata(artifact.meta).get("test_status")
    else:
        value = artifact.meta.get("test_status")
        if artifact.kind == "ioc" and value is None:
            return None
    return str(value or "none").strip().lower()


def derive_pack_summary(resolved_ids, artifact_index) -> dict:
    """What a pack's manifest should declare, computed from its members:
    the union of their ATT&CK techniques and the roll-up of their test status
    (one shared value, otherwise `mixed`)."""
    techniques: set[str] = set()
    statuses: set[str] = set()
    for artifact_id in resolved_ids:
        artifact = artifact_index.get(artifact_id)
        if artifact is None or artifact.meta.get("status") == "deprecated":
            continue
        techniques |= artifact_behavioral_techniques(artifact)
        status = artifact_test_status(artifact)
        if status is not None:
            statuses.add(status)
    if not statuses:
        test_status = "none"
    elif len(statuses) == 1:
        test_status = next(iter(statuses))
    else:
        test_status = "mixed"
    return {"attack_coverage": sorted(techniques), "test_status": test_status}


# --------------------------------------------------------------------------- #
# Packs
# --------------------------------------------------------------------------- #


def load_packs() -> list[dict]:
    packs: list[dict] = []
    for path in sorted(PACKS_DIR.glob("**/pack.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        doc["__path__"] = path
        packs.append(doc)
    return packs


def packs_by_id() -> dict[str, dict]:
    return {p["id"]: p for p in load_packs() if "id" in p}


def _get_rule_ids_from_dict(sub_dict: dict | list | None) -> list[str]:
    if not sub_dict:
        return []
    if isinstance(sub_dict, list):
        return [str(item) for item in sub_dict]
    ids = []
    for category in ("sigma", "yara", "ioc", "suricata"):
        for item in sub_dict.get(category) or []:
            ids.append(str(item))
    return ids


def get_pack_subfolder_rules(pack: dict) -> dict[str, list[str]]:
    """Scan the pack's directories and return a dict of {category: [rule_ids]}."""
    result = {"sigma": [], "yara": [], "ioc": [], "suricata": []}
    pack_path_str = pack.get("__path__")
    if not pack_path_str:
        return result
    pack_dir = Path(pack_path_str).parent

    # Build a map of filename to artifact ID from canonical rules
    filename_to_id = {}
    for art in load_all_artifacts():
        if art.id:
            filename_to_id[(art.kind, art.path.name)] = art.id

    # 1. Sigma
    sigma_dir = pack_dir / "sigma"
    if sigma_dir.is_dir():
        for file in sorted(sigma_dir.glob("*")):
            if file.is_file() and file.suffix in (".yml", ".yaml"):
                if ("sigma", file.name) in filename_to_id:
                    result["sigma"].append(filename_to_id[("sigma", file.name)])
                else:
                    try:
                        doc = yaml.safe_load(file.read_text(encoding="utf-8")) or {}
                        rule_id = str(doc.get("id", "")).strip()
                        if rule_id:
                            result["sigma"].append(rule_id)
                    except Exception:
                        pass

    # 2. Yara
    yara_dir = pack_dir / "yara"
    if yara_dir.is_dir():
        for file in sorted(yara_dir.glob("*")):
            if file.is_file() and file.suffix in (".yar", ".yara"):
                if ("yara", file.name) in filename_to_id:
                    result["yara"].append(filename_to_id[("yara", file.name)])
                else:
                    try:
                        raw = file.read_text(encoding="utf-8")
                        meta_id = parse_yara_meta(raw).get("id")
                        name = _YARA_RULE_RE.search(raw)
                        rule_id = (meta_id if meta_id else name.group(1) if name else "").strip()
                        if rule_id:
                            result["yara"].append(rule_id)
                    except Exception:
                        pass

    # 3. IOC
    ioc_dir = pack_dir / "ioc"
    if ioc_dir.is_dir():
        ioc_rule_ids = set()
        for file in ioc_dir.glob("*.txt"):
            try:
                content = file.read_text(encoding="utf-8")
                for match in re.finditer(r"\brule=([a-zA-Z0-9_-]+)", content):
                    ioc_rule_ids.add(match.group(1))
            except Exception:
                pass
        result["ioc"] = sorted(list(ioc_rule_ids))

    return result


def resolve_pack_rules(pack: dict, by_id: dict[str, dict]) -> list[str]:
    """Return the ordered, de-duplicated artifact ids for a pack, including all
    transitively extended packs. Lower-level packs come first.

    Applies the dictionary-based 'includes' and 'excludes' filtering.
    Authoritative rules are loaded from the pack's rules subfolder if present,
    otherwise falling back to 'has' under rules in the pack manifest.

    Raises ValueError on a missing extends target or an extends cycle.
    """

    def visit(pack_id: str, stack: list[str]) -> list[str]:
        if pack_id in stack:
            raise ValueError(f"extends cycle: {' -> '.join(stack + [pack_id])}")
        if pack_id not in by_id:
            raise ValueError(f"unknown pack in extends: {pack_id}")
        node = by_id[pack_id]

        # 1. Resolve parent rules recursively
        extended_rules = []
        extended_seen = set()
        for parent in node.get("extends", []) or []:
            parent_resolved = visit(parent, stack + [pack_id])
            for r in parent_resolved:
                if r not in extended_seen:
                    extended_seen.add(r)
                    extended_rules.append(r)

        # 2. Extract rules dictionary from manifest
        rules_dict = node.get("rules") or {}

        # If rules is a list (old format), treat it as 'has' list of rules
        if isinstance(rules_dict, list):
            has_dict_list = rules_dict
            includes_list = []
            excludes_list = []
        else:
            has_dict_list = _get_rule_ids_from_dict(rules_dict.get("has"))
            includes_list = _get_rule_ids_from_dict(rules_dict.get("includes"))
            excludes_list = _get_rule_ids_from_dict(rules_dict.get("excludes"))

        # 3. Filter extended rules using 'includes' and 'excludes'
        # If 'includes' key is specified (or rules is list, where we don't have includes),
        # filter extended rules to only those in the include list.
        if not isinstance(rules_dict, list) and "includes" in rules_dict:
            include_ids = set(includes_list)
            filtered_extended = [r for r in extended_rules if r in include_ids]
        else:
            filtered_extended = list(extended_rules)

        # If 'excludes' key is specified (or in rules), filter them out.
        exclude_ids = set(excludes_list)
        filtered_extended = [r for r in filtered_extended if r not in exclude_ids]

        # 4. Get 'has' rules.
        # Check subfolders (authoritative) first if any rules are there,
        # otherwise use manifest's 'has'.
        subfolder_rules = get_pack_subfolder_rules(node)
        sub_rule_ids = _get_rule_ids_from_dict(subfolder_rules)
        if sub_rule_ids:
            has_rules = sub_rule_ids
        else:
            has_rules = has_dict_list

        has_rules = [r for r in has_rules if r not in exclude_ids]

        # Combine everything
        combined = filtered_extended + has_rules

        # De-duplicate preserving order
        resolved = []
        seen = set()
        for r in combined:
            if r not in seen:
                seen.add(r)
                resolved.append(r)
        return resolved

    return visit(pack["id"], [])
