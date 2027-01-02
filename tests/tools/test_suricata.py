"""Unit tests for Suricata artifact loading, validation, and pack building."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

import lib
import validate


class SuricataArtifactTests(unittest.TestCase):
    def test_parse_suricata_meta_extracts_header_and_inline_mitre(self) -> None:
        raw = (
            "# @id: suricata-demo\n"
            "# @title: Demo Suricata Rule\n"
            "# @description: Detects demo traffic.\n"
            "# @references: https://attack.mitre.org/techniques/T1071/001/\n"
            "# @attack: T1572\n"
            'alert tls any any -> any any (msg:"Demo"; tls.sni; content:"evil.test"; '
            "metadata:mitre_technique_id T1071_001; sid:999001; rev:1;)\n"
        )
        meta = lib.parse_suricata_meta(raw)
        self.assertEqual(meta["id"], "suricata-demo")
        self.assertEqual(meta["title"], "Demo Suricata Rule")
        self.assertIn("T1572", meta["attack"])
        self.assertIn("T1071.001", meta["attack"])

    def test_check_suricata_rule_rejects_duplicate_sid_and_unsupported_proto(self) -> None:
        path = lib.RULES_DIR / "suricata" / "common" / "dup.rules"
        raw = (
            "# @id: suricata-dup\n"
            "# @title: Duplicate SID Test\n"
            "# @description: Tests duplicate SID rejection.\n"
            "# @references: https://example.com/ref\n"
            'alert tls any any -> any any (msg:"One"; tls.sni; content:"a"; '
            "sid:999100; rev:1;)\n"
            'alert smb any any -> any any (msg:"Bad"; content:"b"; sid:999100; rev:1;)\n'
        )
        art = lib.Artifact("suricata-dup", "suricata", path, lib.parse_suricata_meta(raw), raw)
        rep = validate.Report()
        validate.check_suricata_rule(art, rep, {})
        self.assertFalse(rep.ok())
        joined = "\n".join(rep.errors)
        self.assertIn("protocol 'smb' is not supported", joined)
        self.assertIn("duplicate Suricata sid 999100", joined)

    def test_suricata_artifact_requires_engine_1_15_0(self) -> None:
        art = lib.Artifact(
            "suricata-floor",
            "suricata",
            lib.RULES_DIR / "suricata" / "common" / "floor.rules",
            {"id": "suricata-floor"},
            "",
        )
        minimum, reasons = lib.artifact_min_engine(art)
        self.assertEqual(minimum, "1.15.0")
        self.assertTrue(any("Suricata-lite" in r for r in reasons))


if __name__ == "__main__":
    unittest.main()
