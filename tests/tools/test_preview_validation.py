"""Validation tests for the preview register schema and production boundary (#50)."""

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import lib  # noqa: E402
import validate  # noqa: E402


def _register(*entries: dict) -> dict:
    return {"schema": "rustinel-rules/preview@1", "entries": list(entries)}


def _base_entry(**overrides) -> dict:
    entry = {
        "id": "00000000-0000-4000-8000-000000000001",
        "kind": "sigma",
        "path": "sigma/windows/example.yml",
        "state": "telemetry-blocked",
        "reason": "Waiting on engine telemetry.",
        "blocker": "https://github.com/Karib0u/rustinel/issues/999",
        "missing_fields": ["process_access.CallTrace"],
    }
    entry.update(overrides)
    return entry


class PreviewRegisterSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        validator = validate.load_schema_validator(lib.PREVIEW_SCHEMA_PATH)
        assert validator is not None
        cls._validate = staticmethod(validator)

    def validate_entries(self, *entries: dict) -> list[str]:
        rep = validate.Report()
        self._validate(_register(*entries), "preview/preview.yml", rep)
        return list(rep.errors)

    def test_valid_telemetry_blocked_with_missing_fields(self):
        self.assertEqual(self.validate_entries(_base_entry()), [])

    def test_valid_telemetry_blocked_with_required_collector(self):
        entry = _base_entry(required_collector="windows.etw_amsi")
        del entry["missing_fields"]
        self.assertEqual(self.validate_entries(entry), [])

    def test_telemetry_blocked_requires_blocker_url(self):
        missing = _base_entry()
        del missing["blocker"]
        self.assertTrue(self.validate_entries(missing))

        not_url = _base_entry(blocker="rustinel#999")
        self.assertTrue(self.validate_entries(not_url))

        http_url = _base_entry(blocker="http://github.com/Karib0u/rustinel/issues/999")
        self.assertTrue(self.validate_entries(http_url))

    def test_telemetry_blocked_requires_missing_fields_or_collector(self):
        missing_both = _base_entry()
        del missing_both["missing_fields"]
        self.assertTrue(self.validate_entries(missing_both))

        empty_fields = _base_entry(missing_fields=[])
        self.assertTrue(self.validate_entries(empty_fields))

    def test_rewrite_required_requires_valid_rewrite_size(self):
        missing_size = {
            "id": "00000000-0000-4000-8000-000000000002",
            "kind": "sigma",
            "path": "sigma/linux/rewrite.yml",
            "state": "rewrite-required",
            "reason": "Rule expects Sysmon fields that need rewriting.",
        }
        self.assertTrue(self.validate_entries(missing_size))
        self.assertTrue(self.validate_entries({**missing_size, "rewrite_size": "huge"}))
        for size in ("small", "medium", "large"):
            with self.subTest(size=size):
                self.assertEqual(self.validate_entries({**missing_size, "rewrite_size": size}), [])

    def test_production_pack_cannot_reference_preview_entry(self):
        packs = lib.packs_by_id()
        artifacts = lib.load_all_artifacts()
        preview_by_id = {
            "00000000-0000-4000-8000-000000000001": _base_entry(),
        }
        pack = dict(packs["windows-advanced"])
        rules = dict(pack["rules"])
        has = dict(rules["has"])
        has["sigma"] = [*has["sigma"], "00000000-0000-4000-8000-000000000001"]
        rules["has"] = has
        pack["rules"] = rules
        packs["windows-advanced"] = pack

        rep = validate.Report()
        validate.check_packs(list(packs.values()), artifacts, rep, preview_by_id)
        messages = "\n".join(rep.errors)
        self.assertIn("Production packs may not ship preview", messages)


if __name__ == "__main__":
    unittest.main()
