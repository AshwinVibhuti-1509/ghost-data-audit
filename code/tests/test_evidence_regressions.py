"""Focused correctness regressions: add to the existing code/tests/ folder."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("orchestrate_v3", ROOT / "main.py")
engine = importlib.util.module_from_spec(spec)
import sys
sys.modules[spec.name] = engine
spec.loader.exec_module(engine)


class EvidenceRegressionTests(unittest.TestCase):
    def test_sql_numeric_flags_are_boolean(self):
        self.assertEqual(engine.infer_state({"restore_allowed": "1"}, "BACKUP_ARCHIVE"), "ACTIVE")
        self.assertEqual(engine.infer_state({"restore_allowed": "0"}, "BACKUP_ARCHIVE"), "BLOCKED")
        self.assertEqual(engine.infer_state({"enabled": "1"}, "DATA_FLOW"), "ACTIVE")
        self.assertEqual(engine.infer_state({"enabled": "0"}, "DATA_FLOW"), "DISABLED")

    def test_tombstone_retains_internal_reference_but_redacts_identifiers(self):
        clean = {"subject_reference": "user_541", "name": None, "email": None,
                 "email_hash": None, "phone": None, "account_status": "DELETED"}
        exposed = dict(clean, name="Kofi Addo", email="kofi@example.com")
        self.assertEqual(engine.infer_state(clean, "ACCOUNT_TOMBSTONE"), "REDACTED")
        self.assertEqual(engine.infer_state(exposed, "ACCOUNT_TOMBSTONE"), "PRESENT")
        self.assertEqual(engine.action_for("ACCOUNT_TOMBSTONE", "PRESENT"), "REDACT_RECORD")

    def test_no_prefix_name_leakage(self):
        self.assertTrue(engine.linked('{"display_name": "Jonas Berg"}', {"jonas berg"}))
        self.assertFalse(engine.linked('{"display_name": "Jonas Berglund"}', {"jonas berg"}))
        self.assertFalse(engine.linked('{"email": "jonas.berglund@outlook.com"}',
                                       {"jonas.berg@outlook.com"}))

    def test_readback_joins_request_key_to_completed_result(self):
        lines = """2026-09-26T08:57:37Z level=DEBUG service=account_service trace_id=rb-009 event=profile_lookup_started resource_id=account_7566 lookup_key=l.fontaine46@yahoo.com
2026-09-26T08:57:37Z level=INFO service=account_service trace_id=rb-009 event=profile_lookup_completed resource_id=account_7566 rows=0 http_status=404
"""
        idx = engine.EvidenceIndex()
        idx.parse_lines(lines, "evidence_fixture", "2026-09-26T10:00:00Z", "readback.log")
        obs = idx.records["account_7566"]
        self.assertEqual(len(obs), 1)
        self.assertEqual(obs[0].state, "ABSENT")
        self.assertTrue(engine.linked(obs[0].payload, {"l.fontaine46@yahoo.com"}))
        self.assertFalse(engine.linked(obs[0].payload, {"unrelated@example.com"}))

    def test_sql_inventory_restore_1_active(self):
        with tempfile.TemporaryDirectory() as t:
            sqlfile = Path(t) / "snapshot.sql"
            sqlfile.write_text("CREATE TABLE backup_restore_entries(resource_id TEXT, customer_email TEXT, restore_allowed TEXT); "
                               "INSERT INTO backup_restore_entries VALUES ('backup_4978', 'k.appiah88@gmail.com','1');")
            idx = engine.EvidenceIndex()
            idx.parse_sql(sqlfile, "evidence_fixture", "2026-09-16T08:00:00Z")
            obs = idx.records["backup_4978"]
            self.assertEqual(len(obs), 1)
            self.assertEqual(obs[0].state, "ACTIVE")
            self.assertEqual(engine.action_for(obs[0].category, obs[0].state), "BLOCK_RESTORE")


if __name__ == "__main__":
    unittest.main()
