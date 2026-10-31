"""Three participant-written synthetic tests: no canonical labels used for prediction."""
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import Observation, build_steps, intent_is_deletion, infer_state, category_for


class TestDeletionEngine(unittest.TestCase):
    def obs(self, rid, cat, state, system="search_service"):
        return Observation(rid, system, cat, state, "2026-09-01T00:00:00Z", "evidence_42", "some grounded identifier", "custom fixture")

    def test_non_deletion_request(self):
        self.assertFalse(intent_is_deletion("Please unsubscribe me from promotional emails; keep my account."))
        self.assertFalse(intent_is_deletion("Can you fix my phone number without deleting my account?"))
        self.assertTrue(intent_is_deletion("Please permanently delete my account and records."))

    def test_search_record_requires_three_phases(self):
        status, steps = build_steps([self.obs("search_100", "SEARCH_INDEX_ENTRY", "PRESENT")])
        self.assertEqual(status, "INCOMPLETE")
        self.assertEqual([s["operation"] for s in steps], ["REPORT_REMAINING_RECORD", "DELETE_RECORD", "VERIFY_RECORD_ABSENT"])
        self.assertEqual([s["evidence_id"] for s in steps], ["evidence_42", "", ""])

    def test_sync_must_be_disabled(self):
        status, steps = build_steps([self.obs("data_flow_100", "DATA_FLOW", "ACTIVE", "integration_service")])
        self.assertEqual(status, "INCOMPLETE")
        self.assertEqual([s["operation"] for s in steps], ["REPORT_ACTIVE_DATA_FLOW", "DISABLE_DATA_FLOW", "VERIFY_DATA_FLOW_DISABLED"])

    def test_account_active_snapshot_is_present(self):
        self.assertEqual(infer_state({"account_status":"ACTIVE", "email":"demo@example.com"}, "USER_PROFILE"), "PRESENT")

    def test_retained_security_record_is_not_deleted(self):
        status, steps = build_steps([self.obs("audit_record_19", "SECURITY_AUDIT_LOG", "PRESENT", "security_service")])
        self.assertEqual(status, "COMPLETE")
        self.assertEqual([s["operation"] for s in steps], ["VERIFY_RECORD_PRESENT"])


if __name__ == "__main__": unittest.main()
