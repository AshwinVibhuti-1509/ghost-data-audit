"""Regression tests for markdown-style handover evidence records."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from main import EvidenceIndex


class HandoverParsingTests(unittest.TestCase):
    def test_bulleted_handover_exposes_search_and_active_sync(self):
        text = "\n".join([
            "CUSTOMER PLATFORM - SHIFT HANDOVER",
            "- 2026-10-01T12:00:00Z | search_service | search_052 | SEARCH_INDEX_ENTRY | FOUND | novak.tomasz@icloud.com",
            "- 2026-10-01T12:00:00Z | integration_service | data_flow_9522 | DATA_FLOW | ACTIVE | novak.tomasz@icloud.com",
            "- 2026-10-01T12:00:00Z | account_service | account_4248 | USER_PROFILE | NOT_FOUND | novak.tomasz@icloud.com",
        ])
        idx = EvidenceIndex()
        idx.parse_lines(text, "evidence_03", "2026-10-01T12:00:00Z", "handover.txt")
        self.assertEqual(idx.records["search_052"][0].state, "PRESENT")
        self.assertEqual(idx.records["data_flow_9522"][0].state, "ACTIVE")
        self.assertEqual(idx.records["account_4248"][0].state, "ABSENT")
        self.assertEqual(idx.records["search_052"][0].evidence_id, "evidence_03")

    def test_absent_record_is_not_a_remediation_finding(self):
        idx = EvidenceIndex()
        idx.parse_lines(
            "- 2026-10-01T12:00:00Z | account_service | account_9335 | USER_PROFILE | NOT_FOUND | noor-khalil@proton.me",
            "evidence_03", "2026-10-01T12:00:00Z", "handover.txt")
        self.assertEqual(idx.records["account_9335"][0].state, "ABSENT")


if __name__ == "__main__":
    unittest.main()
