"""Version-4 regressions based on behaviors, not gold case labels."""
import sys
from pathlib import Path
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main

class ReconstructionTests(unittest.TestCase):
    def test_split_contact_trace_links_identity_and_state(self):
        lines = ("2026-09-17T22:00:04Z level=DEBUG service=support_replica trace_id=t123 event=contact_query_started lookup_key=old@example.com\n"
                 "2026-09-17T22:00:05Z level=INFO service=support_replica trace_id=t123 event=contact_query_completed resource_id=support_778 rows=1\n")
        idx = main.EvidenceIndex()
        idx.parse_lines(lines, "evidence_unit", "2026-09-17T22:01:00Z", "support_replica.log")
        self.assertEqual(idx.records['support_778'][0].state,'PRESENT')
        self.assertEqual(idx.records['support_778'][0].category,'SECONDARY_IDENTIFIER')
        self.assertTrue(main.linked(idx.records['support_778'][0].payload, {'old@example.com'}))
        from unittest.mock import patch
        with patch.dict(main.RULE_ACTIONS, {'SECONDARY_IDENTIFIER':'DELETE'}):
            self.assertEqual(main.action_for('SECONDARY_IDENTIFIER','PRESENT'),'DELETE_RECORD')

    def test_direct_identifier_scan_is_exposure(self):
        idx=main.EvidenceIndex()
        idx.parse_lines('2026-09-15T11:51:08Z level=WARN service=support_platform resource_id=support_9553 event=message_pii_scan matched_value="someone@example.com" detector=direct_identifier',
                        'evidence_unit', '2026-09-15T12:00:00Z','service.log')
        self.assertEqual(idx.records['support_9553'][0].state,'PRESENT')
        self.assertTrue(main.linked(idx.records['support_9553'][0].payload,{'someone@example.com'}))

    def test_name_match_does_not_match_prefix(self):
        self.assertFalse(main.linked('{"name":"Marta Hills"}',{'Marta Hill'}))

if __name__=='__main__':unittest.main()
