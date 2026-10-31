"""Regression checks for evaluation and temporal identity leakage."""
import csv
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main
import evaluate
import validate

def write_csv(path, fields, rows):
    with path.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

class GuardTests(unittest.TestCase):
    def test_future_identity_change_cannot_attribute_user(self):
        data = {'user_identities.csv': [{'user_id':'user_8', 'email':'new@example.com', 'updated_at':'2026-03-01T00:00:00Z'}],
                'user_audit_log.csv': [{'user_id':'user_8','field_name':'email','old_value':'old@example.com','new_value':'new@example.com','event_time':'2026-03-01T00:00:00Z'}]}
        with patch.object(main, 'read_csv', side_effect=lambda n:data[n]):
            idx = main.IdentityIndex()
        self.assertEqual(idx.resolve('old@example.com',main.timestamp('2026-02-01T00:00:00Z')), ('', {'old@example.com'}))
        self.assertEqual(idx.resolve('old@example.com',main.timestamp('2026-04-01T00:00:00Z'))[0], 'user_8')

    def test_missing_predictions_count_as_failures(self):
        with tempfile.TemporaryDirectory() as d:
            a, b = Path(d)/'gold.csv', Path(d)/'pred.csv'
            fields=['case_id','deletion_status','steps_json']
            rows=[dict(case_id=c,deletion_status='NOT_APPLICABLE',steps_json='[]') for c in ['case_a','case_b']]
            write_csv(a,fields,rows);write_csv(b,fields,rows[:1])
            m=evaluate.metrics(a,b)
        self.assertEqual(m['status_accuracy'],0.5)
        self.assertEqual(m['sequence_exact_accuracy'],0.5)
        self.assertIn('case_b',m['failed_case_ids'])

    def test_empty_complete_fails_validation(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            write_csv(root/'deletion_requests.csv',['case_id','audit_at'],[{'case_id':'case_x','audit_at':'2026-01-01T00:00:00Z'}])
            for name,fields in [('evidence_files.csv',['file_id','captured_at']),('system_activity.csv',['activity_id','event_time']),('user_audit_log.csv',['audit_id','event_time'])]:
                write_csv(root/name,fields,[])
            write_csv(root/'out.csv',['case_id','deletion_status','steps_json'],[dict(case_id='case_x',deletion_status='COMPLETE',steps_json='[]')])
            with patch.object(validate,'DATA',root):
                self.assertFalse(validate.validate(root/'out.csv'))
