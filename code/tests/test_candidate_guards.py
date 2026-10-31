"""Synthetic contract, coverage and ingestion regressions; no sample labels."""
import contextlib
import csv
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main
import validate

T = '2026-02-02T12:00:00Z'

class CandidateGuards(unittest.TestCase):
    def observation(self, rid, cat, state):
        return main.Observation(rid, main.system_for(rid), cat, state, T, 'ev_test', '{}', 'fixture')

    def test_unknown_backup_cannot_hide_behind_compliant_account(self):
        status, steps = main.build_steps([
            self.observation('backup_9', 'BACKUP_ARCHIVE', 'PRESENT'),
            self.observation('account_9', 'USER_PROFILE', 'ABSENT')])
        self.assertEqual(status, 'INCOMPLETE')
        self.assertEqual([s['operation'] for s in steps], ['VERIFY_RECORD_ABSENT'])
        self.assertEqual(steps[0]['evidence_id'], '')

    def test_missing_retained_record_is_not_complete(self):
        status, steps = main.build_steps([
            self.observation('audit_record_9', 'SECURITY_AUDIT_LOG', 'ABSENT'),
            self.observation('account_9', 'USER_PROFILE', 'ABSENT')])
        self.assertEqual(status, 'INCOMPLETE')
        self.assertFalse(any(s['resource_id']=='audit_record_9' for s in steps))

    def test_operation_completion_with_owner_is_not_readback(self):
        idx = main.EvidenceIndex()
        idx.parse_lines(T+' service=account_service resource_id=account_9 event=delete_record_completed result=SUCCESS email=owner@example.com', 'ev_test', T, 'fixture.log')
        self.assertFalse(idx.records)
        self.assertEqual(main.infer_state({'result':'SUCCESS'},'USER_PROFILE'), '')

    def test_sql_scope_time_beats_manifest_and_row_update(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'snapshot.sql'
            p.write_text("CREATE TABLE snapshot_scope(origin_system TEXT,captured_at TEXT);"
                         "INSERT INTO snapshot_scope VALUES('account_service','2026-02-01T12:00:00Z');"
                         "CREATE TABLE profiles(resource_id TEXT,email TEXT,updated_at TEXT);"
                         "INSERT INTO profiles VALUES('account_9','owner@example.com','2025-01-01T00:00:00Z');")
            idx=main.EvidenceIndex();idx.parse_sql(p,'ev_test',T)
        self.assertEqual(idx.records['account_9'][0].seen_at, '2026-02-01T12:00:00Z')

    def test_sql_missing_row_does_not_create_absence(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'snapshot.sql'
            p.write_text('CREATE TABLE profiles(resource_id TEXT,email TEXT);')
            idx=main.EvidenceIndex();idx.parse_sql(p,'ev_test',T)
        self.assertFalse(idx.records)

    def test_missing_evidence_aborts_ingestion(self):
        rows={'system_activity.csv':[], 'evidence_files.csv':[{'file_id':'ev_test','file_path':'absent.json','captured_at':T}]}
        with tempfile.TemporaryDirectory() as d, patch.object(main,'DATA',Path(d)), patch.object(main,'read_csv',side_effect=lambda n:rows[n]):
            with self.assertRaisesRegex(RuntimeError,'ingestion incomplete'):
                main.EvidenceIndex().load()

    def test_invalid_json_aborts_ingestion(self):
        rows={'system_activity.csv':[], 'evidence_files.csv':[{'file_id':'ev_test','file_path':'broken.json','captured_at':T}]}
        with tempfile.TemporaryDirectory() as d, patch.object(main,'DATA',Path(d)), patch.object(main,'read_csv',side_effect=lambda n:rows[n]):
            (Path(d)/'broken.json').write_text('{broken')
            with self.assertRaisesRegex(RuntimeError,'ingestion incomplete'):
                main.EvidenceIndex().load()

    def validate_steps(self, steps):
        def write(p, fields, rows):
            with p.open('w',newline='') as f:
                w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows(rows)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            write(root/'deletion_requests.csv',['case_id','audit_at'],[dict(case_id='unit',audit_at=T)])
            write(root/'evidence_files.csv',['file_id','captured_at'],[dict(file_id='ev_test',captured_at=T)])
            write(root/'system_activity.csv',['activity_id','event_time'],[])
            write(root/'user_audit_log.csv',['audit_id','event_time'],[])
            write(root/'out.csv',['case_id','deletion_status','steps_json'],[dict(case_id='unit',deletion_status='INCOMPLETE',steps_json=json.dumps(steps))])
            with patch.object(validate,'DATA',root), contextlib.redirect_stdout(io.StringIO()):
                return validate.validate(root/'out.csv')

    def sequence(self):
        return main.build_steps([self.observation('search_9','SEARCH_INDEX_ENTRY','PRESENT')])[1]

    def test_valid_remediation_sequence(self):
        self.assertTrue(self.validate_steps(self.sequence()))

    def test_missing_remediation_rejected(self):
        steps=self.sequence();steps.pop(1);steps[1]['step_no']=2
        self.assertFalse(self.validate_steps(steps))

    def test_missing_verification_rejected(self):
        self.assertFalse(self.validate_steps(self.sequence()[:2]))

    def test_duplicate_step_rejected(self):
        steps=self.sequence();steps.insert(1,dict(steps[0]))
        for i,s in enumerate(steps,1):s['step_no']=i
        self.assertFalse(self.validate_steps(steps))

    def test_future_evidence_rejected(self):
        steps=self.sequence()
        # Fixture's evidence capture is T; move the validator's parsed cutoff back.
        original=validate.timestamp
        with patch.object(validate,'timestamp',side_effect=[original(T),original('2026-02-01T12:00:00Z')]):
            self.assertFalse(self.validate_steps(steps))
