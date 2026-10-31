"""Isolation and unambiguous identity regressions."""
import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import main
import test_integration_case05

class StabilizationTests(unittest.TestCase):
    def test_fixture_restores_policy_dictionary(self):
        before = main.RULE_ACTIONS
        contents = dict(before)
        with contextlib.redirect_stdout(io.StringIO()):
            test_integration_case05.IntegrationTest('test_failover_replica_case05').test_failover_replica_case05()
        self.assertIs(main.RULE_ACTIONS,before)
        self.assertEqual(main.RULE_ACTIONS,contents)

    def identity(self, history):
        data={'user_identities.csv':[{'user_id':'user_one','name':'One','email':'current@example.com','updated_at':'2026-01-02T00:00:00Z'}], 'user_audit_log.csv':history}
        with patch.object(main,'read_csv',side_effect=lambda n:data[n]):
            return main.IdentityIndex()

    def test_unique_current_email_owner_resolves(self):
        uid,keys=self.identity([]).resolve('current@example.com','2026-01-10T00:00:00Z')
        self.assertEqual(uid,'user_one')
        self.assertIn('user_one',keys)

    def test_unique_historical_email_owner_resolves(self):
        history=[{'user_id':'user_one','field_name':'email','old_value':'prior@example.com','new_value':'current@example.com','event_time':'2026-01-02T00:00:00Z'}]
        uid,keys=self.identity(history).resolve('prior@example.com','2026-01-10T00:00:00Z')
        self.assertEqual(uid,'user_one')
        self.assertTrue({'prior@example.com','current@example.com','user_one'} <= keys)
