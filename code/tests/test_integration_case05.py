"""Synthetic integration fixture reflecting the public, participant-facing SQL example.

No canonical labels used for predictions; expected operations only asserted by test.
"""
import csv
import json
from pathlib import Path
import tempfile
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import main

class IntegrationTest(unittest.TestCase):
    def test_failover_replica_case05(self):
        with tempfile.TemporaryDirectory() as temp:
            old_data=main.DATA
            old_rules=main.RULE_ACTIONS
            try:
                main.DATA=Path(temp)/'dataset'
                folder=main.DATA/'evidence/databases'
                folder.mkdir(parents=True)
                def writecsv(name,keys,rows):
                    with (main.DATA/name).open('w',newline='') as f:
                        w=csv.writer(f);w.writerow(keys);w.writerows(rows)
                writecsv('user_identities.csv',['user_id','name','email','phone','email_hash','updated_at'],[
                    ['user_05','Leila Haddad','leila.haddad@yahoo.com','+212 6 48 27 15 93','xyz','2026-01-01T00:00:00Z']])
                writecsv('user_audit_log.csv',['audit_id','user_id','event_time','field_name','old_value','new_value'],[])
                writecsv('system_activity.csv',['activity_id','event_time','event_type','source_system','target_system','resource_id','reported_result','details'],[])
                writecsv('deletion_rules.csv',['rule_id','data_category','condition','required_action'],[['rule_01','USER_PROFILE','Always','DELETE']])
                writecsv('evidence_files.csv',['file_id','file_path','origin','captured_at'],[
                    ['evidence_54','evidence/databases/failover.sql','customer_account_failover_replica_capture','2026-09-02T23:00:00Z']])
                writecsv('sample_deletion_requests.csv',['case_id','email','requested_at','reported_status','reported_at','audit_at','request_text'],[
                    ['case_05','leila.haddad@yahoo.com','2026-08-27T14:17:00Z','COMPLETE','2026-08-28T09:03:00Z','2026-09-08T13:40:00Z','I deleted this account and received a confirmation, but the email address is still recognized. Please remove any remaining copy of my profile.']])
                (folder/'failover.sql').write_text('''CREATE TABLE customer_profiles_failover_replica (resource_id TEXT,user_id TEXT,email TEXT,account_status TEXT);
INSERT INTO customer_profiles_failover_replica VALUES ('account_005','user_05','leila.haddad@yahoo.com','ACTIVE');
CREATE TABLE customer_profiles_primary (resource_id TEXT,user_id TEXT,email TEXT,account_status TEXT);''')
                output=Path(temp)/'prediction.csv'
                main.run('sample_deletion_requests.csv',output)
                with output.open(newline='') as f: row=list(csv.DictReader(f))[0]
                self.assertEqual(row['deletion_status'],'INCOMPLETE')
                steps=json.loads(row['steps_json'])
                self.assertEqual([s['operation'] for s in steps],['REPORT_REMAINING_RECORD','DELETE_RECORD','VERIFY_RECORD_ABSENT'])
                self.assertEqual(steps[0]['evidence_id'],'evidence_54')
            finally:
                main.DATA=old_data
                main.RULE_ACTIONS=old_rules

if __name__=='__main__': unittest.main()
