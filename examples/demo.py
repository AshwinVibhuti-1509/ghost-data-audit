"""Run an entirely synthetic deletion audit through the production pipeline."""
import csv
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'code'))
import main


def write_csv(folder, name, fields, rows):
    with (folder / name).open('w', newline='', encoding='utf-8') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def run_demo():
    with tempfile.TemporaryDirectory() as directory:
        data = Path(directory)
        evidence = data / 'evidence'
        evidence.mkdir()
        write_csv(data, 'user_identities.csv',
                  ['user_id', 'name', 'email', 'phone', 'email_hash', 'updated_at'],
                  [dict(user_id='user_811', name='Demo Customer', email='demo@example.test',
                        phone='', email_hash='', updated_at='2026-01-01T00:00:00Z')])
        write_csv(data, 'user_audit_log.csv',
                  ['audit_id', 'user_id', 'event_time', 'field_name', 'old_value', 'new_value'], [])
        write_csv(data, 'system_activity.csv',
                  ['activity_id', 'event_time', 'event_type', 'source_system', 'target_system',
                   'resource_id', 'reported_result', 'details'], [])
        write_csv(data, 'deletion_rules.csv',
                  ['rule_id', 'data_category', 'condition', 'required_action'],
                  [dict(rule_id='demo_rule', data_category='USER_PROFILE', condition='Always', required_action='DELETE')])
        write_csv(data, 'deletion_requests.csv',
                  ['case_id', 'email', 'requested_at', 'reported_status', 'reported_at', 'audit_at', 'request_text'],
                  [dict(case_id='demo_case', email='demo@example.test', requested_at='2026-01-02T00:00:00Z',
                        reported_status='COMPLETE', reported_at='2026-01-03T00:00:00Z',
                        audit_at='2026-01-05T00:00:00Z', request_text='Please delete my account and all personal details.')])
        write_csv(data, 'evidence_files.csv', ['file_id', 'file_path', 'origin', 'captured_at'],
                  [dict(file_id='evidence_demo', file_path='evidence/profile.json', origin='account_service',
                        captured_at='2026-01-04T00:00:00Z')])
        (evidence / 'profile.json').write_text(json.dumps({
            'system': 'account_service', 'captured_at': '2026-01-04T00:00:00Z',
            'records': [{'resource_id': 'account_811', 'record_type': 'USER_PROFILE',
                         'user_id': 'user_811', 'email': 'demo@example.test', 'result': 'FOUND'}]
        }), encoding='utf-8')
        previous_data, previous_rules = main.DATA, main.RULE_ACTIONS
        try:
            main.DATA = data
            output = data / 'demo_output.csv'
            main.run(outfile=output)
            with output.open(encoding='utf-8') as stream:
                row = next(csv.DictReader(stream))
            steps = json.loads(row['steps_json'])
            assert row['deletion_status'] == 'INCOMPLETE'
            assert [step['operation'] for step in steps] == [
                'REPORT_REMAINING_RECORD', 'DELETE_RECORD', 'VERIFY_RECORD_ABSENT']
            print('\nThe workflow claimed COMPLETE, but the captured profile still exists.')
            print(json.dumps(dict(status=row['deletion_status'], steps=steps), indent=2))
        finally:
            main.DATA, main.RULE_ACTIONS = previous_data, previous_rules


if __name__ == '__main__':
    run_demo()
