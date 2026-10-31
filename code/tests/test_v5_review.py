"""Adversarial regression tests: no canonical labels or case IDs are used."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import main

T='2026-01-02T12:00:00Z'
class ReviewTests(unittest.TestCase):
    def parse(self,text):
        idx=main.EvidenceIndex();idx.parse_lines(text,'ev_unit',T,'unit.log');return idx
    def test_json_log_trace(self):
        a={'service':'integration_service','trace_id':'abc','event':'connector_config_read_started','subject_key':'owner@example.com'}
        b={'service':'integration_service','trace_id':'abc','event':'connector_heartbeat','resource_id':'data_flow_8','enabled':'true'}
        i=self.parse(T+' '+json.dumps(a)+'\n'+T+' '+json.dumps(b))
        o=i.records['data_flow_8'][0]
        self.assertEqual(o.state,'ACTIVE');self.assertTrue(main.linked(o.payload,{'owner@example.com'}))
    def test_cloud_escaped_message(self):
        msg='resource_id="search_8" event="index_query_completed" result="hit" correlation_key="owner@example.com"'
        i=self.parse(T+' requestId=abc level=INFO function=search_service message='+json.dumps(msg))
        o=i.records['search_8'][0];self.assertEqual(o.system_id,'search_service');self.assertEqual(o.state,'PRESENT')
    def test_pipe_logs_are_not_handover_records(self):
        i=self.parse(T+' | INFO | backup_service | tr-8 | restore_authorization_completed | resource_id="backup_8" decision="deny" policy="privacy_deletion" subject_key="owner@example.com"')
        self.assertEqual(set(i.records),{'backup_8'});self.assertEqual(i.records['backup_8'][0].state,'BLOCKED')
    def test_bracket_log_trace(self):
        i=self.parse(T+' [DEBUG] [account_service] [tr-8] profile_lookup_started: lookup_key="owner@example.com"\n'+T+' [INFO] [account_service] [tr-8] profile_lookup_completed: resource_id="account_8" rows="0" http_status="404"')
        o=i.records['account_8'][0];self.assertEqual(o.state,'ABSENT');self.assertTrue(main.linked(o.payload,{'owner@example.com'}))
    def test_syslog_trace(self):
        i=self.parse(T+' <15>1 host search_service tr-8 - - event="index_query_started" match_key="owner@example.com"\n'+T+' <15>1 host search_service tr-8 - - event="index_query_completed" resource_id="search_8" result="hit"')
        self.assertTrue(main.linked(i.records['search_8'][0].payload,{'owner@example.com'}))
    def test_trace_collision_across_services(self):
        i=self.parse(T+' service=account_service trace_id=same event=profile_lookup_started lookup_key=wrong@example.com\n'+T+' service=search_service trace_id=same resource_id=search_8 event=index_query_completed result=hit')
        self.assertFalse(main.linked(i.records['search_8'][0].payload,{'wrong@example.com'}))
    def test_conflicting_starts_are_not_joined(self):
        i=self.parse(T+' service=search_service trace_id=same event=index_query_started match_key=one@example.com\n'+T+' service=search_service trace_id=same event=index_query_started match_key=two@example.com\n'+T+' service=search_service trace_id=same resource_id=search_8 event=index_query_completed result=hit')
        self.assertFalse(main.linked(i.records['search_8'][0].payload,{'one@example.com','two@example.com'}))
    def test_operation_success_is_not_readback(self):
        i=self.parse(T+' service=account_service resource_id=account_8 event=delete_record result=SUCCESS email=owner@example.com')
        self.assertFalse(i.records)
    def test_null_strings_do_not_block_anonymization(self):
        self.assertEqual(main.infer_state({'email':'null','phone':'null','customer_reference':'null'},'ANALYTICS_PROFILE'),'ANONYMIZED')
    def test_attachment_scan_uses_delete_policy(self):
        i=self.parse(T+' service=support_platform resource_id=support_8 event=attachment_pii_scan matched_value=owner@example.com detector=direct_identifier')
        self.assertEqual(i.records['support_8'][0].category,'SUPPORT_ATTACHMENT')
    def test_future_capture_is_not_used(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex();i.file_available_at['ev_unit']='2026-01-03T00:00:00Z'
        i.add('account_8','account_service','USER_PROFILE','PRESENT','2026-01-01T00:00:00Z','ev_unit',{'email':'owner@example.com'},'x')
        case={'case_id':'unit','email':'owner@example.com','audit_at':T,'reported_at':T,'request_text':'Delete my account.'}
        r=main.audit_case(case,i,Identity());self.assertEqual(json.loads(r['steps_json']),[])
    def test_timestamp_proximity_is_not_identity(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex();i.file_available_at['ev_unit']=T
        i.add('analytics_8','analytics_platform','ANALYTICS_PROFILE','ANONYMIZED',T,'ev_unit',{'email':None},'x')
        case={'case_id':'unit','email':'owner@example.com','audit_at':T,'reported_at':T,'request_text':'Delete my account.'}
        with patch.object(main,'read_csv',return_value=[{'event_type':'ANONYMIZE_RECORD','source_system':'deletion_worker','event_time':T,'resource_id':'analytics_8'}]):
            r=main.audit_case(case,i,Identity())
        self.assertEqual(json.loads(r['steps_json']),[])
    def test_catalog_link_must_precede_audit(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex();i.file_available_at['ev_unit']=T
        i.add('search_8','search_service','SEARCH_INDEX_ENTRY','PRESENT',T,'ev_unit',{'email':'other@example.com'},'x')
        i.identity_links=[{'resource_id':'search_8','event_time':'2026-01-03T00:00:00Z','details':'Linked to user_8'}]
        case={'case_id':'unit','email':'owner@example.com','audit_at':T,'request_text':'Delete my account.'}
        r=main.audit_case(case,i,Identity());self.assertEqual(json.loads(r['steps_json']),[])
    def test_unknown_restore_policy_never_complete(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex();i.file_available_at['ev_unit']=T
        i.add('backup_8','backup_service','BACKUP_ARCHIVE','PRESENT',T,'ev_unit',{'email':'owner@example.com'},'x')
        r=main.audit_case({'case_id':'unit','email':'owner@example.com','audit_at':T,'request_text':'Delete my account.'},i,Identity())
        self.assertEqual(r['deletion_status'],'INCOMPLETE');self.assertIn('unit',i.case_warnings)
    def test_evidence_captured_before_later_identity_link(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex()
        i.identity_links=[{
            'activity_id':'act_link',
            'event_time':'2026-01-03T00:00:00Z',
            'event_type':'LINK_RESOURCE_IDENTITY',
            'target_system':'export_service',
            'resource_id':'export_8',
            'details':'Data catalog linked export_8 (NST-2026-0101-0008) to owner@example.com and user_8.'
        }]
        i.file_available_at['ev_doc']='2026-01-01T00:00:00Z'
        i.parse_document('Statement NST-2026-0101-0008 for user_8',Path('statement.pdf'),'ev_doc','2026-01-01T00:00:00Z')
        obs=i.records['export_8'][0]
        # 1. Actual observation timestamp is preserved (not overwritten by link event_time).
        self.assertEqual(obs.seen_at,'2026-01-01T00:00:00Z')
        self.assertEqual(obs.linked_at,'2026-01-03T00:00:00Z')
        # 2. Catalog attribution is unusable before the link existed (audit_at = Jan 2 < Jan 3).
        early_case={'case_id':'unit_early','email':'owner@example.com','requested_at':'2026-01-01T00:00:00Z','audit_at':'2026-01-02T00:00:00Z','request_text':'Delete my account.'}
        self.assertEqual(json.loads(main.audit_case(early_case,i,Identity())['steps_json']),[])
        # 3. Old evidence (Jan 1) does not override a newer verified ABSENT state (Jan 2) when linked on Jan 3.
        i.file_available_at['ev_verify']='2026-01-02T12:00:00Z'
        i.add('export_8','export_service','USER_EXPORT','ABSENT','2026-01-02T12:00:00Z','ev_verify',{'resource_id':'export_8','result':'NOT_FOUND'},'verify.log')
        late_case={'case_id':'unit_late','email':'owner@example.com','requested_at':'2026-01-01T00:00:00Z','audit_at':'2026-01-04T00:00:00Z','request_text':'Delete my account.'}
        res=main.audit_case(late_case,i,Identity())
        self.assertEqual(res['deletion_status'],'COMPLETE')
        steps=json.loads(res['steps_json'])
        self.assertEqual([(s['operation'],s['resource_id'],s['evidence_id']) for s in steps],[('VERIFY_RECORD_ABSENT','export_8','ev_verify')])

    def test_evidence_predating_deletion_does_not_pollute_later_request(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex()
        i.file_available_at['ev_old']='2026-02-13T08:00:00Z'
        i.add('object_8','object_storage','SUPPORT_ATTACHMENT','PRESENT','2026-02-13T08:00:00Z','ev_old',{'email':'owner@example.com'},'old.png')
        i.file_available_at['ev_new']='2026-09-10T08:00:00Z'
        i.add('account_8','account_service','USER_PROFILE','ABSENT','2026-09-10T08:00:00Z','ev_new',{'email':'owner@example.com','rows':'0'},'new.log')
        case={'case_id':'unit_req','email':'owner@example.com','requested_at':'2026-08-31T00:00:00Z','audit_at':'2026-09-12T00:00:00Z','request_text':'Delete my account.'}
        res=main.audit_case(case,i,Identity())
        # The newer account readback does not verify deletion of the older object.
        # Preserve Gemini's exclusion of stale findings, but expose the coverage gap.
        self.assertEqual(res['deletion_status'],'INCOMPLETE')
        steps=json.loads(res['steps_json'])
        self.assertEqual([(s['operation'],s['resource_id'],s['evidence_id']) for s in steps],[('VERIFY_RECORD_ABSENT','account_8','')])
        self.assertIn('unit_req',i.case_warnings)


    def test_pre_request_observation_requires_post_request_verification(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex()
        # Adversarial scenario: a record was created and observed BEFORE requested_at,
        # and no post-request readback exists to verify its state after the request.
        i.file_available_at['ev_pre']='2026-08-01T10:00:00Z'
        i.add('export_8','export_service','USER_EXPORT','PRESENT','2026-08-01T10:00:00Z','ev_pre',{'email':'owner@example.com'},'pre.json')
        case={'case_id':'unit_pre_only','email':'owner@example.com','requested_at':'2026-08-15T00:00:00Z','reported_at':'2026-08-16T00:00:00Z','audit_at':'2026-08-20T00:00:00Z','request_text':'Delete my account.'}
        res_unverified=main.audit_case(case,i,Identity())
        # Pre-request observation alone cannot establish post-request state (nor falsely mark COMPLETE).
        self.assertEqual(res_unverified['deletion_status'],'INCOMPLETE')
        self.assertEqual(json.loads(res_unverified['steps_json']),[])
        # Once a post-request readback confirms the pre-existing record still remains PRESENT,
        # the solver emits the grounded FINDING / REMEDIATION / VERIFICATION sequence.
        i.file_available_at['ev_post']='2026-08-18T10:00:00Z'
        i.add('export_8','export_service','USER_EXPORT','PRESENT','2026-08-18T10:00:00Z','ev_post',{'resource_id':'export_8','result':'FOUND'},'post.log')
        with patch.dict(main.RULE_ACTIONS, {"USER_EXPORT": "DELETE"}):
            res_verified=main.audit_case(case,i,Identity())
        self.assertEqual(res_verified['deletion_status'],'INCOMPLETE')
        steps=json.loads(res_verified['steps_json'])
        self.assertEqual([(s['phase'],s['operation'],s['resource_id'],s['evidence_id']) for s in steps],[
            ('FINDING','REPORT_REMAINING_RECORD','export_8','ev_post'),
            ('REMEDIATION','DELETE_RECORD','export_8',''),
            ('VERIFICATION','VERIFY_RECORD_ABSENT','export_8',''),
        ])

    def test_unattributed_anonymized_and_absent_records_are_not_matched(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex()
        i.file_available_at['ev_export']='2026-09-15T11:44:55Z'
        # 1. Anonymized analytics profile and 404 account lookup with null identifiers
        # must not be matched to user_8 without grounded historical ownership evidence,
        # even when user_8 has an attributed audit record in the same export file.
        i.add('account_800','account_service','USER_PROFILE','ABSENT','2026-09-15T09:31:19Z','ev_export',{'resource_id':'account_800','profile':None,'status_code':404},'export.json')
        i.add('analytics_800','analytics_platform','ANALYTICS_PROFILE','ANONYMIZED','2026-09-15T09:34:42Z','ev_export',{'resource_id':'analytics_800','customer_reference':None,'email':None,'phone':None,'email_hash':None},'export.json')
        i.add('audit_record_800','security_service','SECURITY_AUDIT_LOG','PRESENT','2026-09-15T09:59:10Z','ev_export',{'resource_id':'audit_record_800','subject_reference':'user_8'},'export.json')
        case={'case_id':'unit_unattrib','email':'owner@example.com','requested_at':'2026-09-04T12:00:00Z','reported_at':'2026-09-05T12:00:00Z','audit_at':'2026-09-15T12:00:00Z','request_text':'Delete my account.'}
        with patch.dict(main.RULE_ACTIONS, {'USER_PROFILE':'DELETE','ANALYTICS_PROFILE':'ANONYMIZE','SECURITY_AUDIT_LOG':'RETAIN'}):
            res=main.audit_case(case,i,Identity())
        self.assertEqual(res['deletion_status'],'COMPLETE')
        steps=json.loads(res['steps_json'])
        self.assertEqual([(s['operation'],s['resource_id'],s['evidence_id']) for s in steps],[('VERIFY_RECORD_PRESENT','audit_record_800','ev_export')])

if __name__=='__main__':unittest.main()