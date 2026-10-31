"""Boundary tests for narrowly scoped Gemini-finding corrections."""
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import main

T='2026-01-02T12:00:00Z'
class ScopedEvidenceTests(unittest.TestCase):
    def test_benign_message_is_not_exposed_or_verified_redacted(self):
        self.assertEqual(main.infer_state({'subject_reference':'user_8','message_text':'The parcel arrived. Thank you.'},'SUPPORT_MESSAGE'),'UNKNOWN')

    def test_explicitly_redacted_message_preserved(self):
        self.assertEqual(main.infer_state({'subject_reference':'user_8','message_text':'[REDACTED]'},'SUPPORT_MESSAGE'),'REDACTED')

    def test_redacted_body_does_not_hide_exposed_header(self):
        self.assertEqual(main.infer_state({'message_text':'[REDACTED]','requester_email':'owner@example.com'},'SUPPORT_MESSAGE'),'PRESENT')

    def test_phone_in_message_is_exposed(self):
        self.assertEqual(main.infer_state({'subject_reference':'user_8','message_text':'Call +44 7700 900123.'},'SUPPORT_MESSAGE'),'PRESENT')

    def test_http_200_and_access_allowed_are_not_generic_presence(self):
        self.assertEqual(main.infer_state({'http_status':200},'USER_PROFILE'),'')
        self.assertEqual(main.infer_state({'access':'allowed'},'LEGAL_HOLD_RECORD'),'')

    def test_scoped_readback_preserves_trace_identity(self):
        i=main.EvidenceIndex()
        i.parse_lines(T+' service=account_service trace_id=tr1 event=profile_lookup_started lookup_key=owner@example.com\n'+T+' service=account_service trace_id=tr1 event=profile_lookup_completed resource_id=account_8 rows=1 http_status=200','ev_test',T,'x.log')
        self.assertEqual(i.records['account_8'][0].state,'PRESENT')
        self.assertTrue(main.linked(i.records['account_8'][0].payload,{'owner@example.com'}))

    def test_successful_delete_is_not_positive_readback(self):
        i=main.EvidenceIndex()
        i.parse_lines(T+' service=account_service event=delete_record_completed resource_id=account_8 rows=1 http_status=200 email=owner@example.com','ev_test',T,'x.log')
        self.assertFalse(i.records)

    def test_uploader_is_not_exclusive_attachment_owner(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex();i.file_available_at['ev_test']=T
        d={'resource_id':'support_8','file_name':'team_document.pdf','uploaded_by':'owner@example.com','collection':'ticket_attachments'}
        i.add('support_8','support_platform','SUPPORT_ATTACHMENT',main.infer_state(d,'SUPPORT_ATTACHMENT'),T,'ev_test',d,'fixture')
        r=main.audit_case({'case_id':'synthetic','email':'owner@example.com','audit_at':T,'request_text':'Delete my account'},i,Identity())
        self.assertEqual(r['deletion_status'],'INCOMPLETE')
        self.assertEqual(json.loads(r['steps_json']),[])
        self.assertIn('uploader association',' '.join(i.case_warnings['synthetic']))

    def test_attachment_subject_link_is_separate_from_uploader(self):
        class Identity:
            def resolve(self,email,cutoff):return 'user_8',{email,'user_8'}
        i=main.EvidenceIndex();i.file_available_at['ev_test']=T
        d={'resource_id':'support_8','file_name':'my_id.pdf','uploaded_by':'agent@example.com','subject_reference':'user_8','collection':'ticket_attachments'}
        i.add('support_8','support_platform','SUPPORT_ATTACHMENT',main.infer_state(d,'SUPPORT_ATTACHMENT'),T,'ev_test',d,'fixture')
        r=main.audit_case({'case_id':'synthetic','email':'owner@example.com','audit_at':T,'request_text':'Delete my account'},i,Identity())
        self.assertEqual(r['deletion_status'],'INCOMPLETE')
        self.assertEqual(json.loads(r['steps_json']),[])
        self.assertIn('exclusive ownership',' '.join(i.case_warnings['synthetic']))
        # Only an explicit exclusivity assertion makes rule_06 applicable.
        d['belongs_only_to_subject']=True
        i.records.clear()
        i.add('support_8','support_platform','SUPPORT_ATTACHMENT','PRESENT',T,'ev_test',d,'fixture')
        r=main.audit_case({'case_id':'exclusive','email':'owner@example.com','audit_at':T,'request_text':'Delete my account'},i,Identity())
        self.assertEqual([s['operation'] for s in json.loads(r['steps_json'])],['REPORT_REMAINING_RECORD','DELETE_RECORD','VERIFY_RECORD_ABSENT'])
