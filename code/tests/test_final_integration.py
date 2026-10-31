"""Release regressions for retention scope, hidden tombstone fields and ownership."""
import json
import sys
import unittest
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main
import test_attachment_ownership_integration as integration
REQUESTER_ID=integration.REQUESTER_ID
REQUESTER_EMAIL=integration.REQUESTER_EMAIL

class FinalPolicyTests(unittest.TestCase):
    def test_hidden_tombstone_fields_are_unknown(self):
        self.assertEqual(main.infer_state({'subject_reference':'user_test','visible_direct_identifiers':False}, 'ACCOUNT_TOMBSTONE'), 'UNKNOWN')

    def test_unknown_tombstone_blocks_complete(self):
        o=main.Observation('tombstone_test','identity_service','ACCOUNT_TOMBSTONE','UNKNOWN','2026-01-01T00:00:00Z','ev','{}','test')
        status, steps=main.build_steps([o])
        self.assertEqual(status,'INCOMPLETE')
        self.assertEqual(steps,[])

    def test_explorer_membership_is_not_retention(self):
        self.assertEqual(main.infer_state({'collection':'security_audit_events','subject_reference':'user_test','event':'Password changed'},'SECURITY_AUDIT_LOG'),'')

    def test_generic_event_name_is_not_retention(self):
        self.assertEqual(main.infer_state({'collection':'security_audit_events','subject_reference':'user_test','event_name':'login'},'SECURITY_AUDIT_LOG'),'')

    def test_compliance_ledger_is_preserved(self):
        self.assertEqual(main.infer_state({'collection':'security_audit_events','subject_reference':'user_test','event_name':'account_deletion_reviewed','integrity_seal':'verified'},'SECURITY_AUDIT_LOG'),'PRESENT')

    def test_retention_metadata_is_preserved(self):
        self.assertEqual(main.infer_state({'collection':'security_audit_events','subject_reference':'user_test','retention_until':'2027-01-01T00:00:00Z'},'SECURITY_AUDIT_LOG'),'PRESENT')

    def test_explicit_absence_keeps_precedence(self):
        self.assertEqual(main.infer_state({'collection':'security_audit_events','result':'ABSENT','retention_until':'2027-01-01T00:00:00Z'},'SECURITY_AUDIT_LOG'),'ABSENT')

    def test_nested_uploader_is_not_subject(self):
        f=main.attachment_fields(json.dumps({'record_json':json.dumps({'uploaded_by':REQUESTER_EMAIL})}),'attachment_test')
        self.assertNotIn('subject_reference',f)

    def test_nested_conflicting_subject_is_unresolved(self):
        f=main.attachment_fields(json.dumps({'subject_reference':REQUESTER_ID,'record_json':json.dumps({'subject_reference':'someone_else','belongs_only_to_subject':True})}),'attachment_test')
        self.assertTrue(main.attachment_conflicts(f,{REQUESTER_ID,REQUESTER_EMAIL}))

    def test_shared_with_overrides_exclusive_flag(self):
        self.assertTrue(main.attachment_conflicts({'belongs_only_to_subject':True,'shared_with':['someone_else']},{REQUESTER_ID}))

    def test_nested_different_resource_cannot_promote_ownership(self):
        f=main.attachment_fields(json.dumps({'record_json':json.dumps({'resource_id':'another_resource','belongs_only_to_subject':True})}),'attachment_test')
        self.assertNotIn('belongs_only_to_subject',f)

    def test_personal_form_runs_through_document_and_audit(self):
        fixture=integration.SupportAttachmentOwnershipIntegrationTests();fixture.setUp()
        rid='support_987'
        text=('PERSONAL INFORMATION CORRECTION REQUEST\nSupport reference CS-912 / '+rid+'\nCustomer request\n'+REQUESTER_EMAIL+'\nPlease correct my contact details.\nAttachment properties\nfile form.pdf\nticket CS-912\nuploader customer')
        with patch.object(main, 'read_csv', return_value=[]):
            fixture.index.parse_document(text,Path('customer_attachment.pdf'),'synthetic_attachment_evidence','2026-01-03T00:00:00Z')
        result,warnings=fixture.run_case()
        self.assertIn('DELETE_RECORD',[s['operation'] for s in json.loads(result['steps_json'])])
