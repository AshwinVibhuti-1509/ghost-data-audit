"""Positive and negative ownership evidence, independent of sample IDs."""
import json
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import main

T='2026-05-02T12:00:00Z'
class AttachmentSemanticsTests(unittest.TestCase):
    def obs(self,payload):
        return main.Observation('support_888','support_platform','SUPPORT_ATTACHMENT','PRESENT',T,'ev_test',payload if isinstance(payload,str) else json.dumps(payload),'renamed.pdf')

    def link(self,details,date=T):
        return dict(resource_id='support_888',event_type='LINK_RESOURCE_IDENTITY',source_system='data_catalog',event_time=date,details=details)

    def proved(self,payload,links=()):
        return main.attachment_belongs_only_to_subject(self.obs(payload),links,'user_888',{'user_888','owner@example.com'},T)

    def form(self):
        return ('PERSONAL INFORMATION CORRECTION REQUEST\n'
                'Support reference CS-987 / support_888\nCustomer request\n'
                'owner@example.com\nPlease correct my personal contact details.\n'
                'Attachment properties\nfile contact_form.pdf\nticket CS-987\nuploader customer')

    def test_explicit_catalog_ownership_without_new_fields(self):
        self.assertTrue(self.proved({'filename':'document.pdf'},[self.link('Catalog confirmed support_888 belongs only to owner@example.com and user_888; no other subject is linked.')]))

    def test_future_catalog_cannot_prove_ownership(self):
        self.assertFalse(self.proved({'filename':'document.pdf'},[self.link('support_888 belongs only to user_888; confirmed.','2026-05-03T00:00:00Z')]))

    def test_catalog_association_is_not_exclusivity(self):
        self.assertFalse(self.proved({'filename':'document.pdf'},[self.link('Catalog linked support_888 to user_888.')] ))

    def test_conflicting_catalog_ownership_blocks_deletion(self):
        self.assertFalse(self.proved({},[self.link('support_888 belongs only to user_888; confirmed.'),self.link('support_888 belongs only to user_999; confirmed.')]))

    def test_multiple_named_catalog_subjects_blocks_deletion(self):
        self.assertFalse(self.proved({},[self.link('support_888 belongs only to user_888 and user_999; confirmed.')]))

    def test_customer_personal_form_has_positive_provenance(self):
        self.assertTrue(self.proved(self.form()))

    def test_form_requires_matching_resource_and_ticket(self):
        self.assertFalse(self.proved(self.form().replace('ticket CS-987','ticket CS-654')))
        self.assertFalse(self.proved(self.form().replace('support_888','support_777')))

    def test_form_with_other_customer_is_unresolved(self):
        self.assertFalse(self.proved(self.form()+'\nSecond customer other@example.com'))

    def test_explicit_shared_form_is_not_subject_only(self):
        self.assertFalse(self.proved(self.form()+'\nShared document for multiple customers'))

    def test_upload_and_subject_metadata_are_not_enough(self):
        self.assertFalse(self.proved({'uploaded_by':'owner@example.com','file_name':'personal.pdf','ticket_id':'CS-987'}))
        self.assertFalse(self.proved({'subject_reference':'user_888','record_type':'SUPPORT_ATTACHMENT','result':'FOUND'}))

    def test_shared_metadata_overrides_exclusivity_flag(self):
        self.assertFalse(self.proved({'shared':True,'belongs_only_to_subject':True}))

    def test_incidental_contact_in_form_is_not_named_customer(self):
        self.assertFalse(self.proved(self.form().replace('owner@example.com', 'For questions contact owner@example.com.')))
