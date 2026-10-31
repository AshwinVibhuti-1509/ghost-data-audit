"""Six independent Gemini adversarial tests, preserved without changing baseline tests."""
import json,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import main
T='2026-01-02T12:00:00Z'
class GeminiAdditionalTests(unittest.TestCase):
    def parse(self,text):
        idx=main.EvidenceIndex();idx.parse_lines(text,'ev_unit',T,'unit.log');return idx
    def test_unredacted_support_message_text_is_not_classified_redacted(self):
        # Bug 1: When a support_conversations JSON/SQL record omits requester_email
        # and only includes subject_reference + unredacted message_text containing PII,
        # infer_state() must NOT classify the record as REDACTED.
        record={
            'resource_id':'support_801',
            'ticket_id':'CS-8801',
            'subject_reference':'user_8',
            'channel':'email',
            'message_text':'Please send the delivery update to owner@example.com.',
            'collection':'support_conversations',
        }
        # Currently fails in V5: infer_state() returns 'REDACTED' instead of 'PRESENT'.
        self.assertEqual(main.infer_state(record,'SUPPORT_MESSAGE'),'PRESENT')
    def test_profile_lookup_rows_one_http_200_is_present(self):
        # Bug 2: A log readback with rows="1" and http_status="200" joined to a
        # prior lookup_key start event proves the account profile is PRESENT.
        log_text=(
            '2026-01-02T11:59:00Z [DEBUG] [account_service] [tr-200] profile_lookup_started: lookup_key="owner@example.com"\n'
            '2026-01-02T11:59:02Z [INFO] [account_service] [tr-200] profile_lookup_completed: resource_id="account_802" rows="1" http_status="200"'
        )
        i=self.parse(log_text)
        # Currently fails in V5: infer_state() returns '' and EvidenceIndex.add() drops account_802.
        self.assertIn('account_802',i.records)
        self.assertEqual(i.records['account_802'][0].state,'PRESENT')
    def test_ticket_attachment_uploaded_by_is_present(self):
        # Bug 3: A ticket_attachments JSON record with uploaded_by (and no result/email key)
        # must be classified as PRESENT and retained in EvidenceIndex.records.
        record={
            'resource_id':'support_803',
            'ticket_id':'CS-8803',
            'file_name':'delivery_confirmation_803.pdf',
            'uploaded_by':'owner@example.com',
            'storage_class':'ticket_attachment',
            'collection':'ticket_attachments',
        }
        cat=main.guess_category(record,'support_803')
        self.assertEqual(cat,'SUPPORT_ATTACHMENT')
        # Currently fails in V5: infer_state() returns '' because uploaded_by is not checked.
        self.assertEqual(main.infer_state(record,cat),'PRESENT')
    def test_legal_hold_retained_order_loaded_log_is_present(self):
        # Bug 4: A legal_service retained_order_loaded readback with access="allowed"
        # joined to a prior subject_ref start event must be extracted as PRESENT.
        log_text=(
            '2026-01-02T11:58:00Z | DEBUG | legal_service | tr-496 | retained_order_query_started | subject_ref="user_8"\n'
            '2026-01-02T11:58:05Z | INFO | legal_service | tr-496 | retained_order_loaded | resource_id="legal_hold_804" reason="payment_dispute_and_tax_record" access="allowed"'
        )
        i=self.parse(log_text)
        # Currently fails in V5: infer_state() returns '' and legal_hold_804 is dropped.
        self.assertIn('legal_hold_804',i.records)
        self.assertEqual(i.records['legal_hold_804'][0].state,'PRESENT')
    def test_sql_row_updated_at_does_not_replace_snapshot_time(self):
        # updated_at is row metadata, not proof of a later observation. The
        # snapshot header remains seen_at; the row timestamp remains in payload.
        with tempfile.TemporaryDirectory() as d:
            sql_path=Path(d)/'snapshot.sql'
            sql_path.write_text(
                '-- Captured at: 2026-01-01T00:00:00Z\n'
                'CREATE TABLE customer_profiles (resource_id TEXT, email TEXT, account_status TEXT, updated_at TEXT);\n'
                "INSERT INTO customer_profiles VALUES ('account_805', 'owner@example.com', 'ACTIVE', '2026-01-02T10:00:00Z');\n",
                encoding='utf-8',
            )
            i=main.EvidenceIndex()
            i.parse_sql(sql_path,'ev_sql','2026-01-01T00:00:00Z')
            obs=i.records['account_805'][0]
            self.assertEqual(obs.seen_at,'2026-01-01T00:00:00Z')
            self.assertEqual(json.loads(obs.payload)['updated_at'],'2026-01-02T10:00:00Z')
            self.assertTrue(any('updated_at=2026-01-02T10:00:00Z' in w for w in i.temporal_warnings))
    def test_reassigned_email_remains_ambiguous_without_requester_identity(self):
        # Current and historical owners are both grounded before the cutoff.
        # With no requester ID or request-time ownership evidence, neither wins.
        data={
            'user_identities.csv':[
                {'user_id':'user_old','name':'Old User','email':'old_new@example.com','phone':'+1 555 0100','email_hash':'hash_old_new','updated_at':'2026-01-01T00:00:00Z'},
                {'user_id':'user_curr','name':'Curr User','email':'shared@example.com','phone':'+1 555 0199','email_hash':'hash_shared','updated_at':'2026-01-02T00:00:00Z'},
            ],
            'user_audit_log.csv':[
                {'audit_id':'aud_1','user_id':'user_old','event_time':'2026-01-01T00:00:00Z','field_name':'email','old_value':'shared@example.com','new_value':'old_new@example.com'},
            ],
        }
        with patch.object(main,'read_csv',side_effect=lambda n:data[n]):
            idx=main.IdentityIndex()
        uid,keys=idx.resolve('shared@example.com','2026-01-10T00:00:00Z')
        # A request may use a historical email. Current possession alone does
        # not prove which of these two people submitted that request.
        self.assertEqual(uid,'')
        self.assertEqual(keys,{'shared@example.com'})
