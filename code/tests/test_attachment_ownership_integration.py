"""Production-pipeline integration tests for SUPPORT_ATTACHMENT rule_06.

Run by placing this file at code/tests/test_attachment_ownership_integration.py
inside the parser-safety project, then executing:
    python -m unittest code.tests.test_attachment_ownership_integration -v

These tests call the real EvidenceIndex ingestion methods and audit_case(); they do
not implement a separate attachment classifier. No official case IDs or dataset rows
are used. The tests intentionally distinguish the policy predicate (exclusive
ownership) from mere association (subject reference, uploader, or catalog identity).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# This works when the file is located in code/tests/ within the project.
PROJECT_CODE = Path(__file__).resolve().parents[1]
if (PROJECT_CODE / "main.py").exists():
    sys.path.insert(0, str(PROJECT_CODE))
else:
    raise RuntimeError("Place this test file at code/tests/test_attachment_ownership_integration.py")

import main  # noqa: E402


REQUESTER_EMAIL = "requester.synthetic@example.test"
REQUESTER_ID = "requester_synth_001"
OTHER_SUBJECT_ID = "subject_synth_002"
REQUESTED_AT = "2026-01-02T00:00:00Z"
OBSERVED_AT = "2026-01-03T00:00:00Z"
AUDIT_AT = "2026-01-05T00:00:00Z"
EVIDENCE_ID = "synthetic_attachment_evidence"


class SyntheticIdentity:
    """A deterministic identity result for synthetic tests only."""
    def resolve(self, email, cutoff):
        if str(email).casefold() == REQUESTER_EMAIL.casefold():
            return REQUESTER_ID, {REQUESTER_EMAIL.casefold(), REQUESTER_ID.casefold()}
        return "", {str(email).casefold()}


def synthetic_case(case_id="synthetic_attachment_case"):
    return {
        "case_id": case_id,
        "email": REQUESTER_EMAIL,
        "requested_at": REQUESTED_AT,
        "audit_at": AUDIT_AT,
        "request_text": "Please delete my account and associated personal data.",
    }


def parsed_steps(result):
    return json.loads(result["steps_json"])


def operations(result):
    return [step["operation"] for step in parsed_steps(result)]


class SupportAttachmentOwnershipIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.identity = SyntheticIdentity()
        self.index = main.EvidenceIndex()
        # Record and its containing evidence file are available before audit_at.
        self.index.file_available_at[EVIDENCE_ID] = OBSERVED_AT

    def add_attachment(self, resource_id, payload, *, evidence_id=EVIDENCE_ID,
                       seen_at=OBSERVED_AT, source="synthetic.json"):
        self.index.file_available_at[evidence_id] = seen_at
        self.index.add(
            resource_id,
            "support_platform",
            "SUPPORT_ATTACHMENT",
            "PRESENT",
            seen_at,
            evidence_id,
            payload,
            source,
        )

    def add_catalog_link(self, resource_id, details, event_time, *, event_type="LINK_RESOURCE_IDENTITY"):
        self.index.identity_links.append({
            "activity_id": "activity_synthetic_001",
            "event_type": event_type,
            "resource_id": resource_id,
            "event_time": event_time,
            "target_system": "support_platform",
            "details": details,
        })

    def run_case(self, case_id="synthetic_attachment_case"):
        # Isolate each test from unrelated tests that temporarily patch global policy.
        with patch.dict(main.RULE_ACTIONS, {"SUPPORT_ATTACHMENT": "DELETE"}):
            result = main.audit_case(synthetic_case(case_id), self.index, self.identity)
        return result, self.index.case_warnings.get(case_id, [])

    def test_pre_cutoff_catalog_statement_explicitly_proves_exclusive_ownership(self):
        """An explicit, timely ownership statement should satisfy rule_06."""
        rid = "attachment_synth_101"
        self.add_attachment(rid, {"resource_id": rid, "file_name": "requester_only.pdf"})
        statement = json.dumps({
            "statement_type": "ATTACHMENT_OWNERSHIP",
            "resource_id": rid,
            "subject_reference": REQUESTER_ID,
            "exclusive_subject_reference": REQUESTER_ID,
            "belongs_only_to_subject": True,
            "other_subjects": [],
        })
        self.add_catalog_link(rid, statement, "2026-01-04T00:00:00Z")

        result, warnings = self.run_case("synthetic_catalog_exclusive")

        # rule_06 says DELETE when the attachment belongs only to the deletion subject.
        self.assertIn("DELETE_RECORD", operations(result))
        self.assertFalse(any("exclusive ownership" in w.lower() for w in warnings), warnings)

    def test_explicitly_shared_attachment_is_not_deleted(self):
        """A second subject makes the rule_06 exclusivity condition false."""
        rid = "attachment_synth_102"
        self.add_attachment(rid, {
            "resource_id": rid,
            "file_name": "shared_project.pdf",
            "subject_reference": REQUESTER_ID,
            "shared_with": [REQUESTER_ID, OTHER_SUBJECT_ID],
            "belongs_only_to_subject": False,
        })

        result, warnings = self.run_case("synthetic_shared")

        self.assertNotIn("DELETE_RECORD", operations(result))
        self.assertTrue(warnings, "The unresolved/exceptional shared attachment must remain visible.")
        # This test does not assert COMPLETE versus INCOMPLETE: the supplied rule
        # determines the action predicate, but not how a known shared artifact should
        # affect the overall case status when retaining it is policy-compliant.

    def test_uploaded_by_alone_does_not_attribute_attachment_to_subject(self):
        rid = "attachment_synth_103"
        self.add_attachment(rid, {
            "resource_id": rid,
            "file_name": "agent_uploaded.pdf",
            "uploaded_by": REQUESTER_EMAIL,
        })

        result, warnings = self.run_case("synthetic_uploader_only")

        self.assertNotIn("DELETE_RECORD", operations(result))
        self.assertEqual(parsed_steps(result), [])
        self.assertTrue(any("No attributable state evidence" in w for w in warnings), warnings)
        self.assertTrue(any("uploader association" in w.lower() for w in warnings), warnings)

    def test_subject_reference_without_exclusivity_does_not_authorize_deletion(self):
        rid = "attachment_synth_104"
        self.add_attachment(rid, {
            "resource_id": rid,
            "file_name": "subject_related.pdf",
            "subject_reference": REQUESTER_ID,
        })

        result, warnings = self.run_case("synthetic_subject_reference_only")

        self.assertNotIn("DELETE_RECORD", operations(result))
        self.assertTrue(any("exclusive ownership required" in w.lower() for w in warnings), warnings)

    def test_customer_specific_pdf_with_structured_exclusive_subject_fields(self):
        """Exercise parse_document() and then audit_case(), not a test-only classifier."""
        rid = "attachment_synth_105"
        # This models structured ownership fields extracted from a customer-specific
        # PDF. parse_document() passes the extracted text through the real logfmt and
        # document ingestion paths; no test-only ownership classifier is used.
        extracted_pdf_text = (
            f'resource_id={rid} file_name=requester_statement.pdf '
            f'subject_reference={REQUESTER_ID} '
            f'exclusive_subject_reference={REQUESTER_ID} belongs_only_to_subject=true'
        )
        self.index.file_available_at["synthetic_customer_pdf"] = OBSERVED_AT
        with patch.object(main, "read_csv", return_value=[]):
            self.index.parse_document(
                extracted_pdf_text,
                Path("customer_specific_attachment.pdf"),
                "synthetic_customer_pdf",
                OBSERVED_AT,
            )

        result, warnings = self.run_case("synthetic_customer_pdf")

        self.assertIn(rid, self.index.records)
        self.assertIn("DELETE_RECORD", operations(result))
        self.assertFalse(any("exclusive ownership" in w.lower() for w in warnings), warnings)

    def test_pdf_incidental_email_is_not_valid_attachment_attribution(self):
        """An email in extracted PDF prose is not, by itself, a subject/owner field."""
        rid = "attachment_synth_106"
        extracted_pdf_text = (
            f"Delivery attachment reference {rid}. "
            f"For questions about shipping, contact {REQUESTER_EMAIL} during business hours. "
            "This email is a contact detail in the document, not an ownership field."
        )
        self.index.file_available_at["synthetic_incidental_pdf"] = OBSERVED_AT
        with patch.object(main, "read_csv", return_value=[]):
            self.index.parse_document(
                extracted_pdf_text,
                Path("delivery_correction_attachment.pdf"),
                "synthetic_incidental_pdf",
                OBSERVED_AT,
            )

        result, warnings = self.run_case("synthetic_incidental_email")

        self.assertNotIn("DELETE_RECORD", operations(result))
        self.assertEqual(parsed_steps(result), [])
        self.assertTrue(any("No attributable state evidence" in w for w in warnings), warnings)
        self.assertFalse(
            any("exclusive ownership required" in w.lower() for w in warnings),
            "Incidental text was incorrectly promoted to a subject association.",
        )

    def test_nested_record_json_subject_and_exclusive_fields_are_considered(self):
        """Nested record_json is structured source evidence, not an uploader field."""
        rid = "attachment_synth_107"
        record = {
            "resource_id": rid,
            "file_name": "nested_subject_record.pdf",
            "collection": "ticket_attachments",
            "record_json": json.dumps({
                "subject_reference": REQUESTER_ID,
                "exclusive_subject_reference": REQUESTER_ID,
                "belongs_only_to_subject": True,
            }),
        }
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "attachment_rows.json"
            path.write_text(json.dumps({"exported_at": OBSERVED_AT, "records": [record]}), encoding="utf-8")
            self.index.file_available_at["synthetic_nested_json"] = OBSERVED_AT
            self.index.parse_json(path, "synthetic_nested_json", OBSERVED_AT)

        result, warnings = self.run_case("synthetic_nested_record_json")

        self.assertIn(rid, self.index.records)
        self.assertIn("DELETE_RECORD", operations(result))
        self.assertFalse(any("exclusive ownership" in w.lower() for w in warnings), warnings)

    def test_catalog_identity_link_after_audit_cutoff_is_not_used(self):
        rid = "attachment_synth_108"
        self.add_attachment(rid, {"resource_id": rid, "file_name": "late_catalog_link.pdf"})
        statement = json.dumps({
            "resource_id": rid,
            "subject_reference": REQUESTER_ID,
            "exclusive_subject_reference": REQUESTER_ID,
            "belongs_only_to_subject": True,
        })
        self.add_catalog_link(rid, statement, "2026-01-06T00:00:00Z")

        result, warnings = self.run_case("synthetic_late_catalog_link")

        self.assertNotIn("DELETE_RECORD", operations(result))
        self.assertEqual(parsed_steps(result), [])
        self.assertTrue(any("No attributable state evidence" in w for w in warnings), warnings)


if __name__ == "__main__":
    unittest.main(verbosity=2)
