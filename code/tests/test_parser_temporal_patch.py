"""Regression tests for readback classification, message-state precedence, and SQL time."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import main

T = "2026-01-02T12:00:00Z"


class ReadbackClassificationTests(unittest.TestCase):
    def parse(self, text):
        idx = main.EvidenceIndex()
        idx.parse_lines(text, "ev_patch", T, "fixture.log")
        return idx

    def test_account_delete_completed_is_not_a_readback(self):
        line = (T + " service=account_service event=account_delete_completed "
                "resource_id=account_801 http_status=200 email=owner@example.com result=SUCCESS")
        idx = self.parse(line)
        self.assertNotIn("account_801", idx.records)
        self.assertEqual(main.infer_state({
            "event": "account_delete_completed", "result": "SUCCESS", "email": "owner@example.com"
        }, "USER_PROFILE"), "")

    def test_mutation_and_workflow_success_events_are_not_readbacks(self):
        events = (
            "account_delete_completed",
            "profile_sync_completed",
            "bulk_redact_job_succeeded",
            "records_purge_succeeded",
            "export_completed",
        )
        lines = [
            f"{T} service=account_service event={event} resource_id=account_{i} "
            "http_status=200 email=owner@example.com result=SUCCESS"
            for i, event in enumerate(events, 810)
        ]
        idx = self.parse("\n".join(lines))
        for rid in (f"account_{i}" for i in range(810, 810 + len(events))):
            self.assertNotIn(rid, idx.records, rid)

    def test_legitimate_readback_families_remain_supported(self):
        lines = "\n".join([
            f'{T} service=account_service trace_id=prof event=profile_lookup_started lookup_key="owner@example.com"',
            f'{T} service=account_service trace_id=prof event=profile_lookup_completed resource_id=account_821 rows=1 http_status=200',
            f'{T} service=legal_service trace_id=hold event=retained_order_query_started subject_ref="user_8"',
            f'{T} service=legal_service trace_id=hold event=retained_order_loaded resource_id=legal_hold_822 access=allowed',
            f'{T} service=security_service event=audit_record_read_completed resource_id=audit_record_823 rows=1',
            f'{T} service=support_platform event=contact_lookup_completed resource_id=support_824 rows=1',
        ])
        idx = self.parse(lines)
        expected = {
            "account_821": "PRESENT",
            "legal_hold_822": "PRESENT",
            "audit_record_823": "PRESENT",
            "support_824": "PRESENT",
        }
        for rid, state in expected.items():
            self.assertIn(rid, idx.records, rid)
            self.assertEqual(idx.records[rid][0].state, state, rid)

    def test_generic_http_200_and_identifier_do_not_rescue_unknown_event(self):
        line = (T + " service=account_service event=unspecified_operation_completed "
                "resource_id=account_825 http_status=200 email=owner@example.com")
        idx = self.parse(line)
        self.assertNotIn("account_825", idx.records)

    def test_diagnostic_events_do_not_create_resource_observations(self):
        lines = "\n".join([
            f"{T} service=account_service event=connection_acquired resource_id=account_826 email=owner@example.com",
            f"{T} service=account_service event=dependency_retry resource_id=account_827 email=owner@example.com",
            f"{T} service=account_service event=cache_lookup resource_id=account_828 result=FOUND",
        ])
        idx = self.parse(lines)
        self.assertFalse(idx.records)


class SupportMessagePrecedenceTests(unittest.TestCase):
    def state(self, **fields):
        return main.infer_state(fields, "SUPPORT_MESSAGE")

    def test_explicit_present_survives_ordinary_text(self):
        self.assertEqual(self.state(result="PRESENT", message_text="Your parcel is on the way."), "PRESENT")

    def test_explicit_redacted_survives_ordinary_text(self):
        self.assertEqual(self.state(result="REDACTED", message_text="Your parcel is on the way."), "REDACTED")

    def test_email_in_message_is_exposure(self):
        self.assertEqual(self.state(message_text="Send the receipt to owner@example.com."), "PRESENT")

    def test_international_phone_is_exposure(self):
        self.assertEqual(self.state(message_text="Call +44 7700 900123."), "PRESENT")

    def test_common_north_american_phone_is_exposure(self):
        self.assertEqual(self.state(message_text="Call 415-555-0123."), "PRESENT")
        self.assertEqual(self.state(message_text="Call (415) 555-0123."), "PRESENT")

    def test_common_indian_national_phone_is_exposure(self):
        self.assertEqual(self.state(message_text="Call 98765 43210."), "PRESENT")
        self.assertEqual(self.state(message_text="Phone: 9876543210."), "PRESENT")

    def test_order_numbers_are_not_unformatted_phone_numbers(self):
        self.assertEqual(self.state(message_text="Order number is 9876543210."), "UNKNOWN")
        self.assertFalse(main._phone_matches("Order number is 98765-43210."))
        self.assertFalse(main._phone_matches("Reference ORD-1234567890."))

    def test_redacted_result_conflicting_with_exposed_email_is_unknown(self):
        self.assertEqual(self.state(result="REDACTED", message_text="Contact owner@example.com."), "UNKNOWN")

    def test_present_result_conflicting_with_redaction_marker_is_unknown(self):
        self.assertEqual(self.state(result="PRESENT", message_text="[REDACTED]"), "UNKNOWN")

    def test_operation_success_does_not_override_message_readback_safeguard(self):
        self.assertEqual(self.state(event="account_delete_completed", result="SUCCESS",
                                    message_text="Contact owner@example.com."), "")


class SQLObservationTimeTests(unittest.TestCase):
    def parse_sql(self, sql, captured=T, available="2026-01-02T12:00:00Z"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.sql"
            path.write_text(sql, encoding="utf-8")
            idx = main.EvidenceIndex()
            idx.file_available_at["ev_sql"] = available
            idx.parse_sql(path, "ev_sql", captured)
            observations = {rid: values[0] for rid, values in idx.records.items()}
            return idx, observations

    def test_updated_and_indexed_at_remain_metadata_not_observation_times(self):
        sql = (
            "-- Captured at: 2026-01-01T00:00:00Z\n"
            "CREATE TABLE profiles (resource_id TEXT, email TEXT, updated_at TEXT, indexed_at TEXT);\n"
            "INSERT INTO profiles VALUES ('account_831', 'owner@example.com', "
            "'2026-01-02T10:00:00Z', '2026-01-03T10:00:00Z');\n"
        )
        idx, observations = self.parse_sql(sql, available="2026-01-01T01:00:00Z")
        obs = observations["account_831"]
        self.assertEqual(obs.seen_at, "2026-01-01T00:00:00Z")
        payload = json.loads(obs.payload)
        self.assertEqual(payload["updated_at"], "2026-01-02T10:00:00Z")
        self.assertEqual(payload["indexed_at"], "2026-01-03T10:00:00Z")
        self.assertEqual(idx.file_available_at["ev_sql"], "2026-01-01T01:00:00Z")
        self.assertTrue(any("updated_at=" in warning for warning in idx.temporal_warnings))

    def test_snapshot_scope_is_authoritative_and_future_row_update_is_diagnosed(self):
        sql = (
            "-- Captured at: 2026-01-01T00:00:00Z\n"
            "CREATE TABLE snapshot_scope (origin_system TEXT, captured_at TEXT);\n"
            "INSERT INTO snapshot_scope VALUES ('account_service', '2026-01-02T00:00:00Z');\n"
            "CREATE TABLE profiles (resource_id TEXT, origin_system TEXT, email TEXT, updated_at TEXT);\n"
            "INSERT INTO profiles VALUES ('account_832', 'account_service', 'owner@example.com', '2026-01-03T00:00:00Z');\n"
        )
        idx, observations = self.parse_sql(sql, available="2026-01-01T12:00:00Z")
        self.assertEqual(observations["account_832"].seen_at, "2026-01-02T00:00:00Z")
        self.assertTrue(any("updated_at=2026-01-03T00:00:00Z" in warning for warning in idx.temporal_warnings))

    def test_offset_timestamp_is_normalized_to_utc(self):
        sql = (
            "-- Captured at: 2026-01-02T10:00:00+02:00\n"
            "CREATE TABLE profiles (resource_id TEXT, email TEXT);\n"
            "INSERT INTO profiles VALUES ('account_833', 'owner@example.com');\n"
        )
        _, observations = self.parse_sql(sql)
        self.assertEqual(observations["account_833"].seen_at, "2026-01-02T08:00:00Z")


if __name__ == "__main__":
    unittest.main()
