"""Ghost Data Still Exists: evidence-grounded, API-free baseline.

Usage (from the OFFICIAL repository root): python code/main.py
This baseline does not call an LLM. It is an inspectable, deterministic starting point;
review evaluation metrics before using the resulting output.csv for submission.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "dataset"
OUTPUT = ROOT / "output.csv"

ORDER = {
    "FINDING": ["REPORT_REMAINING_RECORD", "REPORT_EXPOSED_PII", "REPORT_ACTIVE_DATA_FLOW", "REPORT_RESTORE_RISK"],
    "REMEDIATION": ["DISABLE_DATA_FLOW", "BLOCK_RESTORE", "DELETE_RECORD", "REDACT_RECORD", "ANONYMIZE_RECORD"],
    "VERIFICATION": ["VERIFY_RECORD_ABSENT", "VERIFY_RECORD_PRESENT", "VERIFY_RECORD_REDACTED", "VERIFY_RECORD_ANONYMIZED", "VERIFY_DATA_FLOW_DISABLED", "VERIFY_RESTORE_BLOCKED"],
}
# UNKNOWN is internal only; build_steps never serializes it as an output state.
STATES = {"PRESENT", "ABSENT", "REDACTED", "ANONYMIZED", "ACTIVE", "DISABLED", "BLOCKED", "UNKNOWN"}
# The authoritative rule table is loaded from dataset/deletion_rules.csv in run().
# Defaults match the public specification so standalone unit tests also work.
RULE_ACTIONS = {
    "USER_PROFILE":"DELETE", "SECONDARY_IDENTIFIER":"DELETE",
    "SEARCH_INDEX_ENTRY":"DELETE", "CACHE_ENTRY":"DELETE",
    "SUPPORT_MESSAGE":"REDACT", "SUPPORT_ATTACHMENT":"DELETE",
    "ANALYTICS_PROFILE":"ANONYMIZE", "PRODUCT_TELEMETRY":"ANONYMIZE",
    "USER_EXPORT":"DELETE", "MARKETING_PROFILE":"DELETE",
    "EMAIL_DELIVERY_LOG":"REDACT", "SECURITY_AUDIT_LOG":"RETAIN",
    "LEGAL_HOLD_RECORD":"RETAIN", "BACKUP_ARCHIVE":"RETAIN",
    "ACCOUNT_TOMBSTONE":"REDACT",
}
ID_RE = re.compile(r"\b(?:account|analytics|search|cache|support|export|audit_record|backup|data_flow|telemetry|marketing|email_delivery|attachment|tombstone|legal_hold|object)_[a-zA-Z0-9_]+\b")
TIME_RE = re.compile(r"\b20\d{2}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z\b")
KEYVAL_RE = re.compile(r"\b([a-z_]+)=(\"[^\"]*\"|[^\s|]+)")

# These event families describe observations, not merely successful work.  The
# parser also accepts other explicit readback names through the suffix rules
# in classify_log_event(); mutation/workflow completion events fail closed.
READBACK_EVENTS = {
    "record_lookup",
    "analytics_profile_read",
    "analytics_identity_scan",
    "attachment_pii_scan",
    "message_pii_scan",
    "message_read",
    "connector_heartbeat",
    "restore_authorization_completed",
    "restore_candidate_evaluated",
}
DIAGNOSTIC_EVENTS = {
    "connection_acquired", "dependency_retry", "dependency_recovered",
    "cache_lookup", "deletion_marker_check", "certificate_checked",
    "consumer_lag", "disk_latency", "thumbnail_failed", "timer_tick",
    "batch_started",
}
MUTATION_VERBS = {
    "delete", "deletion", "redact", "anonymize", "sync", "create",
    "update", "write", "upsert", "insert", "purge", "remove", "erase",
    "disable", "enable", "upload", "send", "deliver", "dispatch", "export",
    "process", "batch", "refresh", "replay", "revoke", "archive", "rotate",
    "mark", "stop", "cancel", "save", "commit", "migrate", "provision",
    "issue", "execute", "extend", "assign", "replace", "clear", "unlink",
    # Common inflections in action/event names.
    "deleted", "deleting", "redacted", "redacting", "anonymized", "anonymizing",
    "synced", "syncing", "created", "creating", "updated", "updating",
    "written", "writing", "upserted", "inserted", "purged", "removed", "erased",
    "disabled", "enabled", "uploaded", "sent", "delivered", "dispatched",
    "processed", "batched", "refreshed", "replayed", "revoked", "archived",
    "rotated", "marked", "stopped", "cancelled", "canceled", "saved", "committed",
    "migrated", "provisioned", "issued", "executed", "extended", "assigned",
    "replaced", "cleared", "unlinked", "moved",
}
SUCCESS_RESULTS = {"SUCCESS", "SUCCEEDED", "COMPLETED", "COMPLETE", "OK", "ACCEPTED", "QUEUED"}
STATE_RESULT_MAP = {
    "PRESENT": "PRESENT", "FOUND": "PRESENT", "IDENTIFIABLE": "PRESENT", "HIT": "PRESENT",
    "ABSENT": "ABSENT", "NOT_FOUND": "ABSENT", "DELETED": "ABSENT", "MISSING": "ABSENT", "NOT_PRESENT": "ABSENT",
    "REDACTED": "REDACTED", "ANONYMIZED": "ANONYMIZED", "UNKNOWN": "UNKNOWN",
}


def classify_log_event(event):
    """Classify a log event by semantics before inferring resource state.

    An explicit read/check/load wins over an action token (e.g. a read of a
    restore policy). Unrecognized completion events are workflow outcomes, not
    proof of resource state. Routing/diagnostic events never create an
    observation by themselves.
    """
    event = norm(event).replace("-", "_")
    if not event:
        return "unknown"
    if event in READBACK_EVENTS:
        return "readback"
    if event in DIAGNOSTIC_EVENTS:
        return "diagnostic"
    if (re.search(r"(?:^|_)(?:read|lookup|query|fetch|load|inspect|check)_completed$", event)
            or event.endswith(("_loaded", "_read", "_lookup", "_query"))):
        return "readback"
    # Started events are retained only as possible trace context by parse_lines.
    if event.endswith("_started"):
        return "diagnostic"
    tokens = set(event.split("_"))
    if tokens.intersection(MUTATION_VERBS):
        return "mutation"
    if event.endswith(("_completed", "_complete", "_succeeded", "_success", "_finished", "_done")):
        return "mutation"
    if event.endswith(("_retry", "_recovered", "_acquired", "_tick", "_latency", "_lag", "_failed", "_abandoned", "_evaluated")):
        return "diagnostic"
    return "unknown"


def explicit_resource_state(d):
    """Return one unambiguous explicit state token, or empty on conflict."""
    found = set()
    for key in ("result", "record_state", "status", "account_status", "state"):
        value = norm(d.get(key)).upper()
        if value in STATE_RESULT_MAP:
            found.add(STATE_RESULT_MAP[value])
    if len(found) == 1:
        return next(iter(found))
    if len(found) > 1:
        return "UNKNOWN"
    return ""


def _phone_matches(message):
    """Recognize common formatted phones without treating arbitrary IDs as phones.

    Bare national digit strings require phone-related context.  Clearly grouped
    national forms and explicit international (+country-code) forms do not.
    """
    if not isinstance(message, str) or not message:
        return False
    negative_context = re.compile(
        r"\b(?:order|reference|ref|tracking|invoice|ticket|receipt|confirmation|"
        r"case|record|transaction|shipment|booking|account|customer|request|id)"
        r"\s*(?:number|no\.?|#|:|-)?\s*(?:is)?\s*$", re.I)

    patterns = [
        # International phone number. The '+' is the disambiguating signal.
        re.compile(r"(?<![\w])\+\d[\d ().-]{6,}\d(?!\w)"),
        # North American 3-3-4 or (area) 3-4 grouping.
        re.compile(r"(?<!\d)(?:\(\s*\d{3}\s*\)|\d{3})[ .-]\d{3}[ .-]\d{4}(?!\d)"),
        # Common Indian mobile grouping (5+5) and national mobile prefix.
        re.compile(r"(?<!\d)[6-9]\d{4}[ -]\d{5}(?!\d)"),
        # Common national landline/mobile grouping beginning with 0.
        re.compile(r"(?<!\d)0\d{2,4}[ -]\d{3,4}[ -]\d{3,4}(?!\d)"),
    ]
    for pattern in patterns:
        for match in pattern.finditer(message):
            prefix = message[max(0, match.start() - 45):match.start()]
            if negative_context.search(prefix):
                continue
            digits = re.sub(r"\D", "", match.group(0))
            if 8 <= len(digits) <= 15:
                return True

    # Unformatted national numbers are ambiguous; require an explicit phone cue.
    context_number = re.compile(
        r"\b(?:phone|mobile|telephone|tel|call|reach me at|contact me at|"
        r"phone number|mobile number|number is)\D{0,16}([6-9]\d{9})(?!\d)", re.I)
    for match in context_number.finditer(message):
        prefix = message[max(0, match.start(1) - 45):match.start(1)]
        if not negative_context.search(prefix):
            return True
    return False


def _message_contains_email(message):
    return bool(isinstance(message, str) and re.search(
        r"(?<![\w.@+-])[\w.!#$%&'*+/=?^`{|}~-]+@[\w-]+(?:\.[\w-]+)+", message))


def _has_explicit_log_state(d, category):
    """Allow unknown event names only when their payload has state-like evidence."""
    if explicit_resource_state(d):
        return True
    if isinstance(d.get("hits"), dict) and "total" in d["hits"]:
        return True
    if category == "DATA_FLOW" and flag(d.get("enabled")) is not None:
        return True
    if category == "BACKUP_ARCHIVE" and flag(d.get("restore_allowed")) is not None:
        return True
    if (d.get("detector") == "direct_identifier" and d.get("matched_value")):
        return True
    return False


def read_csv(name):
    with (DATA / name).open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def norm(s):
    return str(s or "").casefold().strip()


def parse_instant(s):
    """Parse an ISO timestamp as an aware UTC instant, when possible."""
    if not s:
        return None
    try:
        parsed = datetime.fromisoformat(str(s).strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def timestamp(s):
    if not s:
        return ""
    raw = str(s).strip()
    parsed = parse_instant(raw)
    return parsed.isoformat().replace("+00:00", "Z") if parsed else raw.replace("+00:00", "Z")


def category_for(rid, raw=""):
    explicit = norm(raw).upper()
    categories = {"USER_PROFILE", "SECONDARY_IDENTIFIER", "SEARCH_INDEX_ENTRY", "CACHE_ENTRY", "SUPPORT_MESSAGE", "SUPPORT_ATTACHMENT", "ANALYTICS_PROFILE", "PRODUCT_TELEMETRY", "USER_EXPORT", "MARKETING_PROFILE", "EMAIL_DELIVERY_LOG", "SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD", "BACKUP_ARCHIVE", "ACCOUNT_TOMBSTONE", "DATA_FLOW"}
    if explicit in categories:
        return explicit
    mapping = {"account_": "USER_PROFILE", "search_": "SEARCH_INDEX_ENTRY", "cache_": "CACHE_ENTRY", "support_": "SUPPORT_MESSAGE", "attachment_": "SUPPORT_ATTACHMENT", "object_": "SUPPORT_ATTACHMENT", "analytics_": "ANALYTICS_PROFILE", "telemetry_": "PRODUCT_TELEMETRY", "export_": "USER_EXPORT", "marketing_": "MARKETING_PROFILE", "email_delivery_": "EMAIL_DELIVERY_LOG", "audit_record_": "SECURITY_AUDIT_LOG", "backup_": "BACKUP_ARCHIVE", "data_flow_": "DATA_FLOW", "tombstone_": "ACCOUNT_TOMBSTONE", "legal_hold_": "LEGAL_HOLD_RECORD"}
    return next((v for k, v in mapping.items() if rid.startswith(k)), "")


def system_for(rid, system=""):
    if system and system not in ("unknown", "null"):
        return system
    mapping = {"account_": "account_service", "search_": "search_service", "cache_": "cache_service", "support_": "support_platform", "attachment_": "support_platform", "object_": "object_storage", "analytics_": "analytics_platform", "telemetry_": "analytics_platform", "export_": "export_service", "marketing_": "marketing_platform", "email_delivery_": "email_delivery_service", "audit_record_": "security_service", "backup_": "backup_service", "data_flow_": "integration_service", "tombstone_": "identity_service", "legal_hold_": "legal_service"}
    return next((v for k, v in mapping.items() if rid.startswith(k)), "")


def flag(value):
    """Read Boolean flags from SQLite text ('0'/'1'), JSON, or service logs."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        if norm(value) in ("true", "1", "yes", "enabled", "allowed"):
            return True
        if norm(value) in ("false", "0", "no", "disabled", "blocked"):
            return False
    return None


def infer_state(d, category):
    if not isinstance(d, dict):
        return ""
    event = norm(d.get("event"))
    if event and classify_log_event(event) in ("mutation", "diagnostic"):
        # A successful mutation or a diagnostic observation is not a state readback.
        return ""
    if event and norm(d.get("result")).upper() in SUCCESS_RESULTS and classify_log_event(event) != "readback":
        return ""
    if isinstance(d.get("hits"), dict) and "total" in d["hits"]:
        return "PRESENT" if d["hits"]["total"] else "ABSENT"
    result = norm(d.get("result") or d.get("record_state") or d.get("status") or d.get("account_status") or d.get("state")).upper()
    explicit = explicit_resource_state(d)

    # An account tombstone is a real retained record. Its account_status=DELETED
    # does not mean the tombstone itself is absent.
    if category == "ACCOUNT_TOMBSTONE":
        if d.get("status_code") in (404, "404") or result in ("NOT_FOUND", "ABSENT", "MISSING"):
            return "ABSENT"
        pii_keys = ("name", "full_name", "email", "phone", "email_hash", "requester_email")
        if any(d.get(k) not in (None, "", "null") for k in pii_keys):
            return "PRESENT"
        if any(k in d for k in pii_keys) or result in ("REDACTED", "DELETED", "FOUND", "PRESENT"):
            return "REDACTED"
        return "UNKNOWN"

    # Support-message states require evidence of exposure or affirmative
    # redaction; ordinary prose alone is not proof of either.
    if category in ("SUPPORT_MESSAGE", "EMAIL_DELIVERY_LOG") and isinstance(d.get("message_text"), str):
        message = d["message_text"].strip()
        direct_fields = (
            "email", "phone", "email_hash", "full_name", "name",
            "requester_email", "requester_phone", "requester_name", "customer_email",
        )
        exposed_fields = any(norm(d.get(k)) not in ("", "null", "[redacted]") for k in direct_fields)
        exposed_body = _message_contains_email(message) or _phone_matches(message)
        redacted_marker = norm(message) in ("[redacted]", "[redacted message]", "<redacted>")
        if exposed_body or exposed_fields:
            # Exposure and an explicit absent/redacted/anonymized state conflict.
            # Do not choose the favorable state when the same observation conflicts.
            if explicit in ("REDACTED", "ABSENT", "ANONYMIZED", "UNKNOWN"):
                return "UNKNOWN"
            return "PRESENT"
        if redacted_marker:
            if explicit == "PRESENT":
                return "UNKNOWN"
            return "REDACTED"
        if explicit:
            return explicit
        return "UNKNOWN"

    if d.get("status_code") in (404, "404") or d.get("http_status") in (404, "404") or d.get("rows") in (0, "0") or result in ("NOT_FOUND", "ABSENT", "DELETED", "MISSING", "NOT_PRESENT"):
        return "ABSENT"
    if category == "SUPPORT_ATTACHMENT" and d.get("resource_id") and (
        d.get("file_name") or d.get("filename") or d.get("object_key")
    ):
        return "PRESENT"  # Existence is separate from attribution/sole ownership.
    if category == "DATA_FLOW":
        enabled = flag(d.get("enabled"))
        if enabled is False or result in ("DISABLED", "STOPPED", "INACTIVE"):
            return "DISABLED"
        if enabled is True or result in ("ACTIVE", "ENABLED", "RUNNING"):
            return "ACTIVE"
    if category == "BACKUP_ARCHIVE":
        restore_allowed = flag(d.get("restore_allowed"))
        if restore_allowed is False or result in ("BLOCKED", "RESTORE_BLOCKED"):
            return "BLOCKED"
        if restore_allowed is True or result in ("ACTIVE", "RESTORE_ALLOWED"):
            return "ACTIVE"
    if explicit:
        if explicit == "ACTIVE" and category not in ("DATA_FLOW", "BACKUP_ARCHIVE"):
            return "PRESENT"
        return explicit
    if result in STATES:
        if result == "ACTIVE" and category not in ("DATA_FLOW", "BACKUP_ARCHIVE"):
            return "PRESENT"
        return result
    if result in ("FOUND", "PRESENT", "IDENTIFIABLE", "HIT"):
        return "PRESENT"
    if category in ("ANALYTICS_PROFILE", "PRODUCT_TELEMETRY", "SUPPORT_MESSAGE", "EMAIL_DELIVERY_LOG", "ACCOUNT_TOMBSTONE"):
        # Only classify as treated if relevant direct identifier keys exist.
        pii = ("email", "phone", "email_hash", "full_name", "name", "requester_email", "requester_phone", "customer_email", "customer_reference", "user_id", "subject_reference")
        keys = set(pii).intersection(d)
        if keys:
            direct = {k: d[k] for k in keys if d[k] not in (None, "", "null") and k not in ("customer_reference", "subject_reference", "user_id")}
            if not direct and (category in ("ANALYTICS_PROFILE", "PRODUCT_TELEMETRY")) and not any(d.get(k) not in (None, "", "null") for k in ("customer_reference", "subject_reference", "user_id")):
                return "ANONYMIZED"
            if not direct and category in ("SUPPORT_MESSAGE", "EMAIL_DELIVERY_LOG", "ACCOUNT_TOMBSTONE"):
                return "REDACTED"
    if category == "SECURITY_AUDIT_LOG" and norm(d.get("collection")) == "security_audit_events":
        # Account-event explorer membership is not supplied retention authority.
        if not (any(d.get(k) for k in ("retention_until", "retained_until", "retain_until"))
                or (norm(d.get("event_name")) == "account_deletion_reviewed" and d.get("integrity_seal"))):
            return ""
    if d.get("profile", object()) is None:
        return "ABSENT"
    if any(k in d for k in ("record_json", "email", "subject_reference", "customer_reference", "customer_email", "profile", "records", "document", "owner_email")):
        return "PRESENT"
    return ""


def guess_category(d, rid):
    explicit = d.get("record_type") or d.get("data_category") or d.get("category") or ""
    collection = norm(d.get("collection") or d.get("collection_name"))
    if not explicit:
        if "support_attachments" in collection or "ticket_attachments" in collection: explicit = "SUPPORT_ATTACHMENT"
        if "tombstone" in collection or "deleted_customer_references" in collection: explicit = "ACCOUNT_TOMBSTONE"
        if "legal_hold" in collection: explicit = "LEGAL_HOLD_RECORD"
        if "product_telemetry" in collection: explicit = "PRODUCT_TELEMETRY"
        if "email_delivery" in collection: explicit = "EMAIL_DELIVERY_LOG"
    if rid.startswith("account_") and (norm(d.get("account_status")) in ("tombstone", "deleted_tombstone") or d.get("tombstone") is True):
        explicit = "ACCOUNT_TOMBSTONE"
    return category_for(rid, explicit)


@dataclass(frozen=True)
class Observation:
    resource_id: str
    system_id: str
    category: str
    state: str
    seen_at: str
    evidence_id: str
    payload: str  # compact JSON or extracted text; remains grounded in evidence
    source: str
    linked_at: str = ""


class EvidenceIndex:
    def __init__(self):
        self.records = defaultdict(list)
        self.skipped_files = []
        self.temporal_warnings = []
        self.parsed_files = 0
        self.file_available_at = {}
        self.file_counts = {}
        self.identity_links = []
        self.case_warnings = {}

    def add(self, rid, sys, cat, state, seen, eid, payload, source, linked_at=""):
        if not rid or not any(c.isdigit() for c in rid) or not state or state not in STATES or not seen:
            return
        if not sys:
            sys = system_for(rid)
        if not cat:
            cat = category_for(rid)
        if not sys or not cat:
            return
        if isinstance(payload, (dict, list)):
            payload = json.dumps(payload, ensure_ascii=False, default=str)
        self.records[rid].append(Observation(rid, sys, cat, state, timestamp(seen), eid, str(payload)[:12000], source, timestamp(linked_at)))

    def parse_json(self, path, eid, captured):
        try:
            data = json.loads(path.read_text(encoding="utf-8-sig"))
        except (ValueError, UnicodeError) as exc:
            raise ValueError(f"Invalid JSON evidence: {path.name}") from exc
        def walk(node, ctx, date, source, collection=""):
            if isinstance(node, list):
                for child in node:
                    walk(child, ctx, date, source, collection)
                return
            if not isinstance(node, dict):
                return
            curr_date = node.get("observed_at") or node.get("recorded_at") or node.get("captured_at") or node.get("event_time") or node.get("updated_at") or date
            context = node.get("data_store") or node.get("system") or node.get("system_id") or ctx
            collection = node.get("collection") or collection
            rid = node.get("resource_id")
            if isinstance(rid, str):
                node = dict(node, collection=collection)
                cat = guess_category(node, rid)
                state = infer_state(node, cat)
                self.add(rid, system_for(rid, context), cat, state, curr_date, eid, node, source)
            for k, v in node.items():
                if isinstance(v, (dict, list)):
                    # Nested named service sections provide the system context.
                    service = k if k.endswith("_service") or k.endswith("_platform") else context
                    walk(v, service, curr_date, source, collection)
        walk(data, "", data.get("exported_at", captured) if isinstance(data, dict) else captured, str(path))

    def parse_sql(self, path, eid, captured):
        conn = sqlite3.connect(":memory:")
        try:
            sql = path.read_text(encoding="utf-8-sig")
            # A row's updated_at is not the snapshot time. Prefer an explicit
            # capture header, then per-system snapshot_scope metadata.
            m = re.search(r"--\s*Captured at:\s*(\S+)", sql)
            captured = m.group(1) if m else captured
            conn.executescript(sql)
            tables = [x[0] for x in conn.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
            scopes = {}
            if "snapshot_scope" in tables:
                scopes = dict(conn.execute("SELECT origin_system, captured_at FROM snapshot_scope"))
            for table in tables:
                qtable = '"' + table.replace('"', '""') + '"'
                cursor = conn.execute(f"SELECT * FROM {qtable}")
                cols = [x[0] for x in cursor.description]
                for row in cursor.fetchall():
                    obj = dict(zip(cols, row)); rid = obj.get("resource_id")
                    if not rid:
                        continue
                    details = obj.copy()
                    try:
                        if isinstance(obj.get("record_json"), str):
                            details.update(json.loads(obj["record_json"]))
                    except (ValueError, TypeError):
                        pass
                    cat = guess_category(details, rid)
                    sys = obj.get("origin_system") or details.get("system_id") or system_for(rid)
                    state = infer_state(details, cat)
                    # A SQL row is observed as part of this snapshot. Row-level
                    # observed_at/updated_at/indexed_at describe metadata about
                    # the row; they must not manufacture a later readback.
                    seen = timestamp(scopes.get(sys, captured))
                    snapshot_instant = parse_instant(seen)
                    for field in ("observed_at", "updated_at"):
                        raw_value = details.get(field)
                        row_instant = parse_instant(raw_value)
                        if snapshot_instant and row_instant and row_instant > snapshot_instant:
                            warning = (
                                f"{path.name}:{table}:{rid}: row {field}={raw_value} is later than "
                                f"snapshot observation {seen}; retained snapshot time as seen_at."
                            )
                            if warning not in self.temporal_warnings:
                                self.temporal_warnings.append(warning)
                    self.add(rid, sys, cat, state or "PRESENT", seen, eid, details, f"{path.name}:{table}")
        except (sqlite3.Error, UnicodeError) as exc:
            raise ValueError(f"SQL parse failure {path.name}: {exc}") from exc
        finally:
            conn.close()

    def parse_lines(self, text, eid, captured, source):
        """Join business readbacks, never operation success claims.

        Trace scope is file + service + trace_id. Only a prior, unique start
        may contribute its identity; all subject-key variants are preserved.
        """
        starts = defaultdict(list)
        for line in text.splitlines():
            stamp = TIME_RE.search(line)
            date = stamp.group(0) if stamp else captured
            # Cloud exports escape an inner logfmt message; decode that layer.
            raw_line = line
            cloud = re.search(r'message=("(?:[^"\\]|\\.)*")\s*$', line)
            if cloud:
                try: line = line[:cloud.start()] + ' ' + json.loads(cloud[1])
                except ValueError: pass
            kv = {k: v.strip('"') for k, v in KEYVAL_RE.findall(line)}
            if 'function' in kv:
                kv.setdefault('service', kv['function'])
                trace = re.search(r'requestId=(\S+)', raw_line)
                if trace: kv.setdefault('trace_id', trace[1])
            syslog = re.search(r'<\d+>1\s+\S+\s+(\S+)\s+(\S+)\s+-\s+-', line)
            if syslog:
                kv.setdefault('service', syslog[1]); kv.setdefault('trace_id', syslog[2])
            brace = line.find('{')
            if brace >= 0:
                try:
                    obj = json.loads(line[brace:])
                    if isinstance(obj, dict): kv = obj
                except ValueError:
                    pass
            seg = [x.strip() for x in line.split('|')]
            if len(seg) >= 6 and TIME_RE.fullmatch(seg[0].lstrip('- ').strip()) and seg[1] not in ('DEBUG','INFO','WARN','ERROR','TRACE'):
                d = dict(resource_id=seg[2], record_type=seg[3], result=seg[4], subject_reference=seg[5])
                cat = category_for(seg[2], seg[3])
                self.add(seg[2], seg[1], cat, infer_state(d, cat), date, eid, d, source)
                continue
            if len(seg)>=6 and seg[1] in ('DEBUG','INFO','WARN','ERROR','TRACE'):
                kv.update(service=seg[2],trace_id=seg[3],event=seg[4])
            bracket = re.search(r'\[[A-Z]+\]\s+\[([^]]+)\]\s+\[([^]]+)\]\s+(\w+):',line)
            if bracket:kv.update(service=bracket[1],trace_id=bracket[2],event=bracket[3])
            event = norm(kv.get('event'))
            event_class = classify_log_event(event)
            key = (kv.get('service'), kv.get('trace_id'))
            if event.endswith('_started') and key[1]:
                starts[key].append((date, kv))
                continue
            if event_class in ('mutation', 'diagnostic'):
                continue
            rid = kv.get('resource_id')
            if not rid or not ID_RE.fullmatch(rid): continue
            d = dict(kv)
            if key[1]:
                prior = [v for t,v in starts[key] if t <= date and v.get('resource_id',rid)==rid]
                if len(prior) == 1:
                    for k in ('lookup_key','subject_key','subject_ref','match_key','scan_key','owner_key','correlation_key'):
                        if prior[0].get(k) not in (None,'','null'):d.setdefault(k,prior[0][k])
            # Only explicit readback event types establish state.
            cat = category_for(rid, kv.get('record_type',''))
            if event == 'attachment_pii_scan': cat = 'SUPPORT_ATTACHMENT'
            if event == 'contact_lookup_completed' or event == 'contact_query_completed':
                cat = 'SECONDARY_IDENTIFIER'
            if d.get('detector') == 'direct_identifier' and d.get('matched_value'):
                d['email'] = d['matched_value']
            if cat == 'BACKUP_ARCHIVE' and flag(d.get('eligible')) is True and flag(d.get('deletion_block')) is False:
                d['restore_allowed'] = True
            if event=='restore_authorization_completed' and norm(d.get('decision'))=='deny' and norm(d.get('policy'))=='privacy_deletion':
                d['restore_allowed']=False
            if event=='message_read' and d.get('message_text')=='[REDACTED]':d['result']='REDACTED'
            if event == 'analytics_profile_read' and str(d.get('direct_identifiers')) == '0':
                d['result'] = 'ANONYMIZED'
            if event == 'index_query_completed' and norm(d.get('result')) == 'miss':d['result']='NOT_FOUND'
            if event == 'export_download_check_completed' and flag(d.get('available')) is True:d['result']='FOUND'
            if event == 'audit_record_read_completed' and str(d.get('rows')) == '1':d['result']='FOUND'
            if (event == 'profile_lookup_completed' and d.get('service') == 'account_service' and cat == 'USER_PROFILE'
                    and str(d.get('rows')) == '1' and str(d.get('http_status')) == '200'):
                d['result'] = 'FOUND'
            if (event == 'retained_order_loaded' and d.get('service') == 'legal_service'
                    and cat == 'LEGAL_HOLD_RECORD' and norm(d.get('access')) == 'allowed'):
                d['result'] = 'FOUND'
            if event and event_class == 'unknown' and not _has_explicit_log_state(d, cat):
                continue
            state = infer_state(d, cat)
            if not state and event in ('contact_query_completed','contact_lookup_completed') and str(d.get('rows'))=='1':state='PRESENT'
            sys = d.get('system') or system_for(rid, d.get('service',''))
            if sys == 'support_replica':sys='support_platform'
            self.add(rid, sys, cat, state, date, eid, d, source)

    def load_visual_facts(self, path, eid, captured):
        """Replay reviewed raw-field transcription only for an unchanged source."""
        notes = ROOT / 'code/visual_evidence.md'
        if not notes.exists(): return False
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        used = False
        for line in notes.read_text(encoding='utf8').splitlines():
            cells = [v.strip() for v in line.strip('|').split('|')]
            if len(cells) != 6 or cells[0] != path.name: continue
            if cells[1] != sha:
                self.skipped_files.append('Visual transcription hash mismatch: '+path.name)
                continue
            used = True
            alias,sys,col = cells[2:5]
            raw = json.loads(cells[5]); raw['collection']=col
            rid = alias; seen = captured; linked_at = ""
            if not ID_RE.fullmatch(rid):
                matches = [a for a in (self.identity_links or read_csv('system_activity.csv'))
                           if a.get('event_type')=='LINK_RESOURCE_IDENTITY' and ('('+alias+')') in a['details']]
                if len(matches) != 1:
                    self.skipped_files.append('Unresolved visual alias: '+alias);continue
                link = matches[0]; rid=link['resource_id'];sys=link['target_system']
                linked_at = link['event_time']
            raw['resource_id']=rid
            cat=guess_category(raw,rid)
            if col == 'connector_configurations' and raw.get('events_per_hour',0)>0 and norm(raw.get('mode'))=='continuous':
                raw['enabled']=True
            if col == 'ticket_attachments':raw['result']='FOUND'
            state=infer_state(raw,cat)
            # Archive existence alone is not proof that restoration is enabled.
            if cat=='BACKUP_ARCHIVE' and state=='PRESENT':
                self.skipped_files.append('Restore policy unknown: '+rid)
            if not state:
                self.skipped_files.append('Visual fields insufficient for state: '+rid)
            self.add(rid,sys,cat,state,seen,eid,raw,path.name,linked_at=linked_at)
        return used

    def parse_document(self, text, path, eid, captured):
        self.parse_lines(text,eid,captured,path.name)
        # Document type and direct resource references determine interpretation.
        if 'attachment' in path.stem.lower():
            for rid in set(ID_RE.findall(text)):
                if rid.startswith(('support_','attachment_')):
                    self.add(rid,'support_platform','SUPPORT_ATTACHMENT','PRESENT',captured,eid,text,path.name)
        if 'COMPLIANCE JOURNAL' in text and 'retain until' in text.casefold():
            for rid in set(ID_RE.findall(text)):
                if rid.startswith('audit_record_'):
                    self.add(rid,'security_service','SECURITY_AUDIT_LOG','PRESENT',captured,eid,text,path.name)
        # Resolve document aliases only through an explicit catalog link.
        for a in (self.identity_links or read_csv('system_activity.csv')):
            if a.get('event_type')!='LINK_RESOURCE_IDENTITY':continue
            alias=re.search(r'\(([^)]+)\)',a['details'])
            if alias and len(alias[1])>8 and not ID_RE.fullmatch(alias[1]) and alias[1] in text:
                rid=a['resource_id'];cat=category_for(rid)
                self.add(rid,a['target_system'],cat,'PRESENT',captured,eid,text,path.name,linked_at=a['event_time'])

    def load(self):
        self.identity_links = [a for a in read_csv('system_activity.csv') if a['event_type']=='LINK_RESOURCE_IDENTITY']
        manifest = read_csv("evidence_files.csv")
        for row in manifest:
            p = DATA / row["file_path"]
            if not p.is_file():
                self.skipped_files.append(f"MISSING {p}")
                continue
            eid = row["file_id"]; captured = row["captured_at"]
            before = sum(map(len, self.records.values()))
            self.file_available_at[eid] = timestamp(captured)
            try:
                suffix = p.suffix.lower()
                if suffix == ".json": self.parse_json(p, eid, captured)
                elif suffix == ".sql": self.parse_sql(p, eid, captured)
                elif suffix in (".txt", ".log"): self.parse_lines(p.read_text(encoding="utf-8", errors="replace"), eid, captured, p.name)
                elif suffix == ".pdf":
                    try:
                        import fitz
                        doc = fitz.open(p)
                        text = "\n".join(page.get_text() for page in doc)
                        doc.close()
                    except ImportError:
                        if not shutil.which("pdftotext"):
                            self.skipped_files.append(f"PDF skipped: {p.name}; pip install pymupdf")
                            continue
                        text = subprocess.run(["pdftotext", "-layout", str(p), "-"], capture_output=True, text=True, timeout=35, check=True).stdout
                    self.parse_document(text, p, eid, captured)
                elif suffix in (".png", ".jpg", ".jpeg"):
                    if self.load_visual_facts(p,eid,captured):
                        self.parsed_files += 1
                        self.file_counts[eid] = sum(map(len, self.records.values())) - before
                        continue
                    if not shutil.which("tesseract"):
                        self.skipped_files.append(f"Image skipped (no OCR): {p.name}")
                        continue
                    result = subprocess.run(["tesseract", str(p), "stdout"], capture_output=True, text=True, timeout=35)
                    if result.returncode == 0: self.parse_lines(result.stdout, eid, captured, p.name)
                    else: self.skipped_files.append(f"Image OCR failed: {p.name}")
                else: self.skipped_files.append(f"Unsupported: {p.name}"); continue
                self.parsed_files += 1
                self.file_counts[eid] = sum(map(len, self.records.values())) - before
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                self.skipped_files.append(f"Failed {p.name}: {exc}")
        if self.parsed_files != len(manifest):
            raise RuntimeError(f"Evidence ingestion incomplete ({self.parsed_files}/{len(manifest)} files): "
                               + '; '.join(self.skipped_files))


class IdentityIndex:
    def __init__(self):
        self.identities = {}
        self.email_to_users = defaultdict(set)
        self.known = defaultdict(set)
        for r in read_csv("user_identities.csv"):
            uid = norm(r["user_id"])
            self.identities[uid] = r
            self.known[uid].add(uid)
            for k in ("email", "email_hash", "phone", "name"):
                value = norm(r.get(k))
                if value: self.known[uid].add(value)
            self.email_to_users[norm(r["email"])].add(uid)
        self.audit_by_id = defaultdict(list)
        for a in read_csv("user_audit_log.csv"):
            uid = norm(a["user_id"])
            self.audit_by_id[uid].append(a)
            if a["field_name"] == "email":
                for k in ("old_value", "new_value"):
                    self.email_to_users[norm(a[k])].add(uid)
            for k in ("old_value", "new_value"):
                val = norm(a[k])
                if val: self.known[uid].add(val)

    def resolve(self, email, cutoff):
        # Candidate discovery may inspect the index, but identity attribution must
        # be supported by a snapshot or identity change available by this audit.
        users = set()
        for candidate in self.email_to_users.get(norm(email), set()):
            snapshot = self.identities.get(candidate, {})
            snapshot_match = (norm(snapshot.get("email")) == norm(email)
                              and timestamp(snapshot.get("updated_at")) <= cutoff)
            history_match = any(a["field_name"] == "email"
                                and timestamp(a["event_time"]) <= cutoff
                                and norm(email) in {norm(a["old_value"]), norm(a["new_value"])}
                                for a in self.audit_by_id[candidate])
            if snapshot_match or history_match:
                users.add(candidate)
        if len(users) != 1:
            return "", {norm(email)}
        uid = next(iter(users))
        keys = {norm(email), uid}
        r = self.identities.get(uid, {})
        if timestamp(r.get("updated_at")) <= cutoff:
            for k in ("name", "email", "phone", "email_hash"):
                if r.get(k): keys.add(norm(r[k]))
        for row in self.audit_by_id[uid]:
            if timestamp(row["event_time"]) <= cutoff:
                keys.update(norm(row[k]) for k in ("old_value", "new_value") if row.get(k))
        return uid, keys


def linked(payload, identifiers):
    """Require complete identifier matches (not substring matches).

    A name such as 'Jonas Berg' must NOT match 'Jonas Berglund', and an
    email such as 'a@b.com' must not match 'a@b.com.example'. Linked identities
    should still be verified through all available grounded identifiers.
    """
    content = norm(payload)
    for value in identifiers:
        token = norm(value)
        if not token or len(token) < 4 or token not in content:
            continue
        # Emails have punctuation allowed within the identifier. Reject suffix
        # matches even when a period, plus sign, or hyphen follows the email.
        if "@" in token:
            pattern = r"(?<![\w.@+\-])" + re.escape(token) + r"(?![\w.@+\-])"
        else:
            pattern = r"(?<!\w)" + re.escape(token) + r"(?!\w)"
        if re.search(pattern, content):
            return True
    return False


def intent_is_deletion(text):
    """Classify request semantics, including follow-up deletion audits.

    This is a transparent heuristic, not an LLM classifier. It intentionally
    requires both an erasure/audit expression and an account or personal-data
    subject. Ambiguous cases should be tested separately.
    """
    s = norm(text)
    if not s:
        return False
    # Explicit instructions to keep the account are authoritative, even if the
    # same sentence mentions the word 'delete'.
    negative = (
        "not asking for deletion", "not a request to erase", "no deletion",
        "don't delete", "do not delete", "do not close", "without removing",
        "leave the account active", "leave my profile", "keep the account",
        "keep my account", "continue using the service", "marketing lists only",
        "still need the account", "without deleting", "not requesting deletion",
        "do not erase", "not to delete", "only unsubscribe",
    )
    if any(v in s for v in negative):
        return False
    if any(v in s for v in ("unsubscribe", "opt out", "marketing emails only", "newsletter only")) and not re.search(r"\b(?:delet(?:e|ed|ing|ion)|eras(?:e|ed|ing|ure)|clos(?:e|ed|ing))\b.{0,45}\b(?:account|profile|personal data)\b", s):
        return False
    # Actions include all major inflections: delete/deleted/deleting/deletion,
    # erase/erased/erasing/erasure, and remove/removed/removing/removal.
    english_action = bool(re.search(
        r"\b(?:delet(?:e|ed|ing|ion|ions)|eras(?:e|ed|ing|ure)|"
        r"remov(?:e|ed|ing|al)|purge|purged|purging|"
        r"clos(?:e|ed|ing)|permanent(?:ly)?)\b", s
    ))
    subject = bool(re.search(
        r"\b(?:account|profile|personal|data|records?|search results?|"
        r"information|name|contact details|identifiers?|privacy|tombstone)\b", s
    ))
    if english_action and subject:
        return True
    # Deletion audit follow-ups: request verifies that a *prior* removal worked.
    if subject and re.search(r"\b(?:check|verify|confirm|audit|inspect)\b", s) and re.search(
        r"\b(?:gone|still existed|already been removed|no longer identify|"
        r"cannot identify|request failed|fully removed)\b", s
    ):
        return True
    # Other languages seen in the public samples. These must be validated on
    # non-deletion multilingual requests before trusting generalization.
    multilingual = (
        "suppression", "supprimer", "effacer", "eliminar", "eliminación",
        "eliminacion", "borrar", "löschen", "löschung", "exclusão",
        "exclusao", "apagar", "cancellare", "eliminare", "削除", "消去",
        "删除", "刪除", "삭제",
    )
    return any(token in s for token in multilingual)


def action_for(category, state):
    """Translate the supplied category policy into a candidate remediation.

    These rules describe the normal action when the source's condition applies.
    Conditional legal holds / support conversation context still require review.
    """
    if category == "DATA_FLOW":
        return "DISABLE_DATA_FLOW" if state == "ACTIVE" else ""
    if category == "BACKUP_ARCHIVE":
        # Policy retains backup archives provided restore access is blocked.
        return "BLOCK_RESTORE" if state == "ACTIVE" else ""
    required = RULE_ACTIONS.get(category, "")
    if required == "DELETE" and state == "PRESENT": return "DELETE_RECORD"
    if required == "REDACT" and state == "PRESENT": return "REDACT_RECORD"
    if required == "ANONYMIZE" and state == "PRESENT": return "ANONYMIZE_RECORD"
    # Records under retention cannot be deleted without proving retention expired.
    return ""


def verification_for(cat, state, remediation):
    if remediation == "DELETE_RECORD": return "VERIFY_RECORD_ABSENT"
    if remediation == "REDACT_RECORD": return "VERIFY_RECORD_REDACTED"
    if remediation == "ANONYMIZE_RECORD": return "VERIFY_RECORD_ANONYMIZED"
    if remediation == "DISABLE_DATA_FLOW": return "VERIFY_DATA_FLOW_DISABLED"
    if remediation == "BLOCK_RESTORE": return "VERIFY_RESTORE_BLOCKED"
    if cat == "DATA_FLOW": return "VERIFY_DATA_FLOW_DISABLED" if state == "DISABLED" else ""
    if cat == "BACKUP_ARCHIVE": return "VERIFY_RESTORE_BLOCKED" if state == "BLOCKED" else ""
    if cat in ("SECURITY_AUDIT_LOG", "LEGAL_HOLD_RECORD"): return "VERIFY_RECORD_PRESENT" if state == "PRESENT" else ""
    if cat in ("SUPPORT_MESSAGE", "EMAIL_DELIVERY_LOG", "ACCOUNT_TOMBSTONE"):
        return "VERIFY_RECORD_REDACTED" if state == "REDACTED" else "VERIFY_RECORD_ABSENT" if state == "ABSENT" else ""
    if cat in ("ANALYTICS_PROFILE", "PRODUCT_TELEMETRY"):
        return "VERIFY_RECORD_ANONYMIZED" if state == "ANONYMIZED" else "VERIFY_RECORD_ABSENT" if state == "ABSENT" else ""
    return "VERIFY_RECORD_ABSENT" if state == "ABSENT" else ""


def build_steps(observations):
    # Sort and renumber after all operations are decided.
    steps = []
    findings = {"DELETE_RECORD": "REPORT_REMAINING_RECORD", "REDACT_RECORD": "REPORT_EXPOSED_PII", "ANONYMIZE_RECORD": "REPORT_EXPOSED_PII", "DISABLE_DATA_FLOW": "REPORT_ACTIVE_DATA_FLOW", "BLOCK_RESTORE": "REPORT_RESTORE_RISK"}
    for o in observations:
        act = action_for(o.category, o.state)
        if act:
            steps.append(("FINDING", findings[act], o, o.evidence_id))
            steps.append(("REMEDIATION", act, o, ""))
        ver = verification_for(o.category, o.state, act)
        if ver: steps.append(("VERIFICATION", ver, o, "" if act else o.evidence_id))
    incomplete = any(s[0] == "FINDING" for s in steps) or any(
        not action_for(o.category, o.state) and not verification_for(o.category, o.state, "")
        for o in observations
    )
    if incomplete:
        steps = [(p, op, o, ev if p == "FINDING" else "") for p, op, o, ev in steps]
    seen = set(); ordered = []
    for p, op, o, eid in sorted(steps, key=lambda x: (list(ORDER).index(x[0]), ORDER[x[0]].index(x[1]), x[2].system_id, x[2].resource_id)):
        ident = (p, op, o.system_id, o.resource_id)
        if ident in seen: continue
        seen.add(ident)
        st = {"REPORT_REMAINING_RECORD": "PRESENT", "REPORT_EXPOSED_PII": "PRESENT", "REPORT_ACTIVE_DATA_FLOW": "ACTIVE", "REPORT_RESTORE_RISK": "ACTIVE", "DISABLE_DATA_FLOW": "DISABLED", "BLOCK_RESTORE": "BLOCKED", "DELETE_RECORD": "ABSENT", "REDACT_RECORD": "REDACTED", "ANONYMIZE_RECORD": "ANONYMIZED", "VERIFY_RECORD_ABSENT": "ABSENT", "VERIFY_RECORD_PRESENT": "PRESENT", "VERIFY_RECORD_REDACTED": "REDACTED", "VERIFY_RECORD_ANONYMIZED": "ANONYMIZED", "VERIFY_DATA_FLOW_DISABLED": "DISABLED", "VERIFY_RESTORE_BLOCKED": "BLOCKED"}[op]
        ordered.append({"step_no": len(ordered)+1, "phase": p, "system_id": o.system_id, "resource_id": o.resource_id, "operation": op, "state": st, "evidence_id": eid})
    return ("INCOMPLETE" if incomplete else "COMPLETE"), ordered


def attachment_fields(payload, resource_id):
    """Read canonical record_json metadata without promoting uploader/prose."""
    try:
        fields = json.loads(payload) if isinstance(payload, str) else payload
    except (ValueError, TypeError):
        return {}
    if not isinstance(fields, dict): return {}
    fields = dict(fields)
    if fields.get('resource_id', resource_id) != resource_id:
        return {'shared': True}  # Metadata for another resource cannot authorize deletion.
    nested = fields.get('record_json')
    if nested:
        try:
            nested = json.loads(nested) if isinstance(nested, str) else nested
        except (ValueError, TypeError):
            nested = None
        if isinstance(nested, dict) and nested.get('resource_id', resource_id) == resource_id:
            for key in ('subject_reference', 'customer_reference', 'customer_email', 'owner_email',
                        'exclusive_subject_reference', 'belongs_only_to_subject', 'shared',
                        'shared_with', 'subject_references', 'other_subjects'):
                if key in nested:
                    if key in fields and fields[key] != nested[key]:
                        fields['shared'] = True  # conflicting canonical ownership is unresolved
                    else:
                        fields[key] = nested[key]
    return fields


def attachment_conflicts(fields, identifiers):
    if flag(fields.get('shared')) is True or flag(fields.get('belongs_only_to_subject')) is False:
        return True
    for key in ('shared_with', 'subject_references', 'other_subjects'):
        values = fields.get(key, [])
        if not isinstance(values, list): values = [values]
        if any(norm(v) and norm(v) not in identifiers for v in values): return True
    for key in ('subject_reference', 'exclusive_subject_reference', 'customer_reference', 'customer_email', 'owner_email'):
        if fields.get(key) and norm(fields[key]) not in identifiers: return True
    return False


def attachment_belongs_only_to_subject(observation, identity_links, uid, identifiers, cutoff):
    """Establish rule_06 from explicit ownership or a personal request form.

    Form ownership is a bounded semantic inference from the document's purpose,
    named customer and resource/ticket provenance, not from uploader alone.
    """
    fields = attachment_fields(observation.payload, observation.resource_id)
    links = [a for a in identity_links if a.get('resource_id') == observation.resource_id
             and a.get('event_type') == 'LINK_RESOURCE_IDENTITY'
             and timestamp(a.get('event_time')) and timestamp(a['event_time']) <= cutoff]
    catalog_fields = [attachment_fields(a.get('details', ''), observation.resource_id) for a in links]
    all_fields = [fields] + catalog_fields
    descriptions = [observation.payload] + [a.get('details', '') for a in links]
    shared = r'\b(?:shared (?:ownership|document|attachment)|joint (?:owners?|request)|multiple (?:subjects|customers)|belongs to both)\b'
    if any(attachment_conflicts(f, identifiers) for f in all_fields) or any(re.search(shared, norm(s)) for s in descriptions):
        return False
    subjects = fields.get('subject_references')
    if isinstance(subjects, list) and any(norm(s) not in identifiers for s in subjects):
        return False
    assertions = []
    for a in links:
        match = re.search(r'\bbelongs only to\s+(.+?)(?:;|\n|$)', a.get('details', ''), re.I)
        if match and a.get('source_system') == 'data_catalog': assertions.append(match[1])
    # Conflicting catalog ownership is not resolved by picking a favorable row.
    if any(not linked(s, identifiers) for s in assertions): return False
    if any(any(norm(owner) != uid for owner in re.findall(r'\buser_[\w]+\b', s, re.I))
           for s in assertions): return False
    if any(any(norm(e) not in identifiers for e in re.findall(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', a)) for a in assertions): return False
    if assertions: return True
    if any(f.get('statement_type') == 'ATTACHMENT_OWNERSHIP' and (flag(f.get('belongs_only_to_subject')) is True or (bool(uid) and norm(f.get('exclusive_subject_reference')) == uid)) and linked(json.dumps(f), identifiers) for f in catalog_fields): return True
    if flag(fields.get('belongs_only_to_subject')) is True:
        return True
    if uid and norm(fields.get('exclusive_subject_reference')) == uid:
        return True
    if fields: return False  # A bare subject_reference/uploader is insufficient.
    text = norm(observation.payload)
    # Customer-authored personal correction forms differ from shared support
    # conversations and generic uploads. Require the artifact and ticket binding.
    purpose = 'delivery address correction request' in text or 'personal information correction request' in text
    ref = re.search(r'\bsupport reference\s+(cs-[\w-]+)\s*/\s*' + re.escape(observation.resource_id) + r'\b', text)
    email_tokens = re.findall(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', text)
    customer_section = text.split('customer request', 1)[-1].split('attachment properties', 1)[0]
    named_emails = re.findall(r'(?m)^\s*([\w.+-]+@[\w-]+(?:\.[\w-]+)+)\s*$', customer_section)
    return bool(purpose and named_emails and 'customer request' in text and 'uploader customer' in text
                and 'attachment properties' in text and ref
                and re.search(r'\bticket\s+' + re.escape(ref[1]) + r'\b', text)
                and email_tokens and all(norm(e) in identifiers for e in email_tokens))


def audit_case(case, index, identities):
    if not intent_is_deletion(case["request_text"]): return {"case_id": case["case_id"], "deletion_status": "NOT_APPLICABLE", "steps_json": "[]"}
    cutoff = timestamp(case["audit_at"])
    requested = timestamp(case.get("requested_at"))
    uid, identifiers = identities.resolve(case["email"], cutoff)
    matched = {}
    warnings = []
    for rid, obs in index.records.items():
        eligible = [
            o for o in obs
            if o.seen_at <= cutoff
            and index.file_available_at.get(o.evidence_id, "9999") <= cutoff
            and (not o.linked_at or o.linked_at <= cutoff)
        ]
        if not eligible: continue
        # Identity link can be established by an earlier observation, even when later
        # records have been successfully anonymized or redacted.
        def attributable(o):
            if o.category != 'SUPPORT_ATTACHMENT':
                return linked(o.payload, identifiers)
            payload = attachment_fields(o.payload, o.resource_id)
            if not payload:
                return attachment_belongs_only_to_subject(o, [], uid, identifiers, cutoff)
            # Recognized subject metadata only; filenames, free prose and uploader
            # are not identity fields. Scan matches establish association, not exclusivity.
            subject_keys = ('subject_reference', 'customer_reference', 'customer_email',
                            'owner_email', 'exclusive_subject_reference', 'matched_value', 'scan_key')
            return any(linked(str(payload.get(k, '')), identifiers) for k in subject_keys)
        direct_link = any(attributable(o) for o in eligible)
        catalog_link = any(a['resource_id']==rid and timestamp(a['event_time'])<=cutoff and linked(a['details'],identifiers) for a in index.identity_links)
        if not (direct_link or catalog_link):
            if any(o.category == 'SUPPORT_ATTACHMENT' and linked(o.payload, identifiers) for o in eligible):
                warnings.append(f'{rid}: uploader association does not establish attachment subject or sole ownership.')
            continue
        post_request = [o for o in eligible if not requested or o.seen_at >= requested]
        if not post_request:
            warnings.append(f'{rid}: attributable historical resource has no post-request state verification.')
            continue
        # Prefer the latest observed state. If the same instant contains primary
        # and replica disagreement, prefer an exposed state over absence.
        state_rank = {"PRESENT": 6, "ACTIVE": 6, "REDACTED": 4, "ANONYMIZED": 4, "DISABLED": 3, "BLOCKED": 3, "ABSENT": 1}
        latest = max(post_request, key=lambda o: (o.seen_at, state_rank.get(o.state, 0), o.evidence_id))
        if latest.category == 'SUPPORT_ATTACHMENT' and latest.state == 'PRESENT':
            exclusive = attachment_belongs_only_to_subject(latest, index.identity_links, uid, identifiers, cutoff)
            if not exclusive:
                warnings.append(f'{rid}: attachment exists and is attributable, but exclusive ownership required by rule_06 is unproved.')
                continue
        matched[rid] = latest
    # A timestamp near reported_at, or a matching numeric ID suffix, does not
    # prove ownership. V4's proximity and user_N -> account_N guesses were
    # removed. An explicit historical payload or catalog edge is required.
    status, steps = build_steps(list(matched.values()))
    # No grounded evidence does not prove compliance. Flag as incomplete rather
    # than assert deletion, while making uncertainty visible in console metrics.
    if not matched:
        status = "INCOMPLETE"
        warnings.append('No attributable state evidence available by audit_at; do not invent findings.')
    for o in matched.values():
        if not action_for(o.category,o.state) and not verification_for(o.category,o.state,''):
            warnings.append(f'{o.resource_id}: state {o.state} does not establish the required policy outcome ({o.category}).')
    if not steps and status == 'COMPLETE':
        status='INCOMPLETE'
        warnings.append('No evidence-backed verification; COMPLETE is not supported.')
    if warnings:
        # An unrelated compliant record cannot resolve a known coverage gap.
        # Keep only supported observations; UNKNOWN is never an output state.
        status = 'INCOMPLETE'
        for step in steps:
            if step['phase'] != 'FINDING': step['evidence_id'] = ''
        index.case_warnings[case['case_id']]=warnings
    return {"case_id": case["case_id"], "deletion_status": status, "steps_json": json.dumps(steps, separators=(",", ":"), ensure_ascii=False)}


def run(input_file="deletion_requests.csv", outfile=OUTPUT, write_reports=False):
    global RULE_ACTIONS
    rule_rows = read_csv("deletion_rules.csv")
    if not rule_rows:
        raise RuntimeError("Missing deletion_rules.csv: refuse to infer policy silently")
    RULE_ACTIONS = {r["data_category"]:r["required_action"] for r in rule_rows}
    identities = IdentityIndex()
    evidence = EvidenceIndex(); evidence.load()
    requests = read_csv(input_file)
    results = [audit_case(r, evidence, identities) for r in requests]
    results.sort(key=lambda r: r["case_id"])
    outfile.parent.mkdir(parents=True, exist_ok=True)
    with outfile.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["case_id", "deletion_status", "steps_json"])
        writer.writeheader(); writer.writerows(results)
    from collections import Counter
    print(f"Parsed evidence: {evidence.parsed_files} files; observed {len(evidence.records)} resources")
    if evidence.skipped_files:
        print("Evidence ingestion warnings:")
        for s in evidence.skipped_files[:20]: print(" -", s)
    if evidence.temporal_warnings:
        print("SQL temporal warnings (snapshot time retained):")
        for s in evidence.temporal_warnings[:20]: print(" -", s)
        if len(evidence.temporal_warnings) > 20:
            print(f" - ... plus {len(evidence.temporal_warnings) - 20} other temporal warning(s)")
    print(f"Wrote {len(results)} rows to {outfile}: {dict(Counter(r['deletion_status'] for r in results))}")
    print(f'Unresolved case warnings: {len(evidence.case_warnings)}')
    for cid, warnings in sorted(evidence.case_warnings.items()):
        print(f' - {cid}: ' + '; '.join(warnings))
    if not write_reports:
        return results
    report = ROOT / 'code/evaluation' / ('sample_coverage.md' if input_file.startswith('sample') else 'coverage_report.md')
    report.parent.mkdir(parents=True,exist_ok=True)
    lines=['# Evidence coverage and unresolved cases','',f'Processed {len(requests)} requests; {len(evidence.case_warnings)} have explicit unresolved-state warnings.','',
           'No model API calls. This deterministic runtime uses reviewed, hash-checked screenshot transcriptions. Timestamp-only ownership and numeric ID crosswalks are disabled.','',
           '## Unresolved cases','']
    for cid, warnings in sorted(evidence.case_warnings.items()):
        lines += [f'### {cid}',''] + ['- '+w for w in warnings]+['']
    lines += ['## Ingestion warnings',''] + ['- '+w for w in evidence.skipped_files]+['','## Extracted observations per source','','| Evidence | Observations |','|---|---:|']
    lines += [f'| {k} | {v} |' for k,v in sorted(evidence.file_counts.items())]
    report.write_text('\n'.join(lines)+'\n',encoding='utf8')
    print(f'Unresolved case warnings: {len(evidence.case_warnings)}; see {report}')
    return results


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples", action="store_true", help="Generate sample predictions for evaluation only")
    ap.add_argument("--write-coverage-report", action="store_true", help="Explicitly update the Markdown coverage report")
    ns = ap.parse_args()
    run("sample_deletion_requests.csv" if ns.samples else "deletion_requests.csv", ROOT / ("sample_predictions.csv" if ns.samples else "output.csv"), write_reports=ns.write_coverage_report)
