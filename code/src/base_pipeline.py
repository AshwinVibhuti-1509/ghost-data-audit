#!/usr/bin/env python3
"""
Deterministic Base Pipeline & Evaluator for HackerRank Orchestrate (October 2026).

Designed for zero-LLM-cost execution and local debugging:
1. Loads and validates all official CSV inputs (`deletion_requests.csv`,
   `sample_deletion_requests.csv`, `user_identities.csv`, `user_audit_log.csv`,
   `system_activity.csv`, `deletion_rules.csv`, `evidence_files.csv`).
2. Builds the historical identity graph per case (`email`, `user_id`, `phone`,
   `name`, `email_hash`) respecting the `audit_at` timestamp cutoff.
3. Inventories `dataset/evidence/` files and extracts text from structured/text
   formats (`.json`, `.sql`, `.log`, `.txt`, `.csv`, `.pdf`) locally without API credits.
4. Enforces strict step validation, deterministic sorting, `step_no` numbering,
   and `output.csv` formatting.
5. Evaluates predictions against `sample_output.csv` with case-level, field-level,
   and sequence-level accuracy metrics + per-case diffs for `evaluation_report.md`.
6. Provides a compliant `log.txt` transcript logger matching AGENTS.md Section 5.

Usage:
  python3 base_pipeline.py inventory --dataset-dir ./dataset
  python3 base_pipeline.py trace --dataset-dir ./dataset --case-id case_01 --sample
  python3 base_pipeline.py validate --output-csv ./output.csv --requests-csv ./dataset/deletion_requests.csv
  python3 base_pipeline.py evaluate --pred-csv ./sample_pred.csv --gold-csv ./dataset/sample_output.csv
"""

from __future__ import annotations

import argparse
import csv
import dataclasses
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---------------------------------------------------------------------------
# 1. Official Enums, Operations, and Ordering Specification
# ---------------------------------------------------------------------------

VALID_STATUSES: Set[str] = {"COMPLETE", "INCOMPLETE", "NOT_APPLICABLE"}

PHASE_ORDER: Dict[str, int] = {
    "FINDING": 1,
    "REMEDIATION": 2,
    "VERIFICATION": 3,
}

# Prescribed operation order within each phase and its required state
OPERATION_SPEC: Dict[str, Tuple[str, int, str]] = {
    # Phase 1: FINDING
    "REPORT_REMAINING_RECORD": ("FINDING", 1, "PRESENT"),
    "REPORT_EXPOSED_PII": ("FINDING", 2, "PRESENT"),
    "REPORT_ACTIVE_DATA_FLOW": ("FINDING", 3, "ACTIVE"),
    "REPORT_RESTORE_RISK": ("FINDING", 4, "ACTIVE"),
    # Phase 2: REMEDIATION
    "DISABLE_DATA_FLOW": ("REMEDIATION", 1, "DISABLED"),
    "BLOCK_RESTORE": ("REMEDIATION", 2, "BLOCKED"),
    "DELETE_RECORD": ("REMEDIATION", 3, "ABSENT"),
    "REDACT_RECORD": ("REMEDIATION", 4, "REDACTED"),
    "ANONYMIZE_RECORD": ("REMEDIATION", 5, "ANONYMIZED"),
    # Phase 3: VERIFICATION
    "VERIFY_RECORD_ABSENT": ("VERIFICATION", 1, "ABSENT"),
    "VERIFY_RECORD_PRESENT": ("VERIFICATION", 2, "PRESENT"),
    "VERIFY_RECORD_REDACTED": ("VERIFICATION", 3, "REDACTED"),
    "VERIFY_RECORD_ANONYMIZED": ("VERIFICATION", 4, "ANONYMIZED"),
    "VERIFY_DATA_FLOW_DISABLED": ("VERIFICATION", 5, "DISABLED"),
    "VERIFY_RESTORE_BLOCKED": ("VERIFICATION", 6, "BLOCKED"),
}

STEP_REQUIRED_KEYS: Tuple[str, ...] = (
    "step_no",
    "phase",
    "system_id",
    "resource_id",
    "operation",
    "state",
    "evidence_id",
)


# ---------------------------------------------------------------------------
# 2. Data Structures
# ---------------------------------------------------------------------------

@dataclass
class DeletionRequest:
    case_id: str
    email: str
    requested_at: str
    reported_status: str
    reported_at: str
    audit_at: str
    request_text: str


@dataclass
class UserIdentity:
    user_id: str
    name: str
    email: str
    phone: str
    email_hash: str


@dataclass
class AuditLogEntry:
    audit_id: str
    user_id: str
    event_time: str
    field_name: str
    old_value: str
    new_value: str


@dataclass
class SystemActivity:
    activity_id: str
    event_time: str
    event_type: str
    source_system: str
    target_system: str
    resource_id: str
    reported_result: str
    details: str


@dataclass
class DeletionRule:
    rule_id: str
    data_category: str
    condition: str
    required_action: str


@dataclass
class EvidenceFile:
    file_id: str
    file_path: str
    origin: str
    captured_at: str


@dataclass
class GroundedIdentity:
    case_id: str
    seed_email: str
    audit_at: str
    user_ids: Set[str] = field(default_factory=set)
    emails: Set[str] = field(default_factory=set)
    email_hashes: Set[str] = field(default_factory=set)
    phones: Set[str] = field(default_factory=set)
    names: Set[str] = field(default_factory=set)
    supporting_audit_ids: List[str] = field(default_factory=list)

    def all_search_tokens(self) -> Set[str]:
        tokens: Set[str] = set()
        for collection in (
            self.user_ids,
            self.emails,
            self.email_hashes,
            self.phones,
            self.names,
        ):
            for item in collection:
                cleaned = item.strip()
                if cleaned:
                    tokens.add(cleaned)
        return tokens


# ---------------------------------------------------------------------------
# 3. Timestamp & Hash Utilities
# ---------------------------------------------------------------------------

def parse_iso_ts(ts_str: str) -> Optional[datetime]:
    """Parses an ISO-8601 timestamp string into a UTC-aware datetime."""
    if not ts_str or not ts_str.strip():
        return None
    cleaned = ts_str.strip()
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def is_on_or_before(event_ts: str, cutoff_ts: str) -> bool:
    """Returns True if event_ts <= cutoff_ts (strictly enforces audit_at)."""
    dt_event = parse_iso_ts(event_ts)
    dt_cutoff = parse_iso_ts(cutoff_ts)
    if dt_event is None or dt_cutoff is None:
        return False
    return dt_event <= dt_cutoff


def compute_email_sha256(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# 4. Dataset Repository Loader
# ---------------------------------------------------------------------------

class DatasetRepo:
    """Loads all official CSV files from the dataset directory."""

    def __init__(self, dataset_dir: Path) -> None:
        self.dataset_dir = dataset_dir
        self.identities: List[UserIdentity] = self._load_csv(
            "user_identities.csv", UserIdentity
        )
        self.audit_logs: List[AuditLogEntry] = self._load_csv(
            "user_audit_log.csv", AuditLogEntry
        )
        self.activities: List[SystemActivity] = self._load_csv(
            "system_activity.csv", SystemActivity
        )
        self.rules: List[DeletionRule] = self._load_csv(
            "deletion_rules.csv", DeletionRule
        )
        self.evidence_files: List[EvidenceFile] = self._load_csv(
            "evidence_files.csv", EvidenceFile
        )

    def _load_csv(self, filename: str, cls: Any) -> List[Any]:
        path = self.dataset_dir / filename
        if not path.exists():
            return []
        with path.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            field_names = {fld.name for fld in dataclasses.fields(cls)}
            rows = []
            for row in reader:
                filtered = {k: (v or "").strip() for k, v in row.items() if k in field_names}
                rows.append(cls(**filtered))
            return rows

    def load_requests(self, sample: bool = False) -> List[DeletionRequest]:
        filename = "sample_deletion_requests.csv" if sample else "deletion_requests.csv"
        return self._load_csv(filename, DeletionRequest)


# ---------------------------------------------------------------------------
# 5. Deterministic Intent Pre-Filter (Zero-Cost Heuristic + Ambiguity Flag)
# ---------------------------------------------------------------------------

NON_DELETION_PATTERNS: Sequence[re.Pattern[str]] = [
    re.compile(
        r"\b(export|download|copy of my data|portability|takeout|send me a copy|"
        r"change my email|update my email|update my phone|correct my|"
        r"unsubscribe from marketing|newsletter|promotional emails only|"
        r"stop sending promo|reset my password)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(do not delete|don't delete|keep my account|not asking to delete)\b",
        re.IGNORECASE,
    ),
]

DELETION_PATTERNS: Sequence[re.Pattern[str]] = [
    # English
    re.compile(
        r"\b(delete my account|delete my personal data|delete my profile|erase my data|"
        r"right to be forgotten|remove all my personal|closed my account and deleted|"
        r"privacy deletion request|deleting my account completely|deleted my account|"
        r"purge my data|gdpr erasure|ccpa deletion|" 
        r"erase (?:the|my|this) account|remove (?:my|the) (?:profile|account)|"
        r"account.{0,35}delet|permanent(?:ly)? delet|"
        r"close (?:my|this) account|account clos(?:ed|ure)|"
        r"delete (?:all )?(?:information|data|records)|"
        r"personal.data deletion|remove (?:the|my) personal details)\b",
        re.IGNORECASE,
    ),
    # French / Spanish / German / Portuguese / Italian common GDPR terms
    re.compile(
        r"(suppression de toutes mes donn|supprimer mon compte|effacer mes donn|"
        r"eliminar mi cuenta|borrar mis datos|eliminaci[oó]n de mis datos|"
        r"l[oö]schen sie mein konto|meine daten l[oö]schen|"
        r"excluir minha conta|apagar meus dados|cancellare il mio account)",
        re.IGNORECASE,
    ),
]


def classify_request_intent_heuristic(request_text: str) -> Tuple[str, str]:
    """
    Returns (classification, rationale) where classification is one of:
      - 'AUTHORIZED_DELETION'
      - 'NOT_APPLICABLE'
      - 'NEEDS_LLM_REVIEW'
    """
    text = (request_text or "").strip()
    if not text:
        return ("NOT_APPLICABLE", "Empty request text")

    has_non_del = any(p.search(text) for p in NON_DELETION_PATTERNS)
    has_del = any(p.search(text) for p in DELETION_PATTERNS)

    if has_del and not has_non_del:
        return ("AUTHORIZED_DELETION", "Matched explicit deletion phrasing without negation")
    if has_non_del and not has_del:
        return ("NOT_APPLICABLE", "Matched non-deletion intent (export/update/marketing/negation)")
    return ("NEEDS_LLM_REVIEW", "Ambiguous or mixed phrasing; verify with LLM")


# ---------------------------------------------------------------------------
# 6. Historical Identity Graph Resolver
# ---------------------------------------------------------------------------

def resolve_user_identity(
    req: DeletionRequest,
    identities: Sequence[UserIdentity],
    audit_logs: Sequence[AuditLogEntry],
) -> GroundedIdentity:
    """
    Resolves all current and historical identifiers for a deletion request
    up to `req.audit_at` by traversing `user_identities.csv` and `user_audit_log.csv`.
    """
    seed = req.email.strip().lower()
    grounded = GroundedIdentity(
        case_id=req.case_id,
        seed_email=seed,
        audit_at=req.audit_at,
    )
    if seed:
        grounded.emails.add(seed)
        grounded.email_hashes.add(compute_email_sha256(seed))

    # Filter audit logs strictly by event_time <= audit_at
    valid_logs = [
        log for log in audit_logs if is_on_or_before(log.event_time, req.audit_at)
    ]

    # Fixed-point expansion across user_identities and user_audit_log
    changed = True
    while changed:
        changed = False

        # 1. Check user_identities.csv
        for ident in identities:
            uid = ident.user_id.strip()
            em = ident.email.strip().lower()
            ph = ident.phone.strip()
            eh = ident.email_hash.strip().lower()
            nm = ident.name.strip()

            match = (
                (uid and uid in grounded.user_ids)
                or (em and em in grounded.emails)
                or (eh and eh in grounded.email_hashes)
            )
            if match:
                if uid and uid not in grounded.user_ids:
                    grounded.user_ids.add(uid)
                    changed = True
                if em and em not in grounded.emails:
                    grounded.emails.add(em)
                    grounded.email_hashes.add(compute_email_sha256(em))
                    changed = True
                if eh and eh not in grounded.email_hashes:
                    grounded.email_hashes.add(eh)
                    changed = True
                if ph and ph not in grounded.phones:
                    grounded.phones.add(ph)
                    changed = True
                if nm and nm not in grounded.names:
                    grounded.names.add(nm)
                    changed = True

        # 2. Check user_audit_log.csv (<= audit_at)
        for log in valid_logs:
            uid = log.user_id.strip()
            fld = log.field_name.strip().lower()
            old_v = log.old_value.strip()
            new_v = log.new_value.strip()

            is_linked = uid in grounded.user_ids
            if fld == "email":
                if old_v.lower() in grounded.emails or new_v.lower() in grounded.emails:
                    is_linked = True
            elif fld == "phone":
                if old_v in grounded.phones or new_v in grounded.phones:
                    is_linked = True

            if is_linked:
                if log.audit_id not in grounded.supporting_audit_ids:
                    grounded.supporting_audit_ids.append(log.audit_id)
                if uid and uid not in grounded.user_ids:
                    grounded.user_ids.add(uid)
                    changed = True
                if fld == "email":
                    for val in (old_v.lower(), new_v.lower()):
                        if val and val not in grounded.emails:
                            grounded.emails.add(val)
                            grounded.email_hashes.add(compute_email_sha256(val))
                            changed = True
                elif fld == "phone":
                    for val in (old_v, new_v):
                        if val and val not in grounded.phones:
                            grounded.phones.add(val)
                            changed = True
                elif fld == "name":
                    for val in (old_v, new_v):
                        if val and val not in grounded.names:
                            grounded.names.add(val)
                            changed = True

    return grounded


# ---------------------------------------------------------------------------
# 7. Evidence Inventory & Local Extractor (Zero API Cost)
# ---------------------------------------------------------------------------

TEXT_EXTENSIONS: Set[str] = {".json", ".sql", ".log", ".txt", ".csv", ".md", ".xml", ".yaml", ".yml"}
IMAGE_EXTENSIONS: Set[str] = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".bmp", ".tiff"}


def extract_text_from_evidence_file(full_path: Path) -> Tuple[str, str]:
    """
    Extracts searchable text from a local evidence file without using an LLM.
    Returns (extraction_method, extracted_text).
    """
    if not full_path.exists():
        return ("MISSING_FILE", "")

    ext = full_path.suffix.lower()
    if ext in TEXT_EXTENSIONS:
        try:
            return ("DIRECT_TEXT", full_path.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            return (f"ERROR:{type(exc).__name__}", "")

    if ext == ".pdf":
        # Try pypdf or pdfplumber if installed
        try:
            import pypdf  # type: ignore
            reader = pypdf.PdfReader(str(full_path))
            pages = [page.extract_text() or "" for page in reader.pages]
            joined = "\n".join(pages).strip()
            if joined:
                return ("PYPDF_TEXT", joined)
            return ("NEEDS_OCR_OR_VLM_PDF", "")
        except ImportError:
            return ("NEEDS_PDF_LIB", "")
        except Exception as exc:
            return (f"ERROR:{type(exc).__name__}", "")

    if ext in IMAGE_EXTENSIONS:
        return ("NEEDS_OCR_OR_VLM_IMAGE", "")

    return (f"UNSUPPORTED_EXT:{ext}", "")


def inventory_evidence(dataset_dir: Path, evidence_files: Sequence[EvidenceFile]) -> Dict[str, Any]:
    """Summarizes all evidence files by extension, origin, and local extractability."""
    by_ext: Dict[str, int] = {}
    by_origin: Dict[str, int] = {}
    by_method: Dict[str, int] = {}
    vlm_needed: List[str] = []

    for ev in evidence_files:
        rel = ev.file_path.lstrip("/")
        # Resolve relative to dataset_dir or parent repo root
        cand1 = dataset_dir / rel
        cand2 = dataset_dir.parent / rel
        full_path = cand1 if cand1.exists() else cand2

        ext = Path(rel).suffix.lower() or "<no_ext>"
        by_ext[ext] = by_ext.get(ext, 0) + 1
        by_origin[ev.origin] = by_origin.get(ev.origin, 0) + 1

        method, _ = extract_text_from_evidence_file(full_path)
        by_method[method] = by_method.get(method, 0) + 1
        if method.startswith("NEEDS_"):
            vlm_needed.append(f"{ev.file_id} ({ev.file_path}) [{method}]")

    return {
        "total_evidence_files": len(evidence_files),
        "by_extension": dict(sorted(by_ext.items())),
        "by_origin": dict(sorted(by_origin.items())),
        "by_extraction_method": dict(sorted(by_method.items())),
        "files_needing_ocr_or_vlm": vlm_needed,
    }


# ---------------------------------------------------------------------------
# 8. Deterministic Step Sorting, Renumbering & Validation
# ---------------------------------------------------------------------------

def sort_and_renumber_steps(
    steps: Iterable[Dict[str, Any]],
    keep_empty_evidence_key: bool = True,
) -> List[Dict[str, Any]]:
    """
    Sorts steps strictly by:
      1. Phase order (FINDING -> REMEDIATION -> VERIFICATION)
      2. Prescribed operation order within the phase
      3. system_id (lexicographical)
      4. resource_id (lexicographical)
    and assigns consecutive step_no = 1..N.
    """
    normalized: List[Dict[str, Any]] = []
    for raw in steps:
        op = str(raw.get("operation", "")).strip()
        if op not in OPERATION_SPEC:
            raise ValueError(f"Unknown operation '{op}' in step: {raw}")
        expected_phase, _, expected_state = OPERATION_SPEC[op]
        phase = str(raw.get("phase") or expected_phase).strip()
        state = str(raw.get("state") or expected_state).strip()
        system_id = str(raw.get("system_id", "")).strip()
        resource_id = str(raw.get("resource_id", "")).strip()
        evidence_id = str(raw.get("evidence_id", "")).strip()

        item: Dict[str, Any] = {
            "step_no": 0,
            "phase": phase,
            "system_id": system_id,
            "resource_id": resource_id,
            "operation": op,
            "state": state,
        }
        if keep_empty_evidence_key or evidence_id:
            item["evidence_id"] = evidence_id
        normalized.append(item)

    def _sort_key(s: Dict[str, Any]) -> Tuple[int, int, str, str]:
        op = s["operation"]
        phase_str, op_rank, _ = OPERATION_SPEC[op]
        return (
            PHASE_ORDER[phase_str],
            op_rank,
            s["system_id"],
            s["resource_id"],
        )

    normalized.sort(key=_sort_key)
    for idx, s in enumerate(normalized, start=1):
        s["step_no"] = idx
    return normalized


def validate_case_prediction(
    case_id: str,
    deletion_status: str,
    steps: Sequence[Dict[str, Any]],
) -> List[str]:
    """Returns a list of validation error messages (empty list if 100% valid)."""
    errors: List[str] = []
    if deletion_status not in VALID_STATUSES:
        errors.append(f"{case_id}: Invalid deletion_status '{deletion_status}'")
        return errors

    if deletion_status == "NOT_APPLICABLE":
        if len(steps) != 0:
            errors.append(f"{case_id}: NOT_APPLICABLE must have empty steps [], got {len(steps)} steps")
        return errors

    if len(steps) == 0:
        errors.append(f"{case_id}: {deletion_status} must have at least 1 step")
        return errors

    phases_seen: Set[str] = set()
    for idx, step in enumerate(steps, start=1):
        if step.get("step_no") != idx:
            errors.append(f"{case_id} step {idx}: step_no={step.get('step_no')} != {idx}")

        op = str(step.get("operation", ""))
        if op not in OPERATION_SPEC:
            errors.append(f"{case_id} step {idx}: invalid operation '{op}'")
            continue

        exp_phase, _, exp_state = OPERATION_SPEC[op]
        if step.get("phase") != exp_phase:
            errors.append(
                f"{case_id} step {idx}: operation '{op}' requires phase '{exp_phase}', got '{step.get('phase')}'"
            )
        if step.get("state") != exp_state:
            errors.append(
                f"{case_id} step {idx}: operation '{op}' requires state '{exp_state}', got '{step.get('state')}'"
            )
        if not str(step.get("system_id", "")).strip():
            errors.append(f"{case_id} step {idx}: empty system_id")
        if not str(step.get("resource_id", "")).strip():
            errors.append(f"{case_id} step {idx}: empty resource_id")

        ev_id = str(step.get("evidence_id", "")).strip()
        if exp_phase == "FINDING" and not ev_id:
            errors.append(f"{case_id} step {idx}: FINDING step missing evidence_id")
        if deletion_status == "COMPLETE" and exp_phase == "VERIFICATION" and not ev_id:
            errors.append(f"{case_id} step {idx}: COMPLETE VERIFICATION step missing evidence_id")

        phases_seen.add(exp_phase)

    if deletion_status == "COMPLETE" and phases_seen != {"VERIFICATION"}:
        errors.append(f"{case_id}: COMPLETE case must contain ONLY VERIFICATION steps, found {sorted(phases_seen)}")
    if deletion_status == "INCOMPLETE":
        for req_phase in ("FINDING", "REMEDIATION", "VERIFICATION"):
            if req_phase not in phases_seen:
                errors.append(f"{case_id}: INCOMPLETE case missing '{req_phase}' phase")

    # Verify sort order matches canonical sort
    try:
        resorted = sort_and_renumber_steps(steps, keep_empty_evidence_key=True)
        for s_orig, s_sort in zip(steps, resorted):
            if (
                s_orig.get("phase") != s_sort.get("phase")
                or s_orig.get("operation") != s_sort.get("operation")
                or s_orig.get("system_id") != s_sort.get("system_id")
                or s_orig.get("resource_id") != s_sort.get("resource_id")
            ):
                errors.append(f"{case_id}: Steps are not in canonical sort order")
                break
    except ValueError as exc:
        errors.append(str(exc))

    return errors


# ---------------------------------------------------------------------------
# 9. Evaluation Engine (against sample_output.csv)
# ---------------------------------------------------------------------------

def evaluate_predictions(pred_csv: Path, gold_csv: Path, target_case: Optional[str] = None) -> Dict[str, Any]:
    """
    Computes status accuracy, step tuple precision/recall/F1, and exact sequence match
    between predicted CSV and gold sample_output.csv.
    """
    def _load_output(path: Path) -> Dict[str, Tuple[str, List[Dict[str, Any]]]]:
        data: Dict[str, Tuple[str, List[Dict[str, Any]]]] = {}
        with path.open("r", encoding="utf-8-sig", newline="") as f:
            for row in csv.DictReader(f):
                cid = row["case_id"].strip()
                status = row["deletion_status"].strip()
                steps = json.loads(row["steps_json"] or "[]")
                data[cid] = (status, steps)
        return data

    gold = _load_output(gold_csv)
    pred = _load_output(pred_csv)

    cases = [target_case] if target_case else sorted(gold.keys())
    status_matches = 0
    exact_seq_matches = 0
    tp_steps = 0
    fp_steps = 0
    fn_steps = 0
    case_diffs: List[Dict[str, Any]] = []

    def _step_tuple(s: Dict[str, Any], include_evidence: bool = True) -> Tuple[str, ...]:
        base = (
            str(s.get("phase", "")),
            str(s.get("system_id", "")),
            str(s.get("resource_id", "")),
            str(s.get("operation", "")),
            str(s.get("state", "")),
        )
        if include_evidence:
            return base + (str(s.get("evidence_id", "")),)
        return base

    for cid in cases:
        if cid not in gold:
            continue
        g_status, g_steps = gold[cid]
        p_status, p_steps = pred.get(cid, ("MISSING", []))

        if p_status == g_status:
            status_matches += 1

        g_tuples = [_step_tuple(s) for s in g_steps]
        p_tuples = [_step_tuple(s) for s in p_steps]

        if p_status == g_status and g_tuples == p_tuples:
            exact_seq_matches += 1
        else:
            case_diffs.append({
                "case_id": cid,
                "gold_status": g_status,
                "pred_status": p_status,
                "gold_steps": g_steps,
                "pred_steps": p_steps,
            })

        g_set = set(g_tuples)
        p_set = set(p_tuples)
        tp_steps += len(g_set & p_set)
        fp_steps += len(p_set - g_set)
        fn_steps += len(g_set - p_set)

    total = max(len(cases), 1)
    precision = tp_steps / max(tp_steps + fp_steps, 1)
    recall = tp_steps / max(tp_steps + fn_steps, 1)
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "evaluated_cases": len(cases),
        "status_accuracy": round(status_matches / total, 4),
        "exact_sequence_accuracy": round(exact_seq_matches / total, 4),
        "step_precision": round(precision, 4),
        "step_recall": round(recall, 4),
        "step_f1": round(f1, 4),
        "mismatched_cases": case_diffs,
    }


# ---------------------------------------------------------------------------
# 10. Compliant Transcript Logger (AGENTS.md Section 5)
# ---------------------------------------------------------------------------

class TranscriptLogger:
    """Writes genuine development/agent interaction turns in AGENTS.md format."""

    def __init__(self, log_path: Path, model_id: str, agent_version: str = "1.0.0") -> None:
        self.log_path = log_path
        self.model_id = model_id
        self.agent_version = agent_version
        self._turn = 0

    def _now_iso(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def start_session(self) -> None:
        header = (
            "================================================================================\n"
            f"SESSION START: {self._now_iso()}\n"
            f"MODEL: {self.model_id}\n"
            f"AGENT_VERSION: {self.agent_version}\n"
            "================================================================================\n"
        )
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write(header)

    def log_turn(
        self,
        user_msg: str,
        thought: str,
        tool_calls: Sequence[Tuple[str, Dict[str, Any], str]],
        assistant_msg: str,
    ) -> None:
        self._turn += 1
        lines = [
            "--------------------------------------------------------------------------------",
            f"TURN {self._turn} | {self._now_iso()}",
            "--------------------------------------------------------------------------------",
            "[USER]",
            user_msg.strip(),
            "",
            "[THOUGHT]",
            thought.strip(),
            "",
        ]
        for tool_name, tool_args, tool_result in tool_calls:
            lines.extend([
                "[TOOL_CALL]",
                f"{tool_name}({json.dumps(tool_args, ensure_ascii=False, sort_keys=True)})",
                "",
                "[TOOL_RESULT]",
                tool_result.strip(),
                "",
            ])
        lines.extend([
            "[ASSISTANT]",
            assistant_msg.strip(),
            "",
        ])
        with self.log_path.open("a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")


# ---------------------------------------------------------------------------
# 11. CLI Entrypoint for Immediate Base Work
# ---------------------------------------------------------------------------

def trace_case(repo: DatasetRepo, case_id: str, sample: bool = True) -> Dict[str, Any]:
    """Traces a single case across requests, identities, audit logs, system activity, and evidence."""
    requests = repo.load_requests(sample=sample)
    matches = [r for r in requests if r.case_id == case_id]
    if not matches:
        raise ValueError(f"Case '{case_id}' not found in {'sample_' if sample else ''}deletion_requests.csv")
    req = matches[0]

    intent_label, intent_reason = classify_request_intent_heuristic(req.request_text)
    grounded = resolve_user_identity(req, repo.identities, repo.audit_logs)
    tokens = {t.lower() for t in grounded.all_search_tokens()}

    # Match system_activity rows <= audit_at
    matched_activities: List[Dict[str, str]] = []
    stale_activities_after_audit: List[Dict[str, str]] = []
    for act in repo.activities:
        haystack = f"{act.resource_id} {act.details}".lower()
        if any(tok in haystack for tok in tokens if len(tok) >= 3):
            if is_on_or_before(act.event_time, req.audit_at):
                matched_activities.append(dataclasses.asdict(act))
            else:
                stale_activities_after_audit.append(dataclasses.asdict(act))

    # Match evidence files <= audit_at
    matched_evidence: List[Dict[str, Any]] = []
    for ev in repo.evidence_files:
        if not is_on_or_before(ev.captured_at, req.audit_at):
            continue
        rel = ev.file_path.lstrip("/")
        cand1 = repo.dataset_dir / rel
        cand2 = repo.dataset_dir.parent / rel
        full_path = cand1 if cand1.exists() else cand2
        method, text = extract_text_from_evidence_file(full_path)
        lower_text = text.lower()
        hit_tokens = sorted(tok for tok in tokens if len(tok) >= 3 and tok in lower_text)
        if hit_tokens:
            matched_evidence.append({
                "file_id": ev.file_id,
                "file_path": ev.file_path,
                "origin": ev.origin,
                "captured_at": ev.captured_at,
                "extraction_method": method,
                "matched_identifiers": hit_tokens,
            })

    return {
        "request": dataclasses.asdict(req),
        "heuristic_intent": {"label": intent_label, "reason": intent_reason},
        "grounded_identity": {
            "user_ids": sorted(grounded.user_ids),
            "emails": sorted(grounded.emails),
            "email_hashes": sorted(grounded.email_hashes),
            "phones": sorted(grounded.phones),
            "names": sorted(grounded.names),
            "supporting_audit_ids": grounded.supporting_audit_ids,
        },
        "matched_system_activities_before_audit": matched_activities,
        "ignored_activities_after_audit": stale_activities_after_audit,
        "matched_evidence_files_before_audit": matched_evidence,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="HackerRank Orchestrate Deterministic Base Pipeline")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_inv = sub.add_parser("inventory", help="Inventory dataset CSVs and local evidence extractability")
    p_inv.add_argument("--dataset-dir", type=Path, default=Path("./dataset"))

    p_trace = sub.add_parser("trace", help="Trace a single case end-to-end without LLM calls")
    p_trace.add_argument("--dataset-dir", type=Path, default=Path("./dataset"))
    p_trace.add_argument("--case-id", type=str, required=True)
    p_trace.add_argument("--sample", action="store_true", help="Look up case in sample_deletion_requests.csv")

    p_val = sub.add_parser("validate", help="Validate an output.csv file against schema & sorting rules")
    p_val.add_argument("--output-csv", type=Path, required=True)
    p_val.add_argument("--expected-rows", type=int, default=518)

    p_eval = sub.add_parser("evaluate", help="Evaluate predictions against sample_output.csv")
    p_eval.add_argument("--pred-csv", type=Path, required=True)
    p_eval.add_argument("--gold-csv", type=Path, default=Path("./dataset/sample_output.csv"))
    p_eval.add_argument("--case-id", type=str, default=None)

    args = parser.parse_args(argv)

    if args.cmd == "inventory":
        repo = DatasetRepo(args.dataset_dir)
        inv = inventory_evidence(args.dataset_dir, repo.evidence_files)
        inv["csv_counts"] = {
            "sample_deletion_requests": len(repo.load_requests(sample=True)),
            "deletion_requests": len(repo.load_requests(sample=False)),
            "user_identities": len(repo.identities),
            "user_audit_log": len(repo.audit_logs),
            "system_activity": len(repo.activities),
            "deletion_rules": len(repo.rules),
            "evidence_files": len(repo.evidence_files),
        }
        print(json.dumps(inv, indent=2))
        return 0

    if args.cmd == "trace":
        repo = DatasetRepo(args.dataset_dir)
        result = trace_case(repo, args.case_id, sample=args.sample)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "validate":
        with args.output_csv.open("r", encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != ["case_id", "deletion_status", "steps_json"]:
                print(f"ERROR: Invalid header {reader.fieldnames}", file=sys.stderr)
                return 1
            rows = list(reader)

        all_errors: List[str] = []
        if len(rows) != args.expected_rows:
            all_errors.append(f"Row count mismatch: got {len(rows)}, expected {args.expected_rows}")

        case_ids = [r["case_id"] for r in rows]
        if case_ids != sorted(case_ids):
            all_errors.append("Rows are not sorted ascending by case_id")

        for r in rows:
            try:
                steps = json.loads(r["steps_json"])
            except Exception as exc:
                all_errors.append(f"{r['case_id']}: Invalid JSON in steps_json ({exc})")
                continue
            all_errors.extend(validate_case_prediction(r["case_id"], r["deletion_status"], steps))

        print(json.dumps({"valid": len(all_errors) == 0, "row_count": len(rows), "errors": all_errors}, indent=2))
        return 0 if not all_errors else 1

    if args.cmd == "evaluate":
        report = evaluate_predictions(args.pred_csv, args.gold_csv, target_case=args.case_id)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    return 0


if __name__ == "__main__":
    sys.exit(main())