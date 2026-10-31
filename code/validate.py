"""Validate structure, ordering and evidence references of a candidate output.csv."""
import csv
import json
import sys
from pathlib import Path
from main import ROOT, DATA, ORDER, timestamp


def validate(output=None, sample=False):
    pred_path = Path(output) if output else ROOT / ("sample_predictions.csv" if sample else "output.csv")
    input_path = DATA / ("sample_deletion_requests.csv" if sample else "deletion_requests.csv")
    def rows(path):
        with path.open(encoding="utf-8-sig", newline="") as f:
            return list(csv.DictReader(f))
    targets = rows(input_path)
    results = rows(pred_path)
    sources = rows(DATA / "evidence_files.csv")
    evidence_ids = {x["file_id"] for x in sources}
    evidence_ids.update(x["activity_id"] for x in rows(DATA / "system_activity.csv"))
    evidence_ids.update(x["audit_id"] for x in rows(DATA / "user_audit_log.csv"))
    errs = []
    with pred_path.open(encoding="utf-8-sig", newline="") as f:
        if next(csv.reader(f), []) != ["case_id", "deletion_status", "steps_json"]:
            errs.append("Incorrect CSV header")
    evidence_times = {x["file_id"]: timestamp(x["captured_at"]) for x in sources}
    for name, key in (("system_activity.csv", "activity_id"), ("user_audit_log.csv", "audit_id")):
        evidence_times.update({x[key]: timestamp(x["event_time"]) for x in rows(DATA / name)})
    cutoffs = {x["case_id"]: timestamp(x["audit_at"]) for x in targets}
    expected = [r["case_id"] for r in targets]
    actual = [r["case_id"] for r in results]
    if len(actual) != len(set(actual)): errs.append("Duplicate case_id")
    if len(results) != len(targets): errs.append(f"Rows: expected {len(targets)}, got {len(results)}")
    if actual != sorted(actual): errs.append("Rows are not sorted by case_id")
    if set(actual) != set(expected): errs.append("case_id mismatch; missing=" + str(set(expected) - set(actual)))
    phases = list(ORDER)
    op_to_state = {"REPORT_REMAINING_RECORD":"PRESENT", "REPORT_EXPOSED_PII":"PRESENT", "REPORT_ACTIVE_DATA_FLOW":"ACTIVE", "REPORT_RESTORE_RISK":"ACTIVE", "DISABLE_DATA_FLOW":"DISABLED", "BLOCK_RESTORE":"BLOCKED", "DELETE_RECORD":"ABSENT", "REDACT_RECORD":"REDACTED", "ANONYMIZE_RECORD":"ANONYMIZED", "VERIFY_RECORD_ABSENT":"ABSENT", "VERIFY_RECORD_PRESENT":"PRESENT", "VERIFY_RECORD_REDACTED":"REDACTED", "VERIFY_RECORD_ANONYMIZED":"ANONYMIZED", "VERIFY_DATA_FLOW_DISABLED":"DISABLED", "VERIFY_RESTORE_BLOCKED":"BLOCKED"}
    for row in results:
        cid = row["case_id"]
        try: steps=json.loads(row["steps_json"])
        except (ValueError, TypeError): errs.append(f"{cid}: bad JSON");continue
        if not isinstance(steps,list): errs.append(f"{cid}: steps_json not list");continue
        status = row["deletion_status"]
        if status == "COMPLETE" and not steps: errs.append(f"{cid}: COMPLETE without evidence-backed verification")
        if status not in {"COMPLETE","INCOMPLETE","NOT_APPLICABLE"}: errs.append(f"{cid}: invalid status")
        if status == "NOT_APPLICABLE" and steps: errs.append(f"{cid}: NOT_APPLICABLE must have no steps")
        if status == "INCOMPLETE" and not any(s.get("phase") == "FINDING" for s in steps if isinstance(s,dict)):
            errs.append(f"{cid}: INCOMPLETE without findings (coverage gap)")
        if status == "COMPLETE" and any(s.get("phase") != "VERIFICATION" for s in steps if isinstance(s,dict)):
            errs.append(f"{cid}: COMPLETE with non-verification step")
        prev = (-1,-1,"","")
        identities = set()
        for i,s in enumerate(steps,1):
            if not isinstance(s,dict): errs.append(f"{cid}: nonobject step {i}");continue
            if set(s) != {"step_no","phase","system_id","resource_id","operation","state","evidence_id"}:
                errs.append(f"{cid}: step {i} wrong keys")
            if s.get("step_no") != i: errs.append(f"{cid}: step {i} wrong step_no")
            op,phase = s.get("operation"),s.get("phase")
            if phase not in ORDER or op not in ORDER.get(phase,[]):
                errs.append(f"{cid}: step {i} invalid phase / op");continue
            identity = (phase, op, s.get('system_id'), s.get('resource_id'))
            if identity in identities: errs.append(f"{cid}: step {i} duplicate operation")
            identities.add(identity)
            if s.get("state") != op_to_state[op]: errs.append(f"{cid}: step {i} unexpected state")
            key=(phases.index(phase), ORDER[phase].index(op), s.get("system_id",""), s.get("resource_id",""))
            if key < prev: errs.append(f"{cid}: step {i} ordering error")
            prev=key
            eid = s.get("evidence_id", "")
            if (phase == "FINDING" or status == "COMPLETE") and not eid:
                errs.append(f"{cid}: step {i} missing evidence")
            if status == "INCOMPLETE" and phase != "FINDING" and eid:
                errs.append(f"{cid}: step {i} proposed action should have empty evidence")
            if eid and eid not in evidence_ids: errs.append(f"{cid}: step {i} unknown evidence ID {eid}")
            if eid in evidence_times and cid in cutoffs and evidence_times[eid] > cutoffs[cid]:
                errs.append(f"{cid}: step {i} evidence captured after audit_at")
        required_actions = {
            'REPORT_REMAINING_RECORD': {'DELETE_RECORD'},
            'REPORT_EXPOSED_PII': {'REDACT_RECORD', 'ANONYMIZE_RECORD'},
            'REPORT_ACTIVE_DATA_FLOW': {'DISABLE_DATA_FLOW'},
            'REPORT_RESTORE_RISK': {'BLOCK_RESTORE'},
        }
        required_checks = {
            'DELETE_RECORD':'VERIFY_RECORD_ABSENT', 'REDACT_RECORD':'VERIFY_RECORD_REDACTED',
            'ANONYMIZE_RECORD':'VERIFY_RECORD_ANONYMIZED', 'DISABLE_DATA_FLOW':'VERIFY_DATA_FLOW_DISABLED',
            'BLOCK_RESTORE':'VERIFY_RESTORE_BLOCKED',
        }
        for phase, op, system, resource in identities:
            if phase == 'FINDING' and op in required_actions and not any(
                ('REMEDIATION', action, system, resource) in identities for action in required_actions[op]
            ): errs.append(f"{cid}: {resource} finding lacks remediation")
            if phase == 'REMEDIATION' and op in required_checks:
                if ('VERIFICATION', required_checks[op], system, resource) not in identities:
                    errs.append(f"{cid}: {resource} remediation lacks verification")
                if not any(p == 'FINDING' and sy == system and rid == resource
                           and op in required_actions.get(operation, set())
                           for p, operation, sy, rid in identities):
                    errs.append(f"{cid}: {resource} remediation lacks supporting finding")
    print(f"Validated: {len(results)} rows; {len(errs)} issue(s)")
    for item in errs[:35]:print(" -",item)
    if len(errs)>35:print(f" - ... plus {len(errs)-35} other issues")
    return not errs

if __name__ == "__main__":
    sys.exit(0 if validate(sample="--samples" in sys.argv) else 1)
