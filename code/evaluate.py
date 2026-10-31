"""Compare baseline to PUBLIC sample labels only; never use them for prediction."""
from __future__ import annotations
import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FIELDS = ("phase", "system_id", "resource_id", "operation", "state", "evidence_id")
# Machine-generated metrics: overwritten on every run.
GENERATED_REPORT = ROOT / "code/evaluation/generated_sample_metrics.md"
# Hand-written submission report: this script reads it but NEVER writes it.
MANUAL_REPORT = ROOT / "code/evaluation/evaluation_report.md"


def read_csv(p):
    with p.open(encoding="utf-8-sig", newline="") as f:
        return {r["case_id"]: r for r in csv.DictReader(f)}


def metrics(gold, predictions):
    g, p = read_csv(gold), read_csv(predictions)
    common = set(g).intersection(p)
    status = sum(g[c]["deletion_status"] == p[c]["deletion_status"] for c in common)
    complete_seq = 0
    total_pred_steps = total_gold_steps = correct_steps = total_fields = correct_fields = 0
    failures = []
    for c in sorted(set(g) | set(p)):
        a = json.loads(g[c]["steps_json"]) if c in g else []
        b = json.loads(p[c]["steps_json"]) if c in p else []
        ga = [tuple(x.get(f, "") for f in FIELDS) for x in a]
        pa = [tuple(x.get(f, "") for f in FIELDS) for x in b]
        gold_counter = Counter(ga); pred_counter = Counter(pa)
        correct_steps += sum((gold_counter & pred_counter).values())
        total_pred_steps += len(pa); total_gold_steps += len(ga)
        complete_seq += (c in common and ga == pa)
        for i in range(max(len(a), len(b))):
            for key in FIELDS:
                total_fields += 1
                if i < len(a) and i < len(b) and a[i].get(key) == b[i].get(key):
                    correct_fields += 1
        if c not in common or g[c]["deletion_status"] != p[c]["deletion_status"] or ga != pa:
            failures.append(c)
    precision = correct_steps / total_pred_steps if total_pred_steps else (1.0 if total_gold_steps == 0 else 0.0)
    recall = correct_steps / total_gold_steps if total_gold_steps else 1.0
    return {"sample_cases":len(g), "predictions_present":len(common), "status_correct":status,
            "status_accuracy":status/len(g) if g else 0,
            "step_precision":precision, "step_recall":recall,
            "field_accuracy_aligned_positions":correct_fields/total_fields if total_fields else 0,
            "sequence_exact_cases":complete_seq, "sequence_exact_accuracy":complete_seq/len(g) if g else 0,
            "failed_case_ids":failures}


def write_generated_metrics(m):
    """Write ONLY the machine-generated metrics file; never touch the hand-written report."""
    GENERATED_REPORT.parent.mkdir(parents=True, exist_ok=True)
    lines=["# Generated sample metrics (do not edit)", "",
           "> Written by `python code/evaluate.py` and overwritten on every run. Public-sample metrics only; not hidden-test performance.",
           "> Methodology, custom cases, failure analysis and limitations are in `evaluation_report.md`, which this script never modifies.", "",
           f"- Cases evaluated: **{m['predictions_present']} / {m['sample_cases']}**",
           f"- Status accuracy: **{m['status_accuracy']:.2%}** ({m['status_correct']} correct)",
           f"- Step precision (full exact tuple match, unordered multiset): **{m['step_precision']:.2%}**",
           f"- Step recall (full exact tuple match, unordered multiset): **{m['step_recall']:.2%}**",
           f"- Field accuracy (same position across compared arrays): **{m['field_accuracy_aligned_positions']:.2%}**",
           f"- Sequence exact accuracy: **{m['sequence_exact_accuracy']:.2%}** ({m['sequence_exact_cases']} cases)",
           "", "## Cases whose status or ordered step list differs from the public labels", "",
           ", ".join(m['failed_case_ids']) if m['failed_case_ids'] else "none", ""]
    GENERATED_REPORT.write_text("\n".join(lines), encoding="utf-8")
    return GENERATED_REPORT


def check_manual_report(m):
    """Return warnings if the hand-written report no longer quotes the current metrics (read-only)."""
    if not MANUAL_REPORT.exists():
        return [f"{MANUAL_REPORT.name} not found; the submission requires it."]
    text = MANUAL_REPORT.read_text(encoding="utf-8")
    quoted = {"status accuracy": m["status_accuracy"], "step precision": m["step_precision"],
              "step recall": m["step_recall"], "field accuracy": m["field_accuracy_aligned_positions"],
              "sequence accuracy": m["sequence_exact_accuracy"]}
    return [f"{name} {value:.2%} not found in {MANUAL_REPORT.name}" for name, value in quoted.items() if f"{value:.2%}" not in text]


if __name__ == "__main__":
    g = ROOT/"dataset/sample_output.csv"
    p = ROOT/"sample_predictions.csv"
    if not g.exists() or not p.exists():
        raise SystemExit("Run 'python code/main.py --samples' in the official repository checkout first.")
    m = metrics(g,p)
    print(json.dumps(m, indent=2))
    print("Generated metrics:", write_generated_metrics(m))
    warnings = check_manual_report(m)
    if warnings:
        print(f"WARNING: {MANUAL_REPORT.name} is out of date and was NOT modified. Update it by hand:")
        for w in warnings: print(" -", w)
    else:
        print(f"{MANUAL_REPORT.name} quotes the current metrics (not modified).")
