"""Read-only public-sample error analysis for HackerRank Orchestrate.

Run from repository root: python code/diagnose.py
Only reads sample_predictions.csv and dataset/sample_output.csv.
Never writes predictions or uses public labels to infer hidden cases.
"""
from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEYS = ('phase', 'system_id', 'resource_id', 'operation', 'state', 'evidence_id')


def load(path: Path):
    with path.open(encoding='utf-8-sig', newline='') as handle:
        rows = list(csv.DictReader(handle))
    return {r['case_id']: (r['deletion_status'], json.loads(r['steps_json'])) for r in rows}


def fingerprint(step):
    return tuple(str(step.get(k, '')) for k in KEYS)


def render_report(pred, truth):
    unknown = sorted(set(pred) - set(truth))
    missing_cases = sorted(set(truth) - set(pred))
    missed = Counter()
    extras = Counter()
    missed_by_evidence = Counter()
    failures = []
    exact = 0
    status_ok = 0
    for case in sorted(truth):
        actual_status, actual_steps = pred.get(case, ('<MISSING>', []))
        gold_status, gold_steps = truth[case]
        status_ok += (actual_status == gold_status)
        actual_fps = [fingerprint(x) for x in actual_steps]
        gold_fps = [fingerprint(x) for x in gold_steps]
        actual_counter = Counter(actual_fps)
        gold_counter = Counter(gold_fps)
        missing_steps = list((gold_counter - actual_counter).elements())
        extra_steps = list((actual_counter - gold_counter).elements())
        for step in missing_steps:
            missed[step[3]] += 1
            if step[5]:
                missed_by_evidence[step[5]] += 1
        for step in extra_steps:
            extras[step[3]] += 1
        is_exact = (actual_status == gold_status and actual_fps == gold_fps)
        exact += is_exact
        if not is_exact:
            failures.append((case, gold_status, actual_status, missing_steps, extra_steps))

    lines = [
        '# Public sample diagnostics (read-only)',
        '',
        '> This report compares predictions with the **32 published sample labels**.',
        '> It is for evaluation only. Do NOT use these gold labels as runtime predictions.',
        '',
        f'- Cases with correct status: **{status_ok}/{len(truth)}**',
        f'- Cases with exact step sequence and status: **{exact}/{len(truth)}**',
        f'- Cases missing predictions: **{len(missing_cases)}**',
        f'- Extra prediction case IDs: **{len(unknown)}**',
        '',
        '## Missing expected steps by operation',
        '',
        '| Operation | Missing steps |',
        '|---|---:|',
    ]
    lines += [f'| `{k}` | {v} |' for k, v in missed.most_common()]
    lines += ['', '## Extra predicted steps by operation', '', '| Operation | Extra steps |', '|---|---:|']
    lines += [f'| `{k}` | {v} |' for k, v in extras.most_common()]
    lines += ['', '## Evidence IDs most associated with missed steps', '', '| Evidence ID | Missing steps |', '|---|---:|']
    lines += [f'| `{k}` | {v} |' for k, v in missed_by_evidence.most_common(15)]
    lines += ['', '## Case-level differences', '']
    for case, gold_status, actual_status, missing, extra in failures:
        lines += [f'### {case}', '', f'- Expected status: `{gold_status}`; predicted status: `{actual_status}`',
                  f'- Missing steps: **{len(missing)}**; extra steps: **{len(extra)}**', '']
        if missing:
            lines += ['**Missing steps**', '', '| Operation | System | Resource | Evidence |', '|---|---|---|---|']
            lines += [f'| `{s[3]}` | `{s[1]}` | `{s[2]}` | `{s[5]}` |' for s in missing]
        if extra:
            lines += ['', '**Extra steps**', '', '| Operation | System | Resource | Evidence |', '|---|---|---|---|']
            lines += [f'| `{s[3]}` | `{s[1]}` | `{s[2]}` | `{s[5]}` |' for s in extra]
        lines.append('')
    output = '\n'.join(lines)
    return output, {'status_correct': status_ok, 'exact_correct': exact,
                    'missing_by_operation': missed, 'extra_by_operation': extras,
                    'top_missed_evidence': missed_by_evidence,
                    'mismatch_cases': len(failures)}


def main():
    predictions = ROOT / 'sample_predictions.csv'
    gold = ROOT / 'dataset' / 'sample_output.csv'
    if not predictions.exists() or not gold.exists():
        raise SystemExit('Missing sample_predictions.csv or dataset/sample_output.csv. Run python code/main.py --samples first.')
    text, details = render_report(load(predictions), load(gold))
    target = ROOT / 'code' / 'evaluation' / 'diagnostic_report.md'
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding='utf-8')
    print(f'Status correct: {details["status_correct"]}; exact sequences: {details["exact_correct"]}; mismatched cases: {details["mismatch_cases"]}')
    print('Top missing operations:', details['missing_by_operation'].most_common(8))
    print('Top extra operations:', details['extra_by_operation'].most_common(8))
    print('Top evidence for missed steps:', details['top_missed_evidence'].most_common(8))
    print('Full readable report:', target)


if __name__ == '__main__':
    main()
