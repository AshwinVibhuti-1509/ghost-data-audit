# Ghost Data Audit

![Project illustration](docs/media/banner.svg)

**Deletion completed is not deletion verified.**

Python · Evidence adjudication · Identity resolution · Compliance-oriented audit

A deletion workflow may report success while a record still exists in a replica, export or support system. Ghost Data Audit evaluates captured evidence and produces an ordered plan for remediation and verification.

Built for HackerRank ORCHESTRATE (October 2026) with AI-assisted development. The runtime makes no external model or API calls.

## How it works

```mermaid
flowchart LR
    A[Captured evidence] --> B[Identity and attribution]
    B --> C[Temporal eligibility]
    C --> D[Deletion policy]
    D --> E[Findings]
    E --> F[Ordered remediation and verification]
```

The engine distinguishes reported operation success from verified resource state. It checks evidence capture and observation times and resolves eligible current or historical identity links before applying deletion rules. Shared attachments and anonymous records require sufficient ownership evidence.

## Run a self-contained investigation

Python 3.10 or newer:

```bash
python -m pip install -r requirements.txt
python examples/demo.py
python -m unittest discover -s code/tests -v
```

The demo constructs fictional evidence of a surviving profile after a deletion workflow reports completion. Expected output: `INCOMPLETE`, followed by `REPORT_REMAINING_RECORD`, `DELETE_RECORD` and `VERIFY_RECORD_ABSENT`. The latter operations are proposals, not actual deletions.

## Recorded competition evidence

The original submission was evaluated on 32 public development samples used during development. These figures do not estimate hidden-test performance.

| Measure | Frozen submission |
|---|---:|
| Correct statuses | 29/32 (90.625%) |
| Step precision | 155/155 |
| Step recall | 155/193 |
| Exact ordered sequences | 8/32 |
| Aligned-position field accuracy | 766/1,158 |
| Recorded passing unit tests | 123 |
| Full prediction rows | 518 |
| Unresolved full-validator issues | 4 |

Frozen output SHA-256: `eb26b02607e94ff975173f88346a434154a1718e078abc64f8f78f8f42614ac1`.

## Repository map

| Path | Purpose |
|---|---|
| `code/main.py` | Frozen prediction engine |
| `code/tests/` | Regression and integration checks |
| `code/evaluate.py`, `code/validate.py` | Sample evaluation and structural checks |
| `examples/demo.py` | Synthetic, dataset-independent demo |
| `evaluation/` | Recorded measurements and runtime disclosure |
| `docs/` | Publication provenance and engineering lessons |

CI is configured for Python 3.10 and 3.12. Local checks are not evidence of a current hosted run.

## Reproduce with competition data

Obtain the authorized participant dataset from the [official challenge repository](https://github.com/interviewstreet/hackerrank-orchestrate-october26). Place it in `dataset/` beside `code/` and follow the original evaluation workflow:

```bash
python code/main.py --samples
python code/evaluate.py
python code/main.py
python code/validate.py
```

The private dataset, prediction artifacts, conversations and dataset-derived transcription ledger are excluded. Exact competition reproduction requires the original ledger; without it, optional Tesseract OCR may give different results. PyMuPDF is used for PDF extraction; Poppler and Tesseract are optional system utilities.

## Limitations and provenance

Thirty-eight labelled sample steps were missed, primarily account-absence, analytics-anonymization, retained-security-record and attachment checks. Four full cases remained structurally incomplete without an evidenced finding. The engine does not invent violations to resolve uncertainty. Read the [engineering retrospective](docs/RETROSPECTIVE.md) for the lessons learned.

The prediction engine is preserved from the submitted version. Public packaging adds a fictional demo, CI and isolated test fixtures. AI assistance supported development, review and image transcription. HackerRank retains ownership of challenge materials; no new open-source license is granted for this package.
