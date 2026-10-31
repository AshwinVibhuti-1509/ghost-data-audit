# Ghost Data Still Exists

A Python deletion-audit engine built by Ashwin R Vibhuti with AI-assisted development for HackerRank ORCHESTRATE, October 2026.

A deletion workflow can say **Complete** while a customer profile survives in a replica, support system or export. This project reads captured evidence, resolves current and historical identity links, applies deletion policies, and produces an ordered remediation and verification plan.

The runtime works locally with **zero external model/API calls**. AI assistance was used during development, review and screenshot transcription.

## Try a complete example

Use Python 3.10 or later. From this folder, run:

```bash
python -m pip install -r requirements.txt
python examples/demo.py
python -m unittest discover -s code/tests -v
```

The demo creates fictional data in a temporary directory and runs the production engine. A workflow reports COMPLETE, but a later profile snapshot proves the record remains. The output is INCOMPLETE with three ordered operations:

1. `REPORT_REMAINING_RECORD`, citing the captured profile.
2. `DELETE_RECORD`, proposing remediation.
3. `VERIFY_RECORD_ABSENT`, proposing the final check.

The demo and 123 tests run without the official competition dataset. GitHub Actions is configured to run both on Python 3.10 and 3.12. Local publication checks used Python 3.12; hosted CI results will become available after pushing.

## How the audit works

```mermaid
flowchart TD
    A[Deletion request] --> B[Resolve current and historical identity]
    C[Captured JSON, SQL, logs, PDFs and reviewed images] --> D[Resource observations]
    B --> E[Attribution and audit cutoff checks]
    D --> E
    E --> F[Apply category deletion rules]
    F --> G[Findings, remediation and verification]
    G --> H[Sorted output.csv]
```

The implementation distinguishes operation success from verified state, evaluates file capture and observation times, and uses explicit identifiers and eligible catalog links for attribution. Shared support attachments require special care. Uploading an attachment alone does not establish exclusive ownership.

## Recorded competition results

These are measurements against the 32 public development samples. The samples were used during development, so these figures do not estimate hidden-test accuracy.

| Measure | Frozen submission |
| --- | ---: |
| Correct statuses | 29/32, 90.625% |
| Step precision | 155/155, 100% |
| Step recall | 155/193, 80.31% |
| Exact ordered step sequences | 8/32, 25% |
| Aligned-position field accuracy | 766/1,158, 66.15% |
| Unit tests | 123 passing |
| Full prediction rows | 518 |
| Unresolved full-validator issues | 4 |

The frozen output SHA-256 is `eb26b02607e94ff975173f88346a434154a1718e078abc64f8f78f8f42614ac1`.

## Limitations and lessons

The submission omitted 38 labelled sample steps. Of these, 21 were account-absence checks, 7 analytics-anonymization checks, 7 retained-security-record checks, and 3 attachment-related steps. Anonymous records frequently lacked a proven historical ownership link.

Four full cases were INCOMPLETE without an evidenced finding. The official output language requires findings and a remediation plan for INCOMPLETE. This is a remaining contract limitation. The solver keeps uncertainty internal and does not invent violations to satisfy validation.

Passing unit tests did not establish complete evidence coverage. Earlier measurement of missing operations, clearer ownership of release documentation, and continuous collection of development traces would have improved the process. See [the engineering retrospective](docs/RETROSPECTIVE.md).

## Run with the official data

Obtain participant data through the official challenge repository and place it in `dataset/` beside `code/`:

https://github.com/interviewstreet/hackerrank-orchestrate-october26

```bash
python code/main.py --samples
python code/evaluate.py
python code/main.py
python code/validate.py
```

The competition dataset, predictions, private conversations and dataset-derived image transcription ledger are excluded from this public package. Reproducing the recorded competition metrics requires the original `code/visual_evidence.md` ledger in addition to the dataset. With the ledger absent, the engine may use local Tesseract OCR, and results can differ. The synthetic demo provides a self-contained way to explore the pipeline.

PyMuPDF provides PDF extraction. Poppler's `pdftotext` and Tesseract are optional system utilities. Existing evaluator and diagnostic scripts write their generated reports under `code/evaluation/`.

## Repository contents

- `code/main.py` — frozen prediction engine.
- `code/tests/` — regression and integration tests.
- `code/evaluate.py`, `code/validate.py` — public-sample scoring and structural checks.
- `examples/demo.py` — self-contained synthetic audit.
- `evaluation/` — recorded metrics and runtime usage disclosure.
- `docs/` — publication provenance and engineering lessons.

## Provenance and use

The prediction engine is byte-identical to the submitted version. Public packaging adds the synthetic demo and CI workflow, and isolates one test fixture from the private dataset. The tests and demo were checked locally.

HackerRank owns the challenge and its supplied materials. This repository contains the participant implementation and authored demonstration material. No open-source license is granted in this package. Contact the author before reuse. The publication package includes no code from another participant.
