# Recorded submission evaluation

The frozen October 25, 2026 submission generated 518 predictions. On 32 public samples it achieved 29 correct statuses, 155/155 exact predicted step tuples, 155/193 labelled step recall, 766/1,158 aligned field matches and 8 exact ordered sequences. Public samples informed development. Hidden-test scores are unavailable.

All 123 unit tests passed in normal and reversed order during release verification. The public package fixes a test-only dependency on the excluded dataset. See docs/PUBLICATION_CHECKS.md for the publication check.

Synthetic scenarios cover non-deletion requests, present search records, active data flows, mutation success versus readbacks, conflicting redaction evidence, historical identity ambiguity, timestamp cutoffs and shared attachments. examples/demo.py additionally runs the complete pipeline on a generated fictional profile snapshot.

Full validation retained four INCOMPLETE-without-findings errors in case_46, case_55, case_479 and case_503. Sample validation retained three in case_01, case_02 and case_04. The required output has no explicit uncertainty operation. These remain unresolved limitations.

The frozen output hash is eb26b02607e94ff975173f88346a434154a1718e078abc64f8f78f8f42614ac1. The public package excludes competition inputs, output and the image transcription ledger. Reproducing those recorded metrics requires the original private artifacts.
