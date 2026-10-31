# Engineering retrospective

The most important missed opportunity was to group missing verification operations early. Thirty-five of the 38 missed public steps involved account absence, anonymized analytics or retained security records. Individual-case debugging repeatedly diverted attention from those recurring gaps.

A post-event study of another participant's approach suggested measuring worker-batch timing. An independent experiment using our parser and pre-cutoff explicit account attribution found the known delete inside the 40–80 minute window in 164 of 164 qualifying requests. However, 144 also had a competing resource's delete in the window. Timing alone cannot reliably assign ownership. A future experiment should evaluate additional independent signals, ambiguous cases and held-out records before changing policy.

Karthik's public account of the approach was useful for this post-event comparison. His code was inspected for comparison and is not included or adapted here. His reported results and the study were obtained after our submission.

https://github.com/G26karthik/ghost-data-still-exists

For the next project:

1. Establish the submission contract, runnable demo and release structure on the first day.
2. Track missing operations and unsupported extra operations separately.
3. Prioritize recurring causes by their impact on coverage and safety.
4. Use one integration owner and a shared baseline across reviewers.
5. Record actual commands, metrics and source revisions with every accepted change.
6. Export genuine development sessions throughout the project.
7. Freeze with time reserved for a fresh extraction, setup test and demonstration.

The 123-test suite caught concrete regressions, including policy state leaking between tests, unsafe readback interpretations and attachment-attribution mistakes. Future evaluations also need to measure whether all relevant evidence is found.
