# Row gpu-evidence (#2835): acceptance

Row text (docs/SPEC.md:162): An evidence format for confidential GPU
attestation reports, verified against the GPU vendor root and bound to the
confidential VM's report. Acceptance: a recorded GPU report bound to a VM
report verifies and yields `gpu-confidential` claims; an unbound report is
refused.

Main at d4d4ea932 carries no GPU evidence code (no `gpu-confidential`, no
SPDM measurement parser, no GPU vendor root handling).

| # | Item | Status | Evidence |
|---|------|--------|----------|
| 1 | An evidence format for confidential GPU attestation reports | TODO | |
| 2 | The report is verified against the GPU vendor root | TODO | |
| 3 | The report is bound to the confidential VM's report | TODO | |
| 4 | A recorded GPU report bound to a VM report verifies and yields `gpu-confidential` claims | TODO | |
| 5 | An unbound report is refused | TODO | |
