# RLT-PI-001A R1 — VPS operator result

**Status:** operator-reported successful executable gates; archive intake and acceptance outstanding.

- Baseline: `642ebb3282f7edf9b2e52e40a557e1824af61006`
- Runner: `5c33ec580d47e2c507b13881f07ebb175eafd87b`
- Reviewer label: `dan-vps-r1`
- Report UTC: 2026-12-24T16:16:32.367823+00:00
- Original evidence: `rlt-pi-001a.JmiPKF/evidence` (preserved; initial A04 FAIL)
- R1 evidence: `rlt-pi-001a-r1.JPfFUg/evidence`
- Runner exit code: 0 (reported)
- Manifest integrity: PASS (reported, not yet independently checked)

| Gate | Operator result |
|---|---|
| A01 | PASS |
| A02 | PASS |
| A03 | PASS |
| A04 | PASS |
| A05 | PASS |
| A06 | PENDING |
| A07 | PENDING |

Runner unit tests: 16/16. Upstream test groups: 41/41. The environment-module inventory reported 637 declarations, 490 theorem declarations, 156 explicitly listed and reconciled theorem declarations, 334 theorem declarations outside upstream's list, and no recorded axiom violations. Many unlisted declarations are elaborator-generated/internal helpers; the numbers are not independent mathematical claim counts.

F01's expected wrapped-record correction was exercised successfully by the VPS run. No upstream proof defect is inferred from the original parser mismatch.

Source: operator-pasted terminal output. Full sealed artifacts have not yet been received. Obtain both original and R1 sealed evidence directories and archive digest; verify manifests and reconcile logs/declarations before A06 correspondence review and A07 separate reviewer acceptance. No final acceptance is claimed.
