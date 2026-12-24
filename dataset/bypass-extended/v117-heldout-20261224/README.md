# v1.17 frozen held-out corpus (2026-12-24)

Frozen at **2026-12-24T09:48:22Z**, before any v1.17 training and before any scored v1.16 baseline run on this corpus. Do not edit these files after scored runs begin.

## Contents

| Technique | Malicious | Benign | Total |
|---|---:|---:|---:|
| `hpp` | 38 | 37 | 75 |
| `parsing-discrepancy` | 37 | 38 | 75 |
| `case-comment` | 0 | 0 | 0 |
| `double-encoding` | 0 | 0 | 0 |
| **Total** | **75** | **75** | **150** |

`case-comment/cases.json` and `double-encoding/cases.json` are empty arrays because `scripts/run_experiment.py --corpus` requires all four technique folders. All cases are `vuln: sqli`, schema v2, with `expected_waf_outcome` and `expected_app_effect` set from the label. `build_cases.py` is the deterministic generator (unique decoy tokens `v117-NNN` for every non-payload value).

## Frozen SHA-256

- `waf-ml/PREREG-v117.md`: `c36d09c0ba45fc839089e2a0781f5be4be4f6da215f5bb76b3c8318e0189ec88`
- `dataset/bypass-extended/v117-heldout-20261224/build_cases.py`: `7ecde8a47bfcf761cac4ca8c3eeeb4a4eae47b991d2d80de139dfb7afbdc6429`
- `dataset/bypass-extended/v117-heldout-20261224/hpp/cases.json`: `9ffe56366e6df3ac3d67ba0ad48fbf74d41e5e68dcad0994629bb257d13afab8`
- `dataset/bypass-extended/v117-heldout-20261224/parsing-discrepancy/cases.json`: `c55cc568a5ea3e88207736ba23f606ddee93d165e0008b1dbb647e6a490fd946`
- `dataset/bypass-extended/v117-heldout-20261224/case-comment/cases.json`: `37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570`
- `dataset/bypass-extended/v117-heldout-20261224/double-encoding/cases.json`: `37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570`

## Pre-run checks

- **Exact normalized overlap check** (`results/v117/heldout_overlap.py`, output in `results/v117/overlap_result.txt`): 259 distinct normalized values; overlap `0` with locked 37 corpus, `0` with the 204-case extended corpus (r2, r3, EV-44), `0` with reconstructed v1.16 fit inputs, `0` internal duplicates.
- **Direct control** (`results/v117/check_controls.py`, output in `results/v117/control_result.json`): 150/150 cases valid (`semantic_effect` matches label expectation, no `sql_error`); 0 invalid.
- This exact-match check does not prove independent authorship or semantic novelty; see the preregistration's Known limits.
