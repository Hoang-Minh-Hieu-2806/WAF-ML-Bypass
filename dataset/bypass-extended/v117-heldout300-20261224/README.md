# v1.17 300-case held-out corpus (2026-12-24)

Frozen at **2026-12-24T10:51:02Z**, before any scored v1.16 baseline or v1.17 run on this corpus. Do not edit these files after scored runs begin.

## Contents

| Technique | Malicious | Benign | Total |
|---|---:|---:|---:|
| `hpp` | 38 | 37 | 75 |
| `parsing-discrepancy` | 37 | 38 | 75 |
| `case-comment` | 38 | 37 | 75 |
| `double-encoding` | 37 | 38 | 75 |
| **Total** | **150** | **150** | **300** |

All cases are `vuln: sqli`. `hpp`, `parsing-discrepancy`, `case-comment`, and benign `double-encoding` cases are schema v2. The 37 malicious `double-encoding` cases are legacy `control: "none"` attempts as documented in `dataset/bypass/README.md`: Flask decodes query/form once, leaving the double-encoded SQLi literal, so the app cannot execute them; they are valid direct controls but cannot be `true_bypass` (an allowed attempt is `pass_without_effect`, covered by a separate block-decision guard in the preregistration). `build_cases.py` is the deterministic generator (unique decoy tokens `h300-NNN` for non-payload values). Re-running it reproduces the four `cases.json` files byte-for-byte.

## Frozen SHA-256

- `waf-ml/PREREG-v117-heldout300.md`: `118178e07cc0efcd89fcd6a0a6d7138af470914761e5cc157cad07a6deb1818d`
- `dataset/bypass-extended/v117-heldout300-20261224/build_cases.py`: `16b09ae0bffb7c5df3977af2916b53465298e02cf545708e626c925c44305ee9`
- `dataset/bypass-extended/v117-heldout300-20261224/hpp/cases.json`: `4a681eae3be789b237cfb614b43d3c91f87e1f69bdee12fcf7351eb5a6145116`
- `dataset/bypass-extended/v117-heldout300-20261224/parsing-discrepancy/cases.json`: `b4082491823cb342fdb6d9c88887afddf226d483eab76981ee5f9e215c8121ea`
- `dataset/bypass-extended/v117-heldout300-20261224/case-comment/cases.json`: `2673a1e66d1467936b26904305ea70ea0b04a2158f43f1a4a49971d3c7983d32`
- `dataset/bypass-extended/v117-heldout300-20261224/double-encoding/cases.json`: `da3f8a002e1d741163e1d34c221c32987738b1cb57b22bab79efab7589a38de3`

## Pre-run checks

- **Exact normalized overlap** (`results/v117-heldout300/overlap300.py`, output in `results/v117-heldout300/overlap_result.txt`): 434 distinct normalized values; overlap `0` with locked 37, `0` with extended 204 (r2, r3, EV-44), `0` with old held-out 150, `0` with reconstructed v1.16 fit inputs, `0` with reconstructed v1.17 fit inputs, `0` internal duplicates.
- **Direct control** (`results/v117-heldout300/control_check.py`, output in `results/v117-heldout300/control_result.json`): 300/300 valid across all four techniques; 0 invalid.
- Exact-value checking (`strip().lower()`) does not establish independent authorship or semantic novelty; see the preregistration's Known limits.
