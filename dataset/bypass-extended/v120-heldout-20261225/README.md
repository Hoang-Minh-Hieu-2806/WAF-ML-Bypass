# v1.20 mixed held-out corpus (2026-12-25) — 400 cases

Frozen before any v1.20 training or scored run on this corpus. Do not edit after scoring begins. Evaluation-only.

## Contents

| Technique | Malicious SQLi | Malicious XSS | Benign SQLi-style | Benign XSS-style | Total |
|---|---:|---:|---:|---:|---:|
| hpp | 25 | 25 | 25 | 25 | 100 |
| parsing-discrepancy | 25 | 25 | 25 | 25 | 100 |
| case-comment | 25 | 25 | 25 | 25 | 100 |
| double-encoding | 25 | 25 | 25 | 25 | 100 |
| **Total** | **100** | **100** | **100** | **100** | **400** |

All schema v2 except 25 malicious double-encoding SQLi cases using legacy `control:none` (non-executing under
Flask single URL decode). 200 malicious / 200 benign; SQLi 100/100, XSS 100/100. `build_cases.py` is deterministic
with unique `m400-NNN` decoys and `V120-` markers in every value.

Executable split: 125 executable malicious (HPP 50, PD SQLi 25, CC 50) and 75 non-executing attempts
(PD XSS 25, DE SQLi 25, DE XSS 25).

## Pre-run checks

- Exact normalized overlap (`results/v120/overlap.py`): 526 distinct normalized values; 0 overlaps with locked 37,
  extended 204, old 150, SQLi 300, XSS 160, mixed 160, v1.19b 320, reconstructed v1.16–v1.19 fit inputs, and 0
  internal duplicates.
- Direct/Playwright controls (`results/v120/control_mixed.py`, `control_result.json`): 400/400 valid; 200/200 SQLi
  app-control and 200/200 XSS direct/escaped/browser-control; 50 expected-executed XSS malicious cases set titles;
  50 non-executing malicious XSS + 100 benign XSS did not execute; escaped control did not execute.
- `playwright-cli` spot check (`results/v120/playwright_cli_spotcheck.txt`): executed HPP and case-comment payloads
  set expected titles `V120-HPP-XSS-001` and `V120-CC-XSS-001`; benign and escaped-control pages had empty title.
