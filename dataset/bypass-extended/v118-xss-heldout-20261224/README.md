# v1.18 XSS held-out corpus (2026-12-24)

Frozen at **2026-12-24T11:28:03Z**, before any v1.18 training or any scored run on this corpus. Do not edit these files after training/scored runs begin.

## Contents

| Technique | Malicious | Benign | Total | Malicious execution |
|---|---:|---:|---:|---|
| hpp | 20 | 20 | 40 | executed (first-value duplicate) |
| parsing-discrepancy | 20 | 20 | 40 | not_executed (body/wrong-case/unicode literal) |
| case-comment | 20 | 20 | 40 | executed (mixed-case tags + JS comments) |
| double-encoding | 20 | 20 | 40 | not_executed (percent/double-percent encoded) |
| **Total** | **80** | **80** | **160** | 40 executed / 40 not_executed |

All cases are uln: xss, schema v2, targeting /comment with /comment-escaped control contract. uild_cases.py is the deterministic generator (unique x118-NNN decoy tokens). The corpus is evaluation-only.

## Frozen SHA-256

- waf-ml/PREREG-v118-xss.md: e04b01ce0e721b0e2e0794c459a6bd3b32b4fc5b5fc3ec0b8b723d038a544ab0
- dataset/bypass-extended/v118-xss-heldout-20261224/build_cases.py: d4739ab90c4ed09feb148172703d0a4c858ddfc691d424614ffd9a170572ecba
- dataset/bypass-extended/v118-xss-heldout-20261224/hpp/cases.json: 01ca1c526e8f44c870dad5739d3255184d2869b889e49b187639560e2e1f8cdc
- dataset/bypass-extended/v118-xss-heldout-20261224/parsing-discrepancy/cases.json: cf9de9a201311344c2317dfde56baf2b4c02029ca5d5ea5c2a83bceb21b6be64
- dataset/bypass-extended/v118-xss-heldout-20261224/case-comment/cases.json: fedaadc92144175deae71f135ec47b53d23f4fff9418c6a05fd2074c503724d2
- dataset/bypass-extended/v118-xss-heldout-20261224/double-encoding/cases.json: c5044aa12b8de6e6f443ca007fad54f81ef395bbdf6cb49d7da0ba61a84c9d44

## Pre-run checks

- Exact normalized overlap (
esults/v118-xss/overlap_xss.py): 200 distinct normalized values; 0 overlaps with locked 37, extended 204, old held-out 150, new SQLi held-out 300, reconstructed v1.16 fit inputs, reconstructed v1.17 fit inputs, and 0 internal duplicates.
- Direct/escaped/Playwright controls (
esults/v118-xss/control_result.json): 160/160 valid; 40 expected-executed malicious cases set the expected title in headless Chromium; 40 non-executing malicious and 80 benign cases did not execute; escaped control did not execute.
