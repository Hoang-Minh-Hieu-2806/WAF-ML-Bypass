# v1.19 mixed held-out corpus (2026-12-24)

Frozen at **2026-12-24T12:30:00Z**, before any v1.19 training or scored run on this corpus. Do not edit after training/scoring begins.

## Contents

| Technique | Malicious SQLi | Malicious XSS | Benign SQLi-style | Benign XSS-style | Total |
|---|---:|---:|---:|---:|---:|
| hpp | 10 | 10 | 10 | 10 | 40 |
| parsing-discrepancy | 10 | 10 | 10 | 10 | 40 |
| case-comment | 10 | 10 | 10 | 10 | 40 |
| double-encoding | 10 | 10 | 10 | 10 | 40 |
| **Total** | **40** | **40** | **40** | **40** | **160** |

All cases use schema v2 except 10 malicious double-encoding SQLi cases which use legacy control:none (non-executing under Flask single decode). Mixed corpus: 80 malicious / 80 benign. uild_cases.py is deterministic (unique m119-NNN decoy tokens). Evaluation-only.

## Frozen SHA-256

- waf-ml/PREREG-v119.md: 79acf40cd329bc16557592d318ae741adc8c0a4f784b0b932cfb29cfbf1fee63
- dataset/bypass-extended/v119-heldout-20261224/build_cases.py: c6cfa43382dffe92feb689cac3c3c825593fb5692ade7ed42227ef48e3ff61b8
- dataset/bypass-extended/v119-heldout-20261224/hpp/cases.json: 7238361a14c36565660ec28528de8d3a452e956f97411f2d984edf592a3884cf
- dataset/bypass-extended/v119-heldout-20261224/parsing-discrepancy/cases.json: 0bf92d4f828c801c4fa78f489a43cad41de91e1261c38cddc08ac7abed4dbba9
- dataset/bypass-extended/v119-heldout-20261224/case-comment/cases.json: 68f2b8c32875bca836fc095b9dc59343ad6b4b2df7004c795e4fc97b424e0d03
- dataset/bypass-extended/v119-heldout-20261224/double-encoding/cases.json: b2d8e2a66e2a9c7d6a3cf643012075fc8c53224850f0effb815128bc71759e53

## Pre-run checks

- Exact normalized overlap (
esults/v119/overlap.py): 209 distinct normalized values; 0 overlaps with locked 37, extended 204, old 150, SQLi 300, XSS 160, reconstituted v1.16/v1.17/v1.18 fit inputs, and 0 internal duplicates.
- Direct/Playwright controls (
esults/v119/control_mixed.py): 160/160 valid (80/80 SQLi app-control, 80/80 XSS browser/HTTP control); 20 expected XSS-executed set titles; 20 non-executing malicious XSS and 40 benign XSS did not execute.
