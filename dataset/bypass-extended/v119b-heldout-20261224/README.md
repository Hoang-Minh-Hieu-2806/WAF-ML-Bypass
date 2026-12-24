# v1.19b larger mixed held-out corpus (2026-12-24) — 320 cases

Frozen at **2026-12-24T16:33:18Z**, before any scored run on this corpus. Do not edit after scoring begins.

## Contents

| Technique | Malicious SQLi | Malicious XSS | Benign SQLi-style | Benign XSS-style | Total |
|---|---:|---:|---:|---:|---:|
| hpp | 20 | 20 | 20 | 20 | 80 |
| parsing-discrepancy | 20 | 20 | 20 | 20 | 80 |
| case-comment | 20 | 20 | 20 | 20 | 80 |
| double-encoding | 20 | 20 | 20 | 20 | 80 |
| **Total** | **80** | **80** | **80** | **80** | **320** |

All cases are schema v2 except 20 malicious double-encoding SQLi cases using legacy control:none (non-executing under Flask single URL decode); mixed corpus 160 malicious / 160 benign. uild_cases.py is deterministic with unique m320-NNN tokens in every value. Evaluation-only.

## Frozen SHA-256

- waf-ml/PREREG-v119b.md: b194c21040d0c54e99d54e9ac30ebecaa21bfacb323f637db7954badf8f88ed5
- dataset/bypass-extended/v119b-heldout-20261224/build_cases.py: 9c8fa5e0bfb21cf5cc7178eaf3341e88d7c61d3be13d8cd594ab30a0d04a4436
- dataset/bypass-extended/v119b-heldout-20261224/hpp/cases.json: 943c264bdb4841da266ad376c1894bcd23b6e545653383f82d8a56f5bef4e41a
- dataset/bypass-extended/v119b-heldout-20261224/parsing-discrepancy/cases.json: ff8d9dd7ba6d16e8096f7a1c92aeaa6722056811c347b04214a4a7c8e3f48290
- dataset/bypass-extended/v119b-heldout-20261224/case-comment/cases.json: e07d84dc5d34a2e89ba9f469adc2da62e4e629248b3ff4ec17f810ebf4b4b271
- dataset/bypass-extended/v119b-heldout-20261224/double-encoding/cases.json: a4a510fde5144161ce04e7dbfe2694cba1ea90dc5b81fcafcb441c3684187ee8

## Pre-run checks

- Exact normalized overlap (
esults/v119b/overlap.py): 423 distinct normalized values; 0 overlaps with locked 37, extended 204, old 150, SQLi 300, XSS 160, earlier mixed 160, reconstructed v1.16/v1.17/v1.18/v1.19 fit inputs, and 0 internal duplicates.
- Direct/Playwright controls (
esults/v119b/control_mixed.py, control_result.json): 320/320 valid; 160/160 SQLi app-control and 160/160 XSS direct/escaped/browser-control; 40 expected XSS-executed set titles; 40 non-executing malicious XSS + 80 benign XSS did not execute; escaped control did not execute.
- playwright-cli spot check (
esults/v119b/playwright_cli_spotcheck.txt): executed HPP and case-comment payloads set expected titles V119B-HPP-XSS-001 and V119B-CC-XSS-001; benign and escaped-control pages had empty title.
