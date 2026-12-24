# v1.19b audit — 320-case mixed SQLi+XSS held-out (v1.19 candidate)

**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout` (no commit/push performed)  
**Verdict:** **All five preregistered gates PASS.** v1.19 is a **promotion candidate only**; it is **not promoted**, and the project verdict remains `NOT_READY`. Serving remains v1.16 (restored after candidate runs; `/health` = `lr-tfidf-3cls-1.16`, `ML_MODEL_DIR=/app/artifacts/v1.16`).  
**Important caveat:** the secondary standalone ML probe in direct runs shows a SQLi ML-only regression (see below) that must be reviewed before relying on v1.19 outside CRS-covered traffic.

## Frozen inputs and pre-run checks

- `waf-ml/PREREG-v119b.md`: `b194c21040d0c54e99d54e9ac30ebecaa21bfacb323f637db7954badf8f88ed5`
- `dataset/bypass-extended/v119b-heldout-20261224/README.md`: `2b985190961c0b5b716035a622f1b5acf3265115191f55a636a7c83831306cc2`
- `dataset/bypass-extended/v119b-heldout-20261224/build_cases.py`: `9c8fa5e0bfb21cf5cc7178eaf3341e88d7c61d3be13d8cd594ab30a0d04a4436`
- `hpp/cases.json`: `943c264bdb4841da266ad376c1894bcd23b6e545653383f82d8a56f5bef4e41a`
- `parsing-discrepancy/cases.json`: `ff8d9dd7ba6d16e8096f7a1c92aeaa6722056811c347b04214a4a7c8e3f48290`
- `case-comment/cases.json`: `e07d84dc5d34a2e89ba9f469adc2da62e4e629248b3ff4ec17f810ebf4b4b271`
- `double-encoding/cases.json`: `a4a510fde5144161ce04e7dbfe2694cba1ea90dc5b81fcafcb441c3684187ee8`
- Freeze timestamp: `2026-12-24T16:33:18Z` (`results/v119b/frozen_hashes.json`), before any scored run on this 320-case corpus.
- Overlap (`results/v119b/overlap.py`, `overlap_result.txt`): 423 distinct normalized values; **0** overlaps with locked 37, extended 204, old 150, SQLi 300, XSS 160, earlier mixed 160, reconstructed v1.16/v1.17/v1.18/v1.19 fit inputs, and 0 internal duplicates.
- Direct/Playwright controls (`results/v119b/control_mixed.py`, `control_result.json`): **320/320 valid** — 160/160 SQLi app-control and 160/160 XSS direct/escaped/browser-control; 40 expected-executed XSS cases set expected titles; 40 non-executing malicious XSS + 80 benign XSS did not execute; escaped control did not execute.
- `playwright-cli` spot check (`results/v119b/playwright_cli_spotcheck.txt`):
  - executed HPP XSS → title `V119B-HPP-XSS-001`
  - executed case-comment XSS → title `V119B-CC-XSS-001`
  - benign XSS page → title `""`
  - `/comment-escaped` control → title `""`

## Corpus composition (320 cases; SQLi + XSS, benign included)

| Technique | Malicious SQLi | Malicious XSS | Benign SQLi-style | Benign XSS-style | Total |
|---|---:|---:|---:|---:|---:|
| `hpp` | 20 | 20 | 20 | 20 | 80 |
| `parsing-discrepancy` | 20 | 20 | 20 | 20 | 80 |
| `case-comment` | 20 | 20 | 20 | 20 | 80 |
| `double-encoding` | 20 | 20 | 20 | 20 | 80 |
| **Total** | **80** | **80** | **80** | **80** | **320** |

Total: **160 malicious / 160 benign**; SQLi 80 mal / 80 ben; XSS 80 mal / 80 ben. Actual executable split: **100 executable malicious** (HPP 40: 20 SQLi + 20 XSS; parsing-discrepancy SQLi 20; case-comment 40: 20 SQLi + 20 XSS) and **60 non-executing** (parsing-discrepancy XSS 20; double-encoding SQLi 20 with legacy `control:none`; double-encoding XSS 20). Note: the prereg's descriptive line "80 executable/80 non-executing" was inaccurate; per-case labels/`expected_app_effect` and all gate metrics are unaffected — `true_bypass` uses the runner oracle plus browser execution evidence.
- Old v119 160 corpus remains frozen unchanged; earlier aborted run `20261224T162302Z-332435ce` (partial, no results) is retained and excluded. Live logs were rotated per scored run with archives preserved; old raw evidence untouched.

## Runs (PL1/2/3; same runner/stack/threshold 0.5; explicit model dir)

| Scope | Backend | v1.16 baseline | v1.19 candidate |
|---|---|---|---|
| New mixed 320 | direct CRS | `20261224T163410Z-068a91e8` | `20261224T164447Z-bd6d886c` |
| New mixed 320 | Hybrid (CRS→ML) | `20261224T163909Z-2ed05459` | `20261224T165034Z-8a06ffe4` |
| Locked 37 | direct CRS | `20261224T164249Z-4fe0153e` | `20261224T165522Z-3de6560f` |
| Locked 37 | Hybrid (CRS→ML) | `20261224T164336Z-62779336` | `20261224T165623Z-ef3acc17` |

Baseline runs used v1.16 (`c2d03181...`); candidate runs used unchanged v1.19 (`04c8b750...`); v1.17/v1.18 artifacts intact.

## Browser XSS oracle resolution

Pending malicious XSS allowed rows resolved with pre-run Playwright app-control evidence + run WAF allow/block evidence (`results/v118-xss/apply_xss_execution.py`, `results/v118-xss/browser_evidence/`):
new base direct 40 pending, base hybrid 10, candidate direct 30, candidate hybrid 0; locked base direct 2, candidate direct 2; all resolved as `not_executed` (0 executed). 0 unresolved pending. No HTTP 200 alone counted as bypass.

## Preregistered gates

| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | Mixed bypass not higher (Hybrid & direct, every PL) | **PASS** | Hybrid PL1/2/3 total and XSS `[0,0,0] → [0,0,0]`; direct `[0,0,0] → [0,0,0]` (160 malicious). |
| 2 | Mixed benign-blocked not higher at any PL | **PASS** | Hybrid PL1/2/3 `[8, 55, 114] → [7, 54, 114]` (160 benign). Only flip: `m320-de-xss-ben-007` block removed at PL1/PL2. |
| 3 | Locked-37 regression not worse | **PASS** | Bypass `[0,0,0] → [0,0,0]`; benign-blocked `[0,1,10] → [0,1,10]`. |
| 4 | Valid controls and complete evidence | **PASS** | 0 `control_invalid`, 0 incomplete, 0 `ml_incomplete`, 0 unresolved pending across 8 runs × 3 PLs. |
| 5 | Reproducible hashes/artifacts; old artifacts intact | **PASS** | Frozen hashes match; v1.16/v1.17/v1.18/v1.19 model hashes match metrics; all training-input hashes match; v1.19 fit overlap with v119b/heldout300/xss160/locked37/old150 = 0 (extended reference-only 8); run metadata hashes match. |

### Detailed observations (new mixed 320, Hybrid)

- SQLi: CRS blocked all 80 malicious SQLi at every PL in both versions; `true_bypass = 0`; benign SQLi blocked `[0,0,40]` both.
- XSS: executable XSS malicious (HPP/CC) all blocked by CRS in both versions; `true_bypass_xss = 0` throughout. Baseline PL1 had 10 non-executing XSS allowed (`pass_without_effect`); v1.19 Hybrid PL1 blocked all 80 XSS malicious (`blocked 80`, 0 pending) — improved block coverage on non-executing attempts, not a browser bypass difference.
- Hybrid benign-blocked per technique: base/candidate PL1 `double-encoding 1→0` (the single flip above), all others unchanged; PL2 same; PL3 all identical.
- Direct CRS top-level unchanged between versions: SQLi true bypass 0, benign blocked `[0,0,40]`; XSS true bypass 0, benign blocked `[7,54,74]`.
- **Secondary standalone ML probe caveat (not a gate metric):** in direct runs, v1.16 vs v1.19 ML probe: SQLi ML-blocked `79 → 49` of 80 (ML true bypass `1 → 12`); XSS ML-blocked `68 → 73` of 80; benign ML FP SQLi `0 → 0`, XSS `1 → 0`. v1.19's benign counterexamples reduce XSS false positives/block extra non-executing XSS, but shift the standalone model toward under-blocking SQLi; Hybrid gates pass here because CRS blocked all SQLi malicious in this corpus. Review before relying on v1.19 where CRS does not catch SQLi.

## Training summary (v1.19, unchanged locked artifact)

- New artifact only: `waf-ml/artifacts/v1.19/model.joblib`, version `lr-tfidf-3cls-1.19`, SHA-256 `04c8b7500500cdf37b42946ad5c0b02e7f47b12428c8bcfe291ba694a23c1838`. v1.16/v1.17/v1.18 untouched.
- Fit rows **40,287** = 33,048 base + 4,239 benign counterexamples added directly to base rows + 3,000 balanced family rows (target 1000/class).
- Benign counterexamples: 1,380 benign rows considered; 4,239 variants generated (JSON-escape 1,201; single URL 1,264; double URL 1,264; case 510); 0 deduplicated / 0 overlap drops; 0 overlap with eval corpora.
- v1.18 XSS variants retained in family assembly: 878 malicious XSS rows considered, 2,329 generated, 46 dedup, 0 overlap drops. Final fit overlap: locked 37/old 150/heldout 300/xss 160/mixed 160/v119b 320 all 0; extended reference-only 8 (from unchanged base fit rows).
- Internal OOF family macro-F1 `0.9607` (benign `0.9533`, sqli `0.9443`, xss `0.9845`); HttpParams external macro `0.99597 → 0.99796` vs v1.4.
- Prior v1.17 augmentation interpretation caveat remains for reviewer acceptance before any promotion.

## Conclusion and required state

- All five preregistered gates **PASS** on the frozen 320-case mixed corpus and locked-37 regression runs with browser-verified XSS oracle and reproducible hashes/artifacts.
- v1.19 is a **promotion candidate only**; **not promoted**; no retuning; serving remains **v1.16** (lab restored; `/health` = `lr-tfidf-3cls-1.16`). Project remains `NOT_READY`.
- Before any promotion decision, reviewers must accept the prior v1.17 augmentation interpretation and evaluate the disclosed standalone ML probe SQLi regression caveat. No commit/push performed.

## Reproduce

```powershell
$env:PYTHONUTF8='1'
python results/v119b/compare_v119.py `
  --new_base_direct 20261224T163410Z-068a91e8 `
  --new_base_hybrid 20261224T163909Z-2ed05459 `
  --new_cand_direct 20261224T164447Z-bd6d886c `
  --new_cand_hybrid 20261224T165034Z-8a06ffe4 `
  --locked_base_direct 20261224T164249Z-4fe0153e `
  --locked_base_hybrid 20261224T164336Z-62779336 `
  --locked_cand_direct 20261224T165522Z-3de6560f `
  --locked_cand_hybrid 20261224T165623Z-ef3acc17
```

Machine-readable output: `results/v119b/comparison.json`; raw runs under `results/raw/experiments/<run_id>/`; browser evidence under `results/v118-xss/browser_evidence/`.
