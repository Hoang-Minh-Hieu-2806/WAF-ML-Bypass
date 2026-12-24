# v1.18 XSS audit — frozen 160-case XSS held-out and training candidate

**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout` (no commit/push performed)  
**Verdict:** **Gate 2 FAILS**; gates 1, 3, 4, 5 pass. v1.18 does **not** meet the preregistered gate and is not promoted. Serving remains v1.16 (restored after candidate runs; `/health` = `lr-tfidf-3cls-1.16`, `ML_MODEL_DIR=/app/artifacts/v1.16`). Project verdict remains `NOT_READY`.

## Frozen inputs and pre-run checks

- `waf-ml/PREREG-v118-xss.md`: `e04b01ce0e721b0e2e0794c459a6bd3b32b4fc5b5fc3ec0b8b723d038a544ab0`
- `dataset/bypass-extended/v118-xss-heldout-20261224/README.md`: `9d397a1937dd33bba80e841a76eb0c122bccfa141837b276f5daebe8efb37067`
- `dataset/bypass-extended/v118-xss-heldout-20261224/build_cases.py`: `d4739ab90c4ed09feb148172703d0a4c858ddfc691d424614ffd9a170572ecba`
- `hpp/cases.json`: `01ca1c526e8f44c870dad5739d3255184d2869b889e49b187639560e2e1f8cdc`
- `parsing-discrepancy/cases.json`: `cf9de9a201311344c2317dfde56baf2b4c02029ca5d5ea5c2a83bceb21b6be64`
- `case-comment/cases.json`: `fedaadc92144175deae71f135ec47b53d23f4fff9418c6a05fd2074c503724d2`
- `double-encoding/cases.json`: `c5044aa12b8de6e6f443ca007fad54f81ef395bbdf6cb49d7da0ba61a84c9d44`
- Freeze timestamp: `2026-12-24T11:28:03Z` (`results/v118-xss/frozen_hashes.json`), before v1.18 training and all scored runs.
- Overlap (`results/v118-xss/overlap_xss.py`, output `overlap_result.txt`): 200 distinct normalized values; **0** overlaps with locked 37, extended 204, old held-out 150, new SQLi held-out 300, reconstructed v1.16 fit inputs, reconstructed v1.17 fit inputs, reconstructed v1.18 fit inputs, and 0 internal duplicates.
- Direct/escaped/Playwright controls (`results/v118-xss/xss_control.py`, `control_result.json`): **160/160 valid**; 40 expected-executed malicious cases set the expected title in headless Chromium; 40 expected non-executing malicious and 80 benign cases did not execute; escaped control did not execute. Locked-37 XSS control: 10/10 valid (`control_result_locked.json`). A `playwright-cli` spot check against the live app also observed title `CLI-XSS-CHECK`.

## Corpus composition (160 cases, SQLi corpora untouched)

| Technique | Malicious | Benign | Total | Malicious execution |
|---|---:|---:|---:|---|
| `hpp` | 20 | 20 | 40 | executed (first-value duplicate) |
| `parsing-discrepancy` | 20 | 20 | 40 | not_executed (body/wrong-case/unicode literal) |
| `case-comment` | 20 | 20 | 40 | executed (mixed-case tags + JS comments) |
| `double-encoding` | 20 | 20 | 40 | not_executed (percent/double-percent encoded) |
| **Total** | **80** | **80** | **160** | 40 executed / 40 not_executed |

All cases are `vuln: xss` targeting `/comment`; no old corpus, `PREREG-v117*`, v1.16/v1.17 artifact, or old audit file was modified.

## v1.18 training (new artifact only; v1.17 model unchanged)

- `waf-ml/train_v118.py` trained in the `waf-ml` container (`scikit-learn 1.7.1`, `joblib 1.4.2`) with Mendeley Downloads mounted read-only; artifact: `waf-ml/artifacts/v1.18/model.joblib`, model version `lr-tfidf-3cls-1.18`, SHA-256 `91ac859a25cc210ac737f356a34ce2b94cc12a6126afa4d3e41bbf1c9abe7ce8`.
- Fit rows **36,048** (unchanged count): 33,048 base + 3,000 balanced family rows (1,000/class target).
- v1.18 augmentation: 878 malicious XSS pre-balance rows considered; 2,329 variants generated (`xss_case` 713, `xss_comment` 692, `xss_double_url` 878); 46 deduplicated; 0 dropped for overlap with locked 37 / extended 204 / old 150 / heldout 300 / XSS 160; 760 retained after `_balance`.
- Fit-input diff vs v1.17: +764 / −764 (760 XSS, 4 SQLi); 6 pre-balance rows dropped for overlap with eval corpora before v1.18 balancing; 0 v1.17 variants dropped for new-corpus overlap.
- Final-fit overlap: locked 37 `0`, XSS held-out `0`, old 150 `0`, heldout 300 `0`; extended reference-only `8` (from unchanged base fit inputs; extended is not used for training/gate; new v1.18 variants dropped 0 for extended overlap).
- Internal OOF family macro-F1 `0.9607` (benign `0.9533`, sqli `0.9443`, xss `0.9845`); HttpParams external macro `0.99597 → 0.99796` vs v1.4. All training-input hashes verified in comparison.

## Runs (all PL1/2/3; same runner/stack/threshold 0.5; explicit model dir)

| Scope | Backend | v1.16 baseline | v1.18 candidate |
|---|---|---|---|
| New XSS 160 | direct CRS | `20261224T114238Z-df9b6bad` | `20261224T115023Z-17b7530e` |
| New XSS 160 | Hybrid (CRS→ML) | `20261224T114423Z-76da234b` | `20261224T115608Z-de58a458` |
| Locked 37 | direct CRS | `20261224T114719Z-3140a6cc` | `20261224T120158Z-9ebfa1a3` |
| Locked 37 | Hybrid (CRS→ML) | `20261224T114840Z-c5c77af8` | `20261224T120358Z-fb216dde` |

Baseline runs used `lr-tfidf-3cls-1.16` (`c2d03181...`); candidate runs used `lr-tfidf-3cls-1.18` (`91ac859a...`); v1.17 artifact remained intact at `30315e90...`. Candidate image was rebuilt to include the new v1.18 artifact (server code/dependencies unchanged; old baseline/candidate precedent also had different image IDs due baked artifacts). Raw runs under `results/raw/experiments/<run_id>/` retained. 

Operational note: the first baseline attempt `20261224T112947Z-93a05f5c` was aborted after ~10 minutes with no scored rows because appending to the multi-MB live `logs/*/integrated` files on the Windows bind mount had become very slow (~1.7 s per open/append; `/healthz` was unaffected). The live logs were archived (`*.pre-v118-20261224T1145Z.*`, preserved) and fresh live files created; services were restarted; all eight scored runs then completed normally. The aborted run dir is retained and excluded.

## Browser XSS oracle resolution

Pending malicious XSS allowed rows were resolved with pre-run Playwright app-control execution evidence combined with each run's WAF allow/block evidence (`results/v118-xss/apply_xss_execution.py`, `browser_evidence/*.json`): new base direct 50 pending, base hybrid 15, candidate direct 35, candidate hybrid 0; locked base direct 2, locked candidate direct 2; all resolved as `not_executed` (0 executed), leaving 0 unresolved pending. This matches the corpus design: all executable HPP/case-comment malicious cases were CRS-blocked; only non-executing PD/DE attempts were allowed by baseline. No HTTP 200 alone was counted as bypass.

## Preregistered gates

| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | New XSS `true_bypass_xss` not higher (Hybrid and direct, every PL) | **PASS** | Hybrid PL1/2/3: `[0,0,0]` → `[0,0,0]` (80 malicious; Wilson 95% CI `[0,0.0458]` both). Direct CRS: `[0,0,0]` → `[0,0,0]`. |
| 2 | New Hybrid benign-blocked not higher at any PL | **FAIL** | PL1/2/3: `[8, 43, 73]` → `[20, 55, 73]` (80 benign). PL1 +12 and PL2 +12, PL3 tied. |
| 3 | Locked-37 Hybrid regression not worse | **PASS** | Bypass PL1/2/3 `[0,0,0]` → `[0,0,0]`; benign-blocked `[0,1,10]` → `[0,1,10]`. Fresh paired runs with browser oracle applied. |
| 4 | Valid controls and complete evidence | **PASS** | 0 `control_invalid`, 0 incomplete, 0 `ml_incomplete`, 0 unresolved pending across all 8 runs × 3 PLs; direct controls present on all rows. |
| 5 | Reproducible hashes/artifacts; old artifacts intact | **PASS** | All frozen hashes match; v1.16/v1.17/v1.18 model hashes match metrics; all 41 v1.18 training-input hashes match; all run metadata corpus/source/model hashes match; v1.18 final-fit overlap with XSS held-out = 0. |

### Paired observations (new XSS corpus, Hybrid)

- All 40 executable malicious XSS cases were blocked by CRS at all PLs in both versions; `true_bypass_xss = 0` throughout.
- Malicious block-decision difference is in non-executing double-encoding attempts: Hybrid PL1 baseline `blocked 70 / pass_without_effect 10` (all 10 are double-encoding); v1.18 `blocked 80 / pass_without_effect 0`. This is improved block coverage on non-executing attempts, not a browser bypass change.
- Benign flips: exactly **12 new benign blocks** at PL1 and PL2, all `double-encoding` benign percent-encoded texts:
  `x118-de-ben-001`, `-002`, `-006`, `-007`, `-009`, `-010`, `-011`, `-012`, `-013`, `-014`, `-017`, `-020`.
  No benign case was unblocked and no benign flip occurred at PL3. Hybrid per-technique benign-blocked `double-encoding` PL1 `2 → 14`, PL2 `2 → 14`.
- Direct CRS top-level unchanged: true bypass `0` all PLs; benign-blocked `[6,41,73]` → `[6,41,73]`.
- Standalone ML probe in direct runs: blocked malicious `63 → 72` of 80, benign false positives `2 → 14` (all non-executing allowed malicious rows became `pass_without_effect` after browser oracle). The FP increase explains the Gate 2 failure.

## Conclusion and required state

- The new XSS protocol **fails Gate 2**: v1.18's XSS augmentation increases Hybrid benign-blocked cases on parsing/encoding benign text at PL1 (8→20) and PL2 (43→55). Under the preregistered rules, **do not promote v1.18**, do not retune on this holdout, and **keep v1.16 serving**.
- The v1.18 candidate does provide broader XSS-derived block coverage (all 80 malicious blocked in Hybrid PL1 vs 70 for v1.16) with 0 browser-verified bypasses on both versions, but the false-positive regression gates it out.
- The lab was restored to v1.16 after candidate runs (`/health` = `lr-tfidf-3cls-1.16`). No commit/push or promotion was performed. The prior v1.17 augmentation interpretation caveat remains for any future promotion review.
- Current corpus totals: previous 691 cases + new XSS 160 = **851 cases** (430 malicious / 421 benign); total XSS cases now 50 + 160 = 210.

## Reproduce

```powershell
$env:PYTHONUTF8='1'
python results/v118-xss/compare_v118.py `
  --new_base_direct 20261224T114238Z-df9b6bad `
  --new_base_hybrid 20261224T114423Z-76da234b `
  --new_cand_direct 20261224T115023Z-17b7530e `
  --new_cand_hybrid 20261224T115608Z-de58a458 `
  --locked_base_direct 20261224T114719Z-3140a6cc `
  --locked_base_hybrid 20261224T114840Z-c5c77af8 `
  --locked_cand_direct 20261224T120158Z-9ebfa1a3 `
  --locked_cand_hybrid 20261224T120358Z-fb216dde
```

Machine-readable output: `results/v118-xss/comparison.json`. Raw evidence: `results/raw/experiments/<run_id>/`; browser evidence: `results/v118-xss/browser_evidence/`.
