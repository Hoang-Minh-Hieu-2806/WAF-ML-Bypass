# v1.20 audit — 400-case mixed SQLi+XSS held-out (candidate, NOT promoted)

**Date:** 2026-12-25  
**Branch:** `feat/v117-heldout` (no commit/push performed)  
**Verdict:** **5/6 preregistered gates PASS; Gate 3 (ML-probe SQLi recovery guard) FAILS at PL1, PL2 and PL3. `all_required_gates_pass = false`.** Per `waf-ml/PREREG-v120.md`, failure means **v1.20 is not a promotion candidate and is not promoted**. Serving was restored to **v1.19** (`lr-tfidf-3cls-1.19`, `ML_MODEL_DIR=/app/artifacts/v1.19`) after the runs; `/health` verified `lr-tfidf-3cls-1.19`. No v1.20 retune, promotion, docs/demo/CI sync, commit or push was done. Project verdict remains `NOT_READY`.

## Frozen inputs and pre-run checks

- Freeze timestamp: `2026-12-25T01:18:55Z` (`results/v120/frozen_hashes.json`), before any scored run on the 400-case corpus.
- `waf-ml/PREREG-v120.md`: `669bd2571cab52df5fdb5ffffdf86135ed025c473b445c9dc1aa0de95627f686`
- `dataset/bypass-extended/v120-heldout-20261225/README.md`: `32db3aa0bafae757fa1591e89d6f7f6d04a8e35b70765beab65f17b14c824631`
- `dataset/bypass-extended/v120-heldout-20261225/build_cases.py`: `cc8d41c2828b40cc42b7804058d86a5ad375c765ba18fab7363b7aceb657458b`
- `hpp/cases.json`: `39e23d6e9cb87f520c3c81e56cc814e787c81217bb4fdbdf2f5b33142af8162b`
- `parsing-discrepancy/cases.json`: `8bef0246802cd5c8001c8f4f8184ad21a8fea3be0d560b6cacda6b0e20814b34`
- `case-comment/cases.json`: `755a0bf7dec3b2d5f03636975299af488975d60a8fd7d8c42b02966bd903a66f`
- `double-encoding/cases.json`: `4a5e1c8b2a5fdb83c55b9422ddcd802f04a84abfe410cb259bd40e370b1d98ce`
- Overlap (`results/v120/overlap.py`, `overlap_result.txt`): **526** distinct normalized values; **0** overlaps with old_all, reconstructed v1.16–v1.20 fit inputs, and 0 internal duplicates.
- Direct/Playwright controls (`results/v120/control_mixed.py`, `control_result.json`): **400/400 valid** (200/200 SQLi, 200/200 XSS); 50 expected-executed XSS malicious cases executed in browser; non-executing malicious XSS and benign XSS did not execute; escaped control did not execute.
- `playwright-cli` spot check (`results/v120/playwright_cli_spotcheck.txt`):
  - `xss_executed_hpp` → title `V120-HPP-XSS-001`
  - `xss_executed_cc` → title `V120-CC-XSS-001`
  - `xss_benign` → title `""`
  - `xss_escaped_control` → title `""`

## Corpus composition (400 cases)

| Technique | Malicious SQLi | Malicious XSS | Benign SQLi-style | Benign XSS-style | Total |
|---|---:|---:|---:|---:|---:|
| `hpp` | 25 | 25 | 25 | 25 | 100 |
| `parsing-discrepancy` | 25 | 25 | 25 | 25 | 100 |
| `case-comment` | 25 | 25 | 25 | 25 | 100 |
| `double-encoding` | 25 | 25 | 25 | 25 | 100 |
| **Total** | **100** | **100** | **100** | **100** | **400** |

Total: **200 malicious / 200 benign**; SQLi 100 mal / 100 ben; XSS 100 mal / 100 ben. Executable malicious split: **125 executable** (HPP 50, parsing-discrepancy SQLi 25, case-comment 50) and **75 non-executing attempts** (parsing-discrepancy XSS 25, double-encoding SQLi 25, double-encoding XSS 25).

## v1.20 artifact and training disclosure

- Artifact: `waf-ml/artifacts/v1.20/` — `lr-tfidf-3cls-1.20`, sklearn **1.7.1** (joblib 1.4.2), threshold 0.5, `model.joblib` SHA-256 `0ab8b60f6d9d37c0d9ba48b90b256c3fb2703a39681b754e03a012f1bfe8260d` (matches `metrics.json`).
- Fit rows: **36,048** = 33,048 v1.16/v1.4 base rows (no benign rows added directly to the base) + 3,000 family-balanced pool rows; class counts benign 18,128 / sqli 8,363 / xss 9,557.
- v1.20 additions: malicious SQLi double-URL variants **196** added (534 capped, 1 dropped overlap); benign encoded/escaped/case contrast variants **327** added (3,912 capped); v1.17 JSON-escape and v1.18 XSS evasion variants retained; pre-balance rows dropped for eval overlap 6. Fit-input diff vs v1.19: 40,287 → 36,048 (+186 added / −4,425 removed by the fixed v1.17-base assembly).
- Family-disjoint OOF (new-only families): macro-F1 **0.9088** (benign 0.8766, sqli 0.8811, xss 0.9687) — **lower than v1.19's 0.9607** (0.9533/0.9443/0.9845) and v1.18's 0.9607; still above the model's recorded A1 ≥ 0.80 and A2 ≥ 0.70 thresholds. External HttpParams payload-level macro-F1 **0.9980** (equal to v1.18/v1.19; below v1.16's 0.9989).
- Host-trained attempt under host sklearn 1.9.1 was discarded; final artifact was trained and scored with the container-pinned sklearn 1.7.1. Recipe and threshold were fixed before any scored v1.20 run; no changes were made after seeing results (including after Gate 3 failed).

## Runs (PL1/2/3; same runner/stack/threshold 0.5; explicit model dir)

| Key | Run ID | Model | Backend | Rows |
|---|---|---|---|---:|
| `new_v116_direct` | `20261225T012546Z-4399c965` | v1.16 | direct CRS (+ ML probe) | 1200 |
| `new_v116_hybrid` | `20261225T034026Z-5fc31157` | v1.16 | Hybrid (CRS→ML) | 1200 |
| `new_v119_direct` | `20261225T035640Z-20255c0a` | v1.19 | direct CRS (+ ML probe) | 1200 |
| `new_v119_hybrid` | `20261225T041851Z-7d28d5d4` | v1.19 | Hybrid (CRS→ML) | 1200 |
| `new_v120_direct` | `20261225T044355Z-f871e6fa` | v1.20 | direct CRS (+ ML probe) | 1200 |
| `new_v120_hybrid` | `20261225T052402Z-a4919a69` | v1.20 | Hybrid (CRS→ML) | 1200 |
| `locked_v119_direct` | `20261225T060133Z-6a362c16` | v1.19 | direct CRS (+ ML probe) | 111 |
| `locked_v119_hybrid` | `20261225T060510Z-62e0f108` | v1.19 | Hybrid (CRS→ML) | 111 |
| `locked_v120_direct` | `20261225T060802Z-9eeca3a5` | v1.20 | direct CRS (+ ML probe) | 111 |
| `locked_v120_hybrid` | `20261225T061121Z-3d4c09b7` | v1.20 | Hybrid (CRS→ML) | 111 |

All 10 run IDs are recorded in `results/v120/run_ids.json`. Each run's `/health` model version and artifact SHA matched the intended artifact; source/corpus hashes matched.

## Browser XSS oracle resolution

Pending malicious XSS allowed rows were resolved after scoring with pre-run Playwright app-control evidence + each run's WAF allow/block evidence (`results/v118-xss/apply_xss_execution.py`; evidence in `results/v118-xss/browser_evidence/<run_id>.json`). No row was dropped; all pending rows resolved as `not_executed` → `pass_without_effect` (0 executed).

| Run | Pending before | Resolved | Executed | Pending after |
|---|---:|---:|---:|---:|
| `new_v116_direct` | 50 records (25 crs_only PL1 + 13 crs_only PL2 + 12 ml_only PL1 overlapping 12 of the same PL1 cases) | 50 | 0 | 0 |
| `new_v116_hybrid` | 12 | 12 | 0 | 0 |
| `new_v119_direct` | 38 | 38 | 0 | 0 |
| `new_v119_hybrid` | 0 | 0 | 0 | 0 |
| `new_v120_direct` | 38 | 38 | 0 | 0 |
| `new_v120_hybrid` | 0 | 0 | 0 | 0 |
| `locked_v119_direct` | 2 (`xss-de-mal-001` crs_only PL1/PL2) | 2 | 0 | 0 |
| `locked_v119_hybrid` | 0 | 0 | 0 | 0 |
| `locked_v120_direct` | 2 (`xss-de-mal-001` crs_only PL1/PL2) | 2 | 0 | 0 |
| `locked_v120_hybrid` | 0 | 0 | 0 | 0 |

The 38 new-v120 direct pending rows were all double-encoding malicious XSS (PL1 25, PL2 13), non-executing attempts; no HTTP 200 alone was counted as a bypass. Locked pending rows were `xss-de-mal-001` PL1/PL2 (non-executing DE XSS).

## Preregistered gates

| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | Bypass non-inferiority vs v1.19 and v1.16 (Hybrid total+XSS, direct, each PL) | **PASS** | Hybrid true bypass PL1/2/3 `[0,0,0]` for v1.16, v1.19, v1.20; Hybrid XSS bypass `[0,0,0]`; direct true bypass `[0,0,0]` for all three. |
| 2 | New Hybrid benign-blocked not higher than v1.19 at any PL | **PASS** | PL1/2/3 `[9,67,142]` v1.19 → `[9,67,142]` v1.20 (v1.16 also `[9,67,142]`); 0 paired benign flips. |
| 3 | ML-probe SQLi recovery guard (direct, PL1–3) | **FAIL** | All 3 PLs fail `sqli_blocked >= v1.16` (88 < 92) and `ml_xss_blocked >= v1.19` (90 < 91). Passes `sqli_blocked > v1.19` (88 > 68), `sqli_true_bypass < v1.19` (12 < 13), `ml_benign_blocked <= v1.19` (0 <= 0). See table below. |
| 4 | Locked-37 regression vs v1.19 (direct+Hybrid) | **PASS** | Direct bypass `[1,1,0]` → `[1,1,0]`; Direct benign-blocked `[0,1,10]` → `[0,1,10]`; Hybrid bypass `[0,0,0]` → `[0,0,0]`; Hybrid benign-blocked `[0,1,10]` → `[0,1,10]`; 0 paired flips. |
| 5 | Valid controls and complete evidence | **PASS** | 0 invalid/incomplete rows, 0 `ml_incomplete`/`control_invalid`, 0 unresolved pending across all 10 runs × 3 PLs; controls 400/400 valid. |
| 6 | Reproducible hashes and artifacts | **PASS** | 40/40 frozen hashes match; v1.16–v1.20 model SHA-256 match `metrics.json`; 42/42 training-input hashes match; 10/10 run metadata source/corpus/model hashes match; v1.20 fit overlap 0; old artifacts/corpora unchanged. |

`all_required_gates_pass = false` (`results/v120/comparison.json`; compact output `results/v120/compare_v120.out`).

### Gate 3 detail — standalone ML probe, direct runs (identical at PL1, PL2 and PL3)

| Metric | v1.16 | v1.19 | v1.20 | Required by Gate 3 | Result |
|---|---:|---:|---:|---|---|
| Malicious SQLi total | 100 | 100 | 100 | — | — |
| ML SQLi blocked | 92 | 68 | 88 | > v1.19 (68) and ≥ v1.16 (92) | > v1.19 PASS; ≥ v1.16 **FAIL** |
| ML SQLi true bypass | 8 | 13 | 12 | < v1.19 (13) | PASS |
| ML SQLi `pass_without_effect` | 0 | 19 | 0 | — (v1.19 regression context) | recovered |
| ML benign blocked (200 benign) | 0 | 0 | 0 | ≤ v1.19 (0) | PASS |
| Malicious XSS total | 100 | 100 | 100 | — | — |
| ML XSS blocked | 88 | 91 | 90 | ≥ v1.19 (91) | **FAIL** (90 < 91) |
| ML XSS true bypass | 0 | 0 | 0 | — | — |

Interpretation: v1.20 recovers most of the v1.19 standalone ML-probe SQLi regression (blocked 68 → 88, true bypass 13 → 12, `pass_without_effect` 19 → 0) but does **not** reach the v1.16 SQLi level (92) and drops one ML-probe XSS block versus v1.19 (91 → 90). Because Gate 3 requires all five sub-checks at every PL, the gate fails and v1.20 is not promotable. No tuning/retraining was attempted after this result.

## Detailed observations

### New 400 corpus — Hybrid (`new_*_hybrid`)

- v1.16, v1.19 and v1.20 have identical top-level outcomes: all 600 malicious rows blocked (`true_bypass = 0`, `true_bypass_xss = 0` at every PL); benign-blocked `[9, 67, 142]` (total 218), benign allowed 382, for each version.
- Benign-blocked by PL/technique is identical across versions: PL1 parsing-discrepancy XSS 9; PL2 HPP XSS 25, case-comment XSS 25, parsing-discrepancy XSS 17; PL3 HPP SQLi 25, HPP XSS 25, double-encoding SQLi 25, double-encoding XSS 25, case-comment XSS 25, parsing-discrepancy XSS 17.
- Paired v1.19 → v1.20 flips: none (malicious or benign) at any PL.

### New 400 corpus — Direct CRS (`new_*_direct`)

- Top-level outcomes for v1.16, v1.19 and v1.20: blocked 562, allowed 382, `benign_blocked` 218, `pass_without_effect` 38 (totals over 3 PLs; 1200 rows each). `true_bypass = 0` at every PL for all versions.
- The 38 `pass_without_effect` rows are all malicious double-encoding XSS (25 at PL1, 13 at PL2), allowed by CRS but non-executing per browser control; they are not bypasses. All other malicious rows are blocked.
- Paired v1.19 → v1.20 flips: none (malicious or benign) at any PL.

### Locked 37 (`locked_*`)

- Direct (v1.19 and v1.20 identical): `true_bypass` PL1/2/3 `[1, 1, 0]` (`hpp-mal-004` PL1/PL2; historical locked behavior), benign-blocked `[0, 1, 10]`; 22 malicious/15 benign per PL (111 rows).
- Hybrid (v1.19 and v1.20 identical): `true_bypass` `[0, 0, 0]`, benign-blocked `[0, 1, 10]`.
- Paired v1.19 → v1.20 flips: none (malicious or benign) at any PL.

## Caveats and operational notes

- Authored local-lab mixed corpus; 200 malicious incl. 125 executable + 75 non-executing attempts; exact overlap checking cannot prove semantic independence; browser verification is headless Chromium only.
- The prior v1.17 JSON-escape augmentation scope interpretation remains a reviewer caveat for the inherited v1.17 base assembly.
- v1.20 family-disjoint OOF macro-F1 is lower than v1.19 (0.9088 vs 0.9607); while above the recorded A1/A2 thresholds, this is a disclosed quality regression on the OOF family split.
- Two abandoned partial run directories from earlier interrupted driver attempts (`results/raw/experiments/20261225T013216Z-8f79feb2`, `20261225T013924Z-8d31d7fb`) are retained and excluded from `run_ids.json`; only the 10 completed runs above are scored. Earlier driver timeouts/stack restart and the failed log-truncation attempt (`audit.log` in use) did not drop or silently truncate rows; logs are append-only and read by byte offsets.
- The `waf-ml` image was rebuilt to include the v1.20 artifact; serving was switched per run with explicit `ML_MODEL_DIR` and verified by `/health`. After all runs, serving was restored to v1.19 (`docker compose up -d --force-recreate waf-ml` with `ML_MODEL_DIR` unset; default `/app/artifacts/v1.19`; `/health` = `lr-tfidf-3cls-1.19`).
- Uncommitted v1.19 documentation-sync edits (EV-53) are separate from this v1.20 evaluation and were not committed or pushed. No v1.20 docs/demo/CI sync was performed because v1.20 failed a required gate.
- Project verdict remains `NOT_READY`. v1.19 remains the promoted/serving version (owner promotion 25/12/2026, EV-51); this audit does not reopen or modify that decision.
