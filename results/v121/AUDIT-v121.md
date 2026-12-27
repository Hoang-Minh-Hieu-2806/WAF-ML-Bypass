# v1.21 audit — 480-case mixed SQLi+XSS held-out (candidate)

**Date:** 2026-12-25 (final update 2026-12-27 15:10 UTC+7)  
**Branch:** `feat/v117-heldout` (no commit/push performed)  
**Status:** evaluation **complete** — all 10 runs finished; `compare_v121.py` exited 0 at 15:10:48 UTC+7. **Prereg verdict: 5/6 gates PASS, Gate 5 (evidence validity) FAILS → v1.21 was NOT promoted by the gate; v1.19 is the last gate-passing version.** Serving was restored to `lr-tfidf-3cls-1.19` at 15:10:54 UTC+7. **Owner override (2026-12-27 16:11 UTC+7):** the project owner explicitly directed v1.21 to be the project's primary/serving version despite Gate 5 failure; `/health` now reports `lr-tfidf-3cls-1.21` (see `results/v121/PROMOTION-20261227.md`). The Gate 5 evidence verdict below is unchanged and the 15 invalid/incomplete rows remain disclosed.

## Frozen inputs and pre-run checks

- Freeze timestamp: `2026-12-25T07:07:23Z` (`results/v121/frozen_hashes.json`), before any scored run on the 480-case corpus and before training v1.21.
- `waf-ml/PREREG-v121.md`: `4f05b53efc44e1d6503d8670d5e9781fc824d668b97fc15810b8442d42ad09fe`
- `dataset/bypass-extended/v121-heldout-20261225/README.md`: `90ade92639e72b0304757395df9406aa96f6f0d0ed4cceb1f06d833fa9e82bfd`
- `dataset/bypass-extended/v121-heldout-20261225/build_cases.py`: `c97221614be8ae8c48f1a3cd23bd21b3230f0a659c45bf8af2a67bc15bb54bf9`
- `hpp/cases.json`: `797fbce2bf8d7e57225907de83dce2a0f314352a9072290e050fc87cdcba3d79`
- `parsing-discrepancy/cases.json`: `3b23364e409ae1a5d35d51f9029b461dd5752ec07c0be07d2dbff11f5fcbeab4`
- `case-comment/cases.json`: `afefd57a0fd83384fb5ef4d47bf38e462703de06469ad16cf771099cc5ec3c47`
- `double-encoding/cases.json`: `fcbe9c131444964539ff5b28082ac469d5790e4e7973ee9887cae62574647c9b`
- Overlap (`results/v121/overlap.py`, `overlap_result.txt`): **630** distinct normalized values; **0** overlaps with old_all (locked 37, extended 204, old 150, SQLi 300, XSS 160, mixed 160, v1.19b 320, v1.20 400), reconstructed v1.16–v1.21 fit inputs, and 0 internal duplicates.
- Direct/Playwright controls (`results/v121/control_v121.py`, `control_result.json`): **480/480 valid** (240/240 SQLi, 240/240 XSS); 60 expected-executed XSS malicious cases executed in browser; 60 non-executing XSS malicious and 120 benign XSS cases did not execute; escaped control did not execute.
- `playwright-cli` spot check (`results/v121/playwright_cli_spotcheck.txt`):
  - `xss_executed_hpp` → title `V121-HPP-XSS-001`
  - `xss_executed_cc` → title `V121-CC-XSS-001`
  - `xss_benign` → title `""`
  - `xss_escaped_control` → title `""`

## Corpus composition (480 cases)

| Technique | Malicious SQLi | Malicious XSS | Benign SQLi-style | Benign XSS-style | Total |
|---|---:|---:|---:|---:|---:|
| `hpp` | 30 | 30 | 30 | 30 | 120 |
| `parsing-discrepancy` | 30 | 30 | 30 | 30 | 120 |
| `case-comment` | 30 | 30 | 30 | 30 | 120 |
| `double-encoding` | 30 | 30 | 30 | 30 | 120 |
| **Total** | **120** | **120** | **120** | **120** | **480** |

Total: **240 malicious / 240 benign**; SQLi 120 mal / 120 ben; XSS 120 mal / 120 ben.
Executable malicious split: **150 executable** (HPP 60, parsing-discrepancy SQLi 30, case-comment 60)
and **90 non-executing attempts** (parsing-discrepancy XSS 30, double-encoding SQLi 30,
double-encoding XSS 30).

## v1.21 artifact and training disclosure

- Artifact: `waf-ml/artifacts/v1.21/` — `lr-tfidf-3cls-1.21`, sklearn **1.7.1** (joblib 1.4.2), threshold 0.5, `model.joblib` SHA-256 `29921fcb068527e0e1edd2bbea11fa00275c44a754ec6e5fd4311e47dba090cb` (matches `metrics.json`).
- Fit rows: **36,048** = 33,048 v1.16/v1.4 base rows (no benign rows added directly to the base) + 3,000 family-balanced pool rows; class counts benign 18,128 / sqli 8,363 / xss 9,557.
- v1.21 additions: HPP-merge variants **442** generated and added (382 malicious: 47 families × 8 + 1 family × 6; 60 benign: 15 families × 4; 1,153 benign decoys available); malicious SQLi double-URL **196** added; benign encoded/escaped/case contrast **327** added; v1.17 JSON-escape and v1.18 XSS evasion variants retained; pre-balance rows dropped for eval overlap 6. Fit-input diff vs v1.19: 40,287 → 36,048 (+627 added / −4,866 removed by the fixed v1.17-base assembly).
- Family-disjoint OOF (new-only families): macro-F1 **0.9274** (benign 0.8965, sqli 0.9164, xss 0.9694) — higher than v1.20's 0.9088 but lower than v1.19's 0.9607; above the recorded A1 ≥ 0.80 and A2 ≥ 0.70 thresholds. External HttpParams payload-level macro-F1 **0.9970** (10,207 rows; v1.20 was 0.9980).
- Final fit trained/scored only in the container-pinned environment (`scikit-learn 1.7.1`, `joblib 1.4.2`); no host sklearn training artifact was used. Recipe and threshold fixed before any scored v1.21 run.
- Fit overlap in `metrics.json`: locked_37 0, extended_204 **8** (inherited baseline overlap identical to v1.18/v1.19/v1.20; not one of the preregistered zero-overlap corpora), old_150 0, heldout_300 0, xss_160 0, mixed_160 0, mixed_320 0, mixed_400 0, mixed_480 0.

## Runs (PL1/2/3; same runner/stack/threshold 0.5; explicit model dir)

All 10 runs completed (listed in `results/v121/run_ids.json`; per-run evidence is under `results/raw/experiments/<run_id>/`). Outcome counts are summed over PL1–PL3 after XSS oracle resolution.

| Run key | Run ID | Backend | Model | Rows | Outcome counts |
|---|---|---|---|---:|---|
| `new_v116_direct` | `20261225T070942Z-90f6679c` | direct | `lr-tfidf-3cls-1.16` | 1440 | blocked 673, allowed 460, benign_blocked 260, pass_without_effect 45, control_invalid 2 |
| `new_v116_hybrid` | `20261226T101130Z-00932fa0` | ml | `lr-tfidf-3cls-1.16` | 1440 | blocked 704, allowed 458, benign_blocked 260, pass_without_effect 15, control_invalid 1, unclassified 1, missing_audit 1 |
| `new_v119_direct` | `20261226T115657Z-e6e52ac4` | direct | `lr-tfidf-3cls-1.19` | 1440 | blocked 673, allowed 460, benign_blocked 260, pass_without_effect 45, control_invalid 2 |
| `new_v119_hybrid` | `20261226T203203Z-f415d4f1` | ml | `lr-tfidf-3cls-1.19` | 1440 | blocked 718, allowed 459, benign_blocked 260, missing_audit 3 |
| `locked_v119_direct` | `20261226T233337Z-f0bcf88a` | direct | `lr-tfidf-3cls-1.19` | 111 | blocked 58, allowed 34, benign_blocked 11, pass_without_effect 6, true_bypass 2 |
| `locked_v119_hybrid` | `20261226T234650Z-c9140d6b` | ml | `lr-tfidf-3cls-1.19` | 111 | blocked 66, allowed 34, benign_blocked 11 |
| `new_v121_direct` | `20261226T235759Z-7d8a4071` | direct | `lr-tfidf-3cls-1.21` | 1440 | blocked 675, allowed 459, benign_blocked 259, pass_without_effect 45, control_invalid 1, transport_error 1 |
| `new_v121_hybrid` | `20261227T040951Z-bbf0e925` | ml | `lr-tfidf-3cls-1.21` | 1440 | blocked 720, allowed 458, benign_blocked 260, unclassified 2 |
| `locked_v121_direct` | `20261227T074259Z-a2181892` | direct | `lr-tfidf-3cls-1.21` | 111 | blocked 58, allowed 34, benign_blocked 11, pass_without_effect 6, true_bypass 2 |
| `locked_v121_hybrid` | `20261227T075741Z-9e74e2a5` | ml | `lr-tfidf-3cls-1.21` | 111 | blocked 66, allowed 34, benign_blocked 11 |

Run timing (UTC+7): `new_v121_hybrid` 2026-12-27 11:10:02–14:42:59; `locked_v121_direct` 14:42:59–14:57:40; `locked_v121_hybrid` 14:57:40–15:10:15; driver exited 15:10:26.

## Browser XSS oracle resolution

Pending XSS execution rows were resolved with the frozen pre-run app-control oracle (`results/v121/control_result.json` for `new_*` runs; `results/v118-xss/control_result_locked.json` for `locked_*` runs); no row was dropped. Per-run resolution is recorded in `results/v118-xss/browser_evidence/<run_id>.json`; the final batch run is in `results/v121/pending_resolution.json` (`failed: []`).

| Run key | Pending before | Resolved | Executed | Pending after |
|---|---:|---:|---:|---:|
| `new_v116_direct` | 60 | 60 | 0 | 0 |
| `new_v116_hybrid` | 15 | 15 | 0 | 0 |
| `new_v119_direct` | 45 | 45 | 0 | 0 |
| `locked_v119_direct` | 2 | 2 | 0 | 0 |
| `new_v121_direct` | 45 | 45 | 0 | 0 |
| `locked_v121_direct` | 2 | 2 | 0 | 0 |

Total **169** pending rows resolved, **0** executed, **0** pending remaining. All other runs (`new_v119_hybrid`, `locked_v119_hybrid`, `new_v121_hybrid`, `locked_v121_hybrid`) had 0 pending. `pending_execution_unverified` is 0 in every run × PL in `comparison.json`.

## Preregistered gates

Final outputs from `results/v121/compare_v121.py` (`results/v121/comparison.json`, `results/v121/compare_v121.out`; exit 0, 2026-12-27 15:10:48 UTC+7):

| Gate | Result | Evidence |
|---|---|---|
| 1 Bypass non-inferiority vs v1.19 and v1.16 | **PASS** | New 480: hybrid `true_bypass` and `true_bypass_xss` = 0 at PL1–3 for v1.16/v1.19/v1.21; direct `true_bypass` = 0 at PL1–3 for all three; all four comparisons true. |
| 2 New benign blocked ≤ v1.19 | **PASS** | Hybrid benign_blocked v1.19 = [10, 80, 170], v1.21 = [10, 80, 170], v1.16 = [10, 80, 170]. |
| 3 ML-probe SQLi recovery | **PASS** | Pass on PL1, PL2, PL3 (details below). |
| 4 Locked-37 regression vs v1.19 | **PASS** | Hybrid v1.19/v1.21: bypass [0,0,0], benign_blocked [0,1,10]; direct v1.19/v1.21: bypass [1,1,0], benign_blocked [0,1,10]. |
| 5 Valid controls and complete evidence | **FAIL** | 28 `invalid_or_incomplete_rows` violations across **15 unique rows** in 6 runs; 0 unresolved pending. Details below. |
| 6 Reproducible hashes and artifacts | **PASS** | `issues: []`; all artifacts v1.16–v1.21 match `metrics.json`; frozen prereg/corpus hashes match; v1.21 training-input hashes match; zero overlap for required corpora; all 10 runs have identical `source_sha256` (17 files, also matching current files), matching corpus hashes/scopes, and expected model version + artifact SHA per PL. |

**Overall: `all_required_gates_pass: false`.** Gate 5 failure is an evaluation-evidence gate, not a model-behavior gate: the model-behavior gates (1–4, 6) all pass, but the prereg requires zero invalid/incomplete rows across all 10 runs × 3 PLs and defines no rerun rule. Per prereg, failure means **do not promote v1.21; keep v1.19 serving**.

**Gate 3 per-PL ML-probe breakdown (direct runs):**

| PL | SQLi blocked v1.16 / v1.19 / **v1.21** | SQLi true bypass v1.16 / v1.19 / **v1.21** | ML benign blocked v1.19 / v1.21 | ML XSS blocked v1.16 / v1.19 / **v1.21** |
|---|---:|---:|---:|---:|
| PL1 | 91 / 70 / **98** | 21 / 20 / **11** | 0 / 0 | 98 / 106 / **109** |
| PL2 | 91 / 70 / **98** | 21 / 20 / **11** | 0 / 0 | 96 / 108 / **109** |
| PL3 | 91 / 70 / **98** | 21 / 20 / **11** | 0 / 0 | 98 / 108 / **109** |

All five Gate 3 checks (`sqli_blocked_gt_v119`, `sqli_blocked_ge_v116`, `sqli_true_bypass_lt_v119`, `ml_benign_blocked_le_v119`, `ml_xss_blocked_ge_v119`) are true at PL1–3.

**Gate 5 failing rows (all in the new-480 runs; both locked runs are clean; 0 pending everywhere):**

`comparison.json` counts 28 violations because a row can fail both the CRS and ML-probe checks. Unique failing rows = **15**:

- `new_v116_direct` (PL2, 2 rows, 4 violations): `m480-pd-xss-mal-006`, `m480-pd-xss-mal-007` — `control_invalid` (HTTP 403; CRS + ML control_invalid).
- `new_v116_hybrid` (PL1–2, 3 rows, 6 violations): `m480-hpp-xss-ben-002` — `unclassified` (HTTP 502; CRS + ML); `m480-hpp-xss-ben-003` — `control_invalid` (HTTP 200; CRS + ML); `m480-cc-xss-mal-010` (PL2) — `missing_audit` (HTTP 403; ML missing).
- `new_v119_direct` (PL1, 2 rows, 4 violations): `m480-cc-xss-mal-015`, `m480-cc-xss-mal-016` — `control_invalid` (HTTP 403; CRS + ML control_invalid).
- `new_v119_hybrid` (PL1–2, 3 rows, 5 violations): `m480-cc-xss-mal-002` (PL1) and `m480-cc-xss-mal-002` (PL2) — `missing_audit` (HTTP 403; ML missing); `m480-de-xss-ben-007` (PL2) — `missing_audit` (HTTP 200; ML allowed).
- `new_v121_direct` (PL3, 3 rows, 5 violations): `m480-pd-xss-ben-019` — top-level `benign_blocked` (HTTP 403) but ML probe `unclassified`; `m480-pd-xss-ben-020` — `control_invalid` (HTTP 403; CRS + ML); `m480-pd-xss-ben-021` — `transport_error` (no HTTP response; ML `unclassified`).
- `new_v121_hybrid` (PL1, 2 rows, 4 violations): `m480-cc-xss-ben-012` (HTTP 200), `m480-cc-xss-ben-013` (HTTP 502) — `unclassified` (CRS + ML).

`new_v121_direct` and `new_v121_hybrid` therefore also carry invalid/incomplete rows; no rerun was performed (prereg has no rerun rule; any rerun would require explicit owner decision and honest documentation as a new evaluation).

## Detailed observations

- On the standalone ML probe (direct runs), v1.21's HPP-merge augmentation recovers SQLi detection as intended: SQLi blocked rises 70 → 98 per PL (above v1.16's 91), SQLi true bypass drops 20 → 11 per PL, ML benign blocks stay 0, and ML XSS blocked rises to 109 (≥ v1.19's 106/108/108).
- End-to-end on this 480 corpus, v1.21 matches the baselines: new-480 hybrid true bypass is 0/0/0 for v1.16/v1.19/v1.21, direct true bypass is 0/0/0, and benign_blocked is identical 10/80/170 across all three models at PL1–3. Locked-37 v1.21 is also identical to v1.19 in every PL (`paired_pl` flips are empty for all scopes/backends).
- v1.21's measurable improvement is therefore confined to direct-mode ML-probe SQLi recovery on this corpus; no end-to-end bypass or false-positive improvement was observed.
- 169 XSS pending rows were resolved across 6 runs with the frozen pre-run control oracle; all resolved rows were non-executing (`executed=0`), and `pending_resolution.json` recorded `failed: []`. Final `pending_execution_unverified` = 0 across all runs and PLs.

## Caveats and operational notes

- Authored local-lab corpus; 240 malicious incl. 150 executable + 90 non-executing attempts; exact overlap checking cannot prove semantic independence; browser verification is headless Chromium only.
- HPP-merge variants are synthetic concatenations of pre-balance training rows and benign training decoys (both orders), not real dual-parameter traffic; no `waf-ml/app.py`/per-field inference change was made.
- The prior v1.17 JSON-escape augmentation scope interpretation remains a reviewer caveat for the inherited v1.17 base assembly.
- v1.21 family-disjoint OOF macro-F1 0.9274 is below v1.19's 0.9607 (above recorded A1/A2 thresholds); external macro-F1 0.9970 is slightly below v1.20's 0.9980.
- v1.20 failed Gate 3 and is not promoted; **v1.21 fails Gate 5 and is not promoted** (all behavioral/reproducibility gates pass). **v1.19 remains the promoted and serving version**; serving was restored to `lr-tfidf-3cls-1.19` at 15:10:54 UTC+7 and `/health` confirms it. No v1.21 docs/demo/CI sync, commit or push was performed. Project verdict remains `NOT_READY`.
- Operational note (speed diagnostics, 2026-12-27 ~11:30–12:05 UTC+7): **8 probe lines** were appended to `logs/application/integrated/app.jsonl` while measuring bind-mount append latency (timestamp values `probe`, `probe-app`, `probe-speed`, `probe-host`; `case_id`: null; `raw_target` `/probe*`). **Correction from read-only diagnosis:** these probe writes interleaved with concurrent app records and corrupted 5 `app.jsonl` lines (35415, 35417, 35419, 36119, 36122), directly causing 2 Gate 5 failing rows (`new_v121_hybrid` PL1 `m480-cc-xss-ben-012` base app record truncated; `new_v121_direct` PL3 `m480-pd-xss-ben-021` ML-probe `-ml` app record lost; that row also had a 15.03s WAF timeout). The earlier statement that "no metrics were affected" was inaccurate. The probes were left in place rather than rewriting the log mid-run. A Windows Defender exclusion for the repo `logs` folder was also added (~12:00 UTC+7) via admin UAC; no repository file was changed and append latency did not measurably improve (bind-mount bottleneck).
- Evaluation speed: run 8 was slowed by ~8s per container append to the growing bind-mounted `app.jsonl`; no source/compose/runner change was made mid-evaluation to preserve Gate 6 source-hash equality.
- The 15 invalid/incomplete rows are transient operational/audit failures (HTTP 502/403 control failures, missing audit, transport error, unclassified outcomes) affecting runs 1–4, 7 and 8 across models v1.16, v1.19 and v1.21; they were not silently dropped or relabeled. Gate 5 fails for the whole 10-run evaluation.
