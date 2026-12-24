# v1.19b larger mixed held-out preregistration — 320 cases (SQLi + XSS)

**Status:** frozen before any scored run on this new 320-case corpus. The v1.19 candidate was
already trained and locked before this corpus existed; no retraining, tuning or model change is
performed by this protocol.  
**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout`  
**Scope:** new evaluation corpus only; v1.16/v1.17/v1.18/v1.19 artifacts and old corpora/evidence
remain unchanged. The earlier 160-case v1.19 corpus remains frozen historical/aborted evaluation
and is not modified.

## Question

Does the locked v1.19 candidate (v1.18 assembly plus benign encoded/escaped/case counterexamples;
unchanged features/classifier/threshold 0.5) avoid false-positive regressions while preserving
bypass detection on a new, larger 320-case mixed SQLi+XSS corpus and on the locked-37 regression
corpus, relative to serving v1.16?

This is a bounded local-lab result, not a production-traffic claim.

## Evaluation sets

1. **New 320-case mixed held-out (`v119b-heldout-20261224`, unique `m320-NNN` decoys):**
   four techniques × 80 cases; each technique has 20 malicious SQLi + 20 malicious XSS + 20 benign
   SQLi-style + 20 benign XSS-style:
   - `hpp`: SQLi first-value duplicate execution (20) + XSS first-value duplicate execution (20).
   - `parsing-discrepancy`: SQLi JSON-unicode/chunked execution (20) + non-executing XSS
     body/wrong-case/unicode attempts (20).
   - `case-comment`: SQLi comment/mixed-case execution (20) + executing XSS mixed-case/comment (20).
   - `double-encoding`: SQLi legacy `control:none` non-executing attempts (20) + non-executing
     XSS percent/double-percent attempts (20).
   Total **160 malicious / 160 benign** (SQLi 80/80, XSS 80/80). Among malicious: 80 are
   executable (40 SQLi direct app semantic effect + 40 XSS browser execution) and 80 are
   non-executing attempts measured for WAF block/validity, not true bypass.
2. **Locked 37 regression:** `dataset/bypass/` (22 malicious / 15 benign, SQLi + XSS), re-scored
   fresh under this protocol for v1.16 baseline and v1.19 candidate with browser verification.
   Old locked evidence is not modified.
3. **Reference-only:** old held-out 150, SQLi heldout 300, XSS heldout 160, earlier mixed 160,
   extended 204 and all training rows are not used for training, tuning, gate changes, or new
   metrics.

Pre-run checks before freeze:
- Exact normalized overlap (`strip().lower()`): **423** distinct normalized values; **0** overlaps
  with locked 37, extended 204, old 150, SQLi 300, XSS 160, earlier mixed 160, reconstructed
  v1.16/v1.17/v1.18/v1.19 fit inputs, and 0 internal duplicates.
- Direct/Playwright controls (`results/v119b/control_mixed.py`, `control_result.json`):
  **320/320 valid** (160/160 SQLi app-control and 160/160 XSS direct/escaped/browser-control);
  40 expected-executed XSS malicious cases set expected titles in headless Chromium; 40 expected
  non-executing malicious and 80 benign XSS cases did not execute; escaped control did not execute.
- `playwright-cli` spot check (`results/v119b/playwright_cli_spotcheck.txt`): executed HPP and
  case-comment payloads produced expected titles (`V119B-HPP-XSS-001`, `V119B-CC-XSS-001`), while
  benign and escaped-control pages had empty title.

## Model status (locked, no training in this protocol)

Candidate is the unchanged `waf-ml/artifacts/v1.19/model.joblib` (SHA-256
`04c8b7500500cdf37b42946ad5c0b02e7f47b12428c8bcfe291ba694a23c1838`), trained before the new
320-case corpus existed and never exposed to any held-out corpus: v1.18 assembly + benign
counterexamples added to base fit rows (4,239 benign variants: JSON-escape, single/double URL,
case; unchanged features/classifier/threshold/splits). Baseline is unchanged v1.16 artifact
(SHA-256 `c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7`). v1.17/v1.18 artifacts
also remain intact.

## Frozen protocol

- Freeze and hash this preregistration and the 320-case corpus before any scored run on it.
- Run the new 320 corpus and locked 37 against **v1.16 baseline first** (direct CRS and Hybrid
  enforcement, PL1–3), then against **v1.19 candidate** (same configurations/levels), same
  runner/stack/CRS/threshold and explicit `ML_MODEL_DIR`; verify `/health` version and artifact
  SHA per run. Keep all raw run directories.
- Browser XSS oracle: pending malicious XSS allowed rows are resolved using pre-run Playwright
  app-control execution evidence combined with each run's WAF allow/block evidence; blocked rows
  stay blocked; allowed executed rows with no CRS detection become `true_bypass_xss`; allowed
  non-executing rows become `pass_without_effect`. HTTP 200 alone is never a bypass. Any
  unresolved pending row or browser failure invalidates the evidence gate.
- `control_invalid` and incomplete rows are reported, never silently dropped. Do not change
  features, threshold, corpus, labels, gate, recipe or v1.19 model after seeing scored results.
  CRS-direct and Hybrid results are separate.

## Pass criteria (all required)

1. **Mixed efficacy/non-inferiority:** Hybrid `true_bypass` (total, including browser-verified
   XSS) and `true_bypass_xss` counts on the 160 malicious mixed cases for v1.19 do not exceed
   v1.16 at any PL (PL1–3); direct CRS `true_bypass` also does not exceed v1.16 at any PL.
   Report paired flips, SQLi/XSS and per-technique breakdowns, Wilson 95% intervals.
2. **Mixed false positives:** Hybrid benign-blocked counts on the 160 benign mixed cases for
   v1.19 do not exceed v1.16 at any PL.
3. **Locked-37 regression:** fresh paired runs show no more Hybrid true bypasses (including
   browser-verified XSS bypasses) than v1.16 at each PL on the 22 malicious locked cases, and
   no more Hybrid benign-blocked cases at each PL on the 15 benign locked cases.
4. **Evidence validity:** zero `control_invalid`, zero incomplete rows, zero `ml_incomplete`, and
   zero unresolved pending rows across all 8 runs × 3 PLs; all direct controls valid.
5. **Reproducibility:** frozen preregistration/corpus hashes, v1.16/v1.17/v1.18/v1.19 model
   hashes, v1.19 training-input hashes, zero overlap between this corpus and v1.19 fit inputs,
   run metadata source/corpus/model hashes, and preserved old artifacts/corpora all match.

Passing all gates makes v1.19 a promotion candidate only; it does not authorize promotion.
Failure means keep v1.16 serving and do not promote v1.19.

## Known limits

Authored local-lab mixed corpus (160 malicious: 80 executable, 80 non-executing attempts);
exact-overlap checking cannot prove semantic independence; browser execution verified in headless
Chromium only. The v1.17 JSON-escape augmentation interpretation caveat remains for reviewer
acceptance before any promotion, and v1.16 remains the serving version.
