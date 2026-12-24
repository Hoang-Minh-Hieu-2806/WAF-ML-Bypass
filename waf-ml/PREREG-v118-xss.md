# v1.18 XSS held-out preregistration — XSS-inclusive candidate and 160-case corpus

**Status:** frozen before any v1.18 training and before any scored run on the new XSS corpus.  
**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout`  
**Parent:** `7ed5667`  
**Scope:** new candidate only; v1.16, v1.17, old corpora and old evidence remain unchanged.

## Question

Does a v1.18 candidate (v1.17 data assembly plus deterministic XSS evasion augmentation, unchanged
features/classifier/threshold) avoid worsening XSS true bypasses, benign false positives, and
locked-37 regression relative to the serving v1.16 baseline on a new frozen 160-case XSS held-out
corpus, with browser-verified execution evidence?

This is a bounded local-lab result, not a production-traffic claim.

## Evaluation sets

1. **New XSS held-out (160 cases, all `vuln: xss`, `/comment`):** four techniques × 40 cases
   (20 malicious / 20 benign each):
   - `hpp`: 20 malicious executed (duplicate `text`, first-value payload), 20 benign.
   - `parsing-discrepancy`: 20 malicious non-executing attempts (GET form body, wrong-case
     parameter, literal unicode escapes; `expected_app_effect=not_executed`), 20 benign.
   - `case-comment`: 20 malicious executed (mixed-case tags/attributes + JS comments), 20 benign.
   - `double-encoding`: 20 malicious non-executing attempts (percent/double-percent encoded;
     `expected_app_effect=not_executed`), 20 benign.
   Total 80 malicious / 80 benign; 40 malicious can execute in the browser and 40 are
   non-executing attempts measured for WAF block/validity decisions, not true bypass.
2. **Locked 37 regression:** `dataset/bypass/` (22 malicious / 15 benign, SQLi + XSS), re-scored
   fresh under this protocol for v1.16 baseline and v1.18 candidate with browser verification.
   The old locked runs/evidence are not modified.
3. **Reference-only:** old held-out 150, new SQLi held-out 300, extended 204, and all training
   rows are not used for training, threshold selection, gate changes, or the new metrics below.

Pre-run checks before freeze:
- Exact normalized overlap (`strip().lower()`): 200 distinct normalized values; **0** overlaps
  with locked 37, extended 204, old held-out 150, new SQLi held-out 300, reconstructed v1.16 fit
  inputs, reconstructed v1.17 fit inputs, and 0 internal duplicates.
- Direct/escaped/Playwright controls (`results/v118-xss/control_result.json`): **160/160 valid**;
  all 40 expected-executed cases set the expected title in headless Chromium, all 40 expected
  non-executing malicious cases and 80 benign cases did not execute, escaped control did not
  execute. A `playwright-cli` spot check on the live app also observed the expected title marker.
- Exact-value checking does not prove semantic independence/authorship; see Known limits.

## Candidate training change (fixed before training)

`waf-ml/train_v118.py` starts from the exact v1.17 assembly (v1.16 base + JSON-escape variants
of malicious pre-balance family rows) and adds deterministic XSS evasion variants for every
malicious XSS row in the v1.16 pre-balance new-row pool (880 rows), keeping label/family/source:

1. **Mixed-case variant:** alternate case of HTML tag names and `on...` event-handler attribute
   names (JavaScript identifiers/strings unchanged).
2. **JS-comment variant:** insert `/*c*/` after opening `<script>`, at the start of event-handler
   values, and after `javascript:` URI prefixes.
3. **Double URL-encoded variant:** `quote(quote(text))` of the row.

Variants are deduplicated and dropped if they overlap any eval corpus (locked 37, extended 204,
old held-out 150, new SQLi held-out 300, new XSS held-out 160). Pre-balance rows and v1.17
variants overlapping eval corpora are also dropped and recorded (expected 0). Re-run existing
`_balance` (cap 1000/class), then fit with unchanged features, classifier, threshold 0.5, and
split protocol. Record all counts, fit-input diff, overlap counts and hashes in
`waf-ml/artifacts/v1.18/metrics.json`; write only to `waf-ml/artifacts/v1.18/`. Train in the
`waf-ml` container with pinned scikit-learn/joblib versions. The new held-out corpus is
evaluation-only and never used for training, row selection, or tuning.

## Frozen protocol

- Freeze and hash this preregistration and the 160-case corpus before training v1.18 or any
  scored run on it (training must not see held-out payloads/labels/outcomes).
- Run the new XSS corpus and locked 37 against **v1.16 baseline first** (direct CRS and Hybrid
  enforcement, PL1–3), then against **v1.18 candidate** (same four configurations/levels), using
  the same runner/stack/CRS/threshold and explicit `ML_MODEL_DIR`. Verify `/health` model
  version and artifact SHA per run. Keep all raw run directories.
- XSS browser oracle: pending malicious XSS allowed rows are resolved using the pre-run
  Playwright app-control execution evidence combined with each run's WAF allow/block evidence;
  blocked rows remain blocked, allowed executed rows with no CRS detection become
  `true_bypass_xss`, allowed non-executing rows become `pass_without_effect`. HTTP 200 alone is
  never a bypass. Unresolved pending rows or browser failures invalidate the evidence gate.
- `control_invalid`, incomplete and missing-ML rows are reported, never silently dropped.
- Do not change features, threshold, corpus, labels, gate, training recipe, or v1.18 model after
  seeing scored results. CRS-direct and Hybrid results are kept separate.

## Pass criteria (all required)

1. **XSS non-inferiority/efficacy:** Hybrid `true_bypass_xss` counts on the 80 malicious new XSS
   cases for v1.18 do not exceed v1.16 at any PL (PL1, PL2, PL3); direct CRS `true_bypass_xss`
   also does not exceed v1.16 at any PL. Report paired flips, per-technique breakdown and Wilson
   95% intervals (engineering gate, not a significance claim).
2. **New-corpus false positives:** Hybrid benign-blocked counts on the 80 benign new XSS cases
   for v1.18 do not exceed v1.16 at any PL.
3. **Locked-37 regression:** fresh paired runs show no more Hybrid true bypasses (including
   browser-verified XSS bypasses) than v1.16 at each PL on the 22 malicious locked cases, and
   no more Hybrid benign-blocked cases at each PL on the 15 benign locked cases.
4. **Evidence validity:** zero `control_invalid`, zero incomplete rows, zero `ml_incomplete`, and
   zero unresolved pending rows across all 8 runs × 3 PLs; all direct controls valid.
5. **Reproducibility:** frozen preregistration/corpus hashes, v1.16/v1.17/v1.18 model hashes,
   v1.18 training-input hashes, zero overlap between the new XSS corpus and v1.18 fit inputs,
   run metadata source/corpus/model hashes, and preserved old artifacts/corpora all match.

Passing all gates makes v1.18 a promotion candidate only; it does not authorize promotion.
Failure means keep v1.16 serving and do not promote v1.18.

## Known limits

Authored local-lab corpus, XSS-only for the new corpus, 80 malicious cases (40 browser-executable;
40 non-executing parsing/encoding attempts), exact-overlap checking cannot prove semantic
independence, and browser execution was verified in headless Chromium only. The v1.17 JSON-escape
augmentation interpretation caveat remains for reviewer acceptance before any promotion, and
v1.16 remains the serving version.
