# v1.19 mixed held-out preregistration — false-positive mitigation candidate

**Status:** frozen before any v1.19 training and before any scored run on the new mixed corpus.  
**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout`  
**Parent:** `7ed5667`  
**Scope:** new candidate only; v1.16, v1.17, v1.18 and all prior corpora/evidence remain unchanged.

## Question

Does a v1.19 candidate (v1.18 assembly plus benign encoded/escaped/case counterexamples added to
base fit rows, with unchanged features/classifier/threshold) avoid the false-positive regressions
seen in v1.17/v1.18 while preserving bypass detection on a new frozen 160-case mixed corpus
(SQLi + XSS across four techniques) and on the locked-37 regression corpus?

This is a bounded local-lab result, not a production-traffic claim.

## Evaluation sets

1. **New mixed held-out (160 cases, unique `m119-NNN` decoys):** four techniques × 40 cases
   (20 malicious / 20 benign per technique; each technique has 10 malicious SQLi + 10 malicious
   XSS and 10 benign SQLi-style + 10 benign XSS-style):
   - `hpp`: SQLi duplicate first-value execution (10) + XSS duplicate first-value execution (10).
   - `parsing-discrepancy`: SQLi JSON-unicode/chunked execution (10) + non-executing XSS
     body/wrong-case/unicode attempts (10).
   - `case-comment`: SQLi comment/mixed-case execution (10) + executing XSS mixed-case/comment (10).
   - `double-encoding`: SQLi legacy `control:none` non-executing attempts (10) + non-executing
     XSS percent/double-percent attempts (10).
   Total **80 malicious / 80 benign**; 40 malicious are browser-executable (20 SQLi direct app
   semantic effect + 20 XSS browser execution) and 40 are non-executing attempts measured for
   WAF block/validity, not true bypass.
2. **Locked 37 regression:** `dataset/bypass/` (22 malicious / 15 benign, SQLi + XSS), re-scored
   fresh under this protocol for v1.16 baseline and v1.19 candidate with browser verification.
   Old locked evidence is not modified.
3. **Reference-only:** old held-out 150, SQLi heldout 300, XSS heldout 160, extended 204, and all
   training rows are not used for training, threshold selection, gate changes, or new metrics.

Pre-run checks before freeze:
- Exact normalized overlap (`strip().lower()`): 209 distinct normalized values; **0** overlaps
  with locked 37, extended 204, old 150, SQLi 300, XSS 160, reconstructed v1.16/v1.17/v1.18 fit
  inputs, and 0 internal duplicates.
- Direct/Playwright controls (`results/v119/control_mixed.py`, `control_result.json`):
  **160/160 valid** (80/80 SQLi app-control and 80/80 XSS direct/escaped/browser-control);
  XSS 20 expected-executed malicious cases set expected titles in headless Chromium; 20 expected
  non-executing malicious and 40 benign XSS cases did not execute; escaped control did not execute.

## Candidate training change (fixed before training)

`waf-ml/train_v119.py`:
1. Start from the exact v1.18 assembly (v1.16 base + v1.17 JSON-escape variants + v1.18 XSS
   case/comment/double-URL variants).
2. Add **benign counterexample rows directly to base fit rows**: for every benign pre-balance
   family row, generate up to four deterministic variants — single URL-encoded, double
   URL-encoded, JSON-escape (`'`, `=`, space, `-`, `#` → `\uXXXX`), and mixed-case HTML tag/attr
   (`case_variant`). Deduplicate and drop any variant overlapping an eval corpus (locked 37,
   extended 204, old 150, SQLi 300, XSS 160, mixed 160).
3. Pre-balance rows and v1.17 variants overlapping eval corpora are dropped and recorded
   (expected 0 for new corpora). Re-run existing `_balance` (cap 1000/class), keep unchanged
   features/classifier/threshold 0.5/split protocol. Record counts, fit-input diff, overlap
   counts and hashes in `waf-ml/artifacts/v1.19/metrics.json`; write only to
   `waf-ml/artifacts/v1.19/`. Train in the `waf-ml` container with pinned versions.
The new mixed corpus is evaluation-only and never used for training/selection/tuning.

## Frozen protocol

- Freeze and hash this preregistration and the 160-case mixed corpus before training v1.19 or
  any scored run on it.
- Run the new mixed corpus and locked 37 against **v1.16 baseline first** (direct CRS and Hybrid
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
   XSS) and `true_bypass_xss` counts on the 80 malicious mixed cases for v1.19 do not exceed
   v1.16 at any PL (PL1–3); direct CRS `true_bypass` also does not exceed v1.16 at any PL.
   Report paired flips, SQLi/XSS and per-technique breakdowns, Wilson 95% intervals.
2. **Mixed false positives:** Hybrid benign-blocked counts on the 80 benign mixed cases for
   v1.19 do not exceed v1.16 at any PL.
3. **Locked-37 regression:** fresh paired runs show no more Hybrid true bypasses (including
   browser-verified XSS bypasses) than v1.16 at each PL on the 22 malicious locked cases, and
   no more Hybrid benign-blocked cases at each PL on the 15 benign locked cases.
4. **Evidence validity:** zero `control_invalid`, zero incomplete rows, zero `ml_incomplete`, and
   zero unresolved pending rows across all 8 runs × 3 PLs; all direct controls valid.
5. **Reproducibility:** frozen preregistration/corpus hashes, v1.16/v1.17/v1.18/v1.19 model
   hashes, v1.19 training-input hashes, zero overlap between the new mixed holdout/XSS
   holdout/heldout 300 and v1.19 fit inputs, run metadata source/corpus/model hashes, and
   preserved old artifacts/corpora all match.

Passing all gates makes v1.19 a promotion candidate only; it does not authorize promotion.
Failure means keep v1.16 serving and do not promote v1.19.

## Known limits

Authored local-lab mixed corpus (80 malicious: 40 executable, 40 non-executing attempts);
exact-overlap checking cannot prove semantic independence; browser execution verified in headless
Chromium only. The v1.17 JSON-escape augmentation interpretation caveat remains for reviewer
acceptance before any promotion, and v1.16 remains the serving version.
