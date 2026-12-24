# v1.17 second held-out preregistration — 300-case out-of-sample extension

**Status:** frozen before any scored v1.16 baseline or v1.17 run on the 300-case corpus.  
**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout`  
**Parent:** `7ed5667`  
**Scope:** evaluation only; v1.16 and v1.17 artifacts and training inputs remain unchanged.

## Question

Does the already-trained v1.17 candidate reduce Hybrid PL1 true bypasses on a new, frozen
300-case corpus spanning four techniques (HPP, parsing-discrepancy, case-comment,
double-encoding), without increasing benign blocks on that corpus, increasing allowed
non-executing double-encoding attempts, or regressing the locked 37-case regression corpus?

This is a bounded local-lab observation, not a claim about production traffic or general WAF
effectiveness.

## Evaluation sets

1. **New 300-case held-out:** exactly 300 unique SQLi cases, 75 per technique, 150 malicious
   and 150 benign:
   - `hpp`: 38 malicious, 37 benign
   - `parsing-discrepancy`: 37 malicious, 38 benign
   - `case-comment`: 38 malicious, 37 benign
   - `double-encoding`: 37 malicious, 38 benign

   All cases are `vuln: sqli`. `hpp`, `parsing-discrepancy` and `case-comment` use schema v2
   with direct app execution for malicious cases. The 37 malicious `double-encoding` cases
   follow the existing project convention (`dataset/bypass/README.md`) as legacy
   `control: "none"` attempts: Flask decodes the query/form once, leaving the double-encoded
   payload literal, so the app cannot execute it even if the WAF allows it. They are valid
   direct controls with `expected_app_effect=none` and can never be `true_bypass`; if allowed
   they are recorded as `pass_without_effect`. The 38 benign `double-encoding` cases are v2
   benign controls. Browser XSS execution is out of scope for this SQLi-only corpus.
2. **Locked feature/behavioral regression:** `dataset/bypass/`, 37 cases (22 malicious,
   15 benign), unchanged corpus. The paired v1.16/v1.17 locked-37 runs already produced under
   the same model artifacts and core source in the prior audit are retained as frozen
   regression evidence (`20261224T095648Z-42ea39c6`, `20261224T100010Z-4006e771`,
   `20261224T100556Z-25a25a1a`, `20261224T100912Z-5c6b248f`) and are not re-scored.
3. **Historical reference only:** the old frozen 150-case held-out
   (`dataset/bypass-extended/v117-heldout-20261224/`), the 204-case extended corpus
   (r2, r3, EV-44), and all training rows are not used for training, threshold selection,
   gate changes, or the primary metric below. The old 150-case corpus and old audit outputs
   remain byte-for-byte unchanged.

The new corpus is evaluation-only. Its payload values were checked before any scored run:
**0** exact normalized overlaps with the locked 37, extended 204, old held-out 150,
reconstructed v1.16 fit inputs, reconstructed v1.17 fit inputs, and **0** internal duplicates
(434 distinct normalized values; normalization is `strip().lower()`). Direct controls were
checked against the lab app: **300/300 valid** (malicious v2 executed with no SQL error,
benign and `control:none` produced no semantic effect and no SQL error). Exact-match checking
does not prove independent authorship or semantic novelty; see Known limits.

## Frozen protocol

- Freeze and hash this preregistration and the 300-case corpus before any scored run on it.
- Run the frozen 300-case corpus first against **v1.16** (direct CRS and Hybrid enforcement
  proxy, PL1, PL2, PL3), then against **v1.17** (same four configurations and levels), using
  the same runner, stack, CRS configuration, ML threshold 0.5, and explicit model directory
  per group. Verify `/health` model version and artifact SHA-256 in every run.
- Keep all raw run directories. The v1.16 baseline runs must complete before the v1.17
  candidate runs begin.
- Do not retrain, edit, or swap the v1.17 model for this corpus. Do not change features,
  threshold, corpus, labels, gate, or training recipe after seeing any scored result. Such a
  change creates a new candidate/protocol requiring another untouched holdout.
- A true bypass requires the runner oracle: malicious + allowed + undetected + semantic app
  effect. HTTP 200 alone is never a bypass. `control_invalid`, incomplete rows and missing ML
  evidence are reported, never silently dropped, and invalidate the evidence gate.
- CRS-direct and Hybrid results are reported separately; no combined metric substitutes for
  either.

## Pass criteria (all required)

1. **Primary efficacy:** Hybrid PL1 true-bypass count on the 150 malicious new-corpus cases
   is at least 3 lower for v1.17 than v1.16. Report paired case-level flips, per-technique
   breakdown, and Wilson 95% intervals; the count gate is an engineering threshold, not a
   significance claim. (Only 113 malicious cases can execute past the app oracle; the 37
   `control:none` double-encoding cases cannot be true bypasses by construction.)
2. **New-corpus false positives:** v1.17 Hybrid benign-blocked counts do not exceed v1.16 at
   any PL (PL1, PL2, PL3) on the 150 benign cases.
3. **Double-encoding block guard:** among the 37 malicious `control:none` double-encoding
   cases, the Hybrid-allowed count for v1.17 does not exceed v1.16 at any PL. This is a
   block-decision regression guard, not a bypass metric.
4. **Locked-37 regression:** using the frozen historical paired locked runs, v1.17 has no
   more Hybrid true bypasses than v1.16 at each PL on the 22 malicious cases, and no more
   Hybrid benign-blocked cases than v1.16 at each PL on the 15 benign cases.
5. **Evidence validity:** across the four new runs and three PLs, zero `control_invalid`,
   zero incomplete rows (`transport_error`, `missing_audit`, `unclassified`), zero
   `ml_incomplete`; all direct controls valid and complete records retained. Locked-run
   evidence is likewise required to have zero invalid/incomplete rows.
6. **Reproducibility:** frozen preregistration/corpus hashes, v1.16 and v1.17 artifact
   hashes, v1.17 training-input hashes, source hashes, dependency/run metadata and raw
   outcomes match and are retained; v1.16 remains intact.

Passing all gates makes v1.17 a promotion candidate only; it does not authorize promotion or
retraining. Failure means keep v1.16 serving and report v1.17 as not meeting this
preregistered gate.

## Model status and prior protocol caveat

No training is performed in this protocol. The candidate is the unchanged
`waf-ml/artifacts/v1.17/model.joblib` (SHA-256
`30315e9055ae004ed69382bc5e349e4f05bc4b059766091a2f50aa433c3a6260`) and the baseline is the
unchanged v1.16 artifact (SHA-256
`c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7`). The prior audit's
interpretation caveat remains open for reviewer acceptance before any promotion: the v1.17
JSON-escape augmentation was applied to family-bearing pre-balance rows (1,616 malicious
rows considered -> 1,447 variants), not to all 33,048 base rows.

## Known limits

The corpus is authored within this project; exact de-duplication cannot establish
independent authorship, semantic novelty, or production representativeness. The evaluation
is SQLi-only (XSS browser execution is out of scope). The 37 malicious double-encoding cases
cannot demonstrate app execution under Flask's single URL decode and are measured only by
WAF block decisions and validity, with a dedicated regression guard. With 150 malicious
cases, uncertainty remains wide. Results are scoped to the local Docker lab, CRS and the
recorded model artifacts/configuration.
