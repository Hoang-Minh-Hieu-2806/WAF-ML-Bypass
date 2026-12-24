# v1.17 preregistration — held-out evaluation and promotion gate

**Status:** frozen before any v1.17 training or scored v1.16 baseline run (see `dataset/bypass-extended/v117-heldout-20261224/README.md`).  
**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout`  
**Parent:** `7ed5667`  
**Scope:** candidate only; v1.16 source and artifact remain unchanged.

## Question

Does a separately trained v1.17 candidate reduce Hybrid PL1 true bypasses on a new, frozen 150-case corpus focused on HPP and JSON parsing discrepancies, without worsening false positives on that corpus or introducing any new Hybrid bypass on the locked 37-case regression corpus?

This is a bounded lab result, not a claim about production traffic or general WAF effectiveness.

## Evaluation sets

1. **New held-out:** exactly 150 unique cases in two techniques, 75 each: HPP (38 malicious, 37 benign) and parsing-discrepancy (37 malicious, 38 benign); total 75 malicious and 75 benign. All are SQLi (`vuln: sqli`) with the existing schema accepted by `scripts/run_experiment.py`; direct-control checks must be valid before scored runs.
2. **Locked regression:** `dataset/bypass/`, 37 cases (22 malicious, 15 benign), with its existing files and hashes unchanged.
3. **Reference-only:** r2/r3/EV-44 extended evidence. It will not be used to train, select thresholds, or change gates.

All new corpus payloads will be checked against payloads from `dataset/bypass/`, the 204-case extended set, v1.16 reconstructed fit inputs, and one another. Exact normalized overlap is disallowed. Any non-exact semantic/family overlap that cannot be ruled out will be disclosed; a hash alone does not establish independence.

## Frozen protocol

- Freeze and hash this preregistration and the 150-case corpus before any v1.17 training or scored v1.16 baseline evaluation.
- Run the frozen corpus once against v1.16 first to establish the paired baseline, then train v1.17 without using held-out payloads, labels, outcomes, or threshold tuning. Keep baseline and candidate raw run directories.
- Run the same two corpora and levels (PL1, PL2, PL3) against v1.17, using the same runner, stack, CRS configuration, and ML threshold (0.5) as v1.16. Record artifact and source hashes in run metadata.
- A true bypass requires the runner's full oracle definition; HTTP 200 alone is never a bypass. `control_invalid` and incomplete rows are excluded from metric denominators and must be reported, not silently dropped.
- Do not change features, threshold, corpus, labels, gate, or training recipe after seeing either held-out scored result. Any such change creates a new candidate/protocol and requires a new untouched holdout.

## Pass criteria (all required)

1. **Primary efficacy:** Hybrid PL1 true-bypass count on the 75 malicious held-out cases is at least 3 lower for v1.17 than v1.16. Report paired case-level outcomes and Wilson 95% intervals; the count gate is an engineering threshold, not a significance claim.
2. **Held-out false positives:** v1.17 benign-blocked counts do not exceed v1.16 at any PL (PL1, PL2, PL3), using the same 75 benign cases.
3. **Locked-corpus regression:** v1.17 has no more Hybrid true bypasses than v1.16 at each PL on the 22 malicious cases, and no more benign-blocked cases at any PL on the 15 benign cases.
4. **Evidence validity:** all scored rows have valid direct controls and complete records. If not, repair only infrastructure/evidence collection and rerun the affected full paired evaluation without changing candidate, corpus, or gate; preserve failed runs and explain the rerun.
5. **Reproducibility:** training recipe, all input hashes, dependency versions, artifact hash, run metadata, and raw outcomes are retained. v1.16 remains intact.

Passing these gates makes v1.17 a promotion candidate only; it does not authorize promotion. Failure means keep v1.16 as the serving version and report v1.17 as not meeting the preregistered gate. No post-hoc metric substitution is allowed.

## Training change (fixed before the held-out is frozen)

The only intended change is a **JSON-escape augmentation** of existing malicious training rows. Motivation from raw evidence (EV-49/EV-50): on Hybrid PL1, 3 of the 7 misses are JSON bodies whose SQL-critical characters are `\uXXXX`-escaped (`pd-mal-107`, `pd-mal-209`, `pd-mal-210` in the 204-case corpus). The ML scores raw JSON text without decoding, so the escaped form is unseen in training.

Recipe (`waf-ml/train_v117.py`, to be written; it reuses v1.16 data assembly):

1. Start from the v1.16 fit inputs exactly as `train_v116.main()` builds them.
2. For each malicious row whose text contains at least one of `'`, `=`, ` `, `-`, `#`, add one variant in which those characters are replaced by `\u0027`, `\u003d`, `\u0020`, `\u002d`, `\u0023` respectively. Label and family are unchanged. Variants are deduplicated against the fit keys.
3. Drop any variant whose normalized text equals a payload in the locked 37 corpus, the 204-case extended corpus, or the new held-out corpus. Record the number dropped.
4. Re-run the existing `_balance` step, then fit with the **unchanged** v1.16 features, classifier, threshold 0.5, and split protocol.

Explicitly **not** changed: features, threshold, classifier, lab-overlap filter, the existing 204-case and locked corpora. The change does **not** address HPP arithmetic and boolean tautologies (`1 OR TRUE`, `3-1`, `1 OR id>0`), which are the other four HPP misses. Those are reported as an unaddressed gap, not fixed by this candidate.

## Training constraints

- New held-out cases are evaluation-only and must not be included, transformed, paraphrased, or used to select training rows.
- v1.17 gets a new artifact directory and model version; never write to `waf-ml/artifacts/v1.16/`.
- Record the augmentation count, the dropped-variant count, the final fit row count, and the v1.16 vs v1.17 diff of the fit inputs in the v1.17 metrics file.

## Known limits

The new corpus is authored within this project and targets only HPP and JSON parsing discrepancy; exact de-duplication cannot establish independent authorship or production representativeness. The paired corpus has 75 malicious cases, so uncertainty remains wide. Browser execution is not a gate here because this holdout targets SQLi HPP/JSON cases; any XSS cases are out of scope.
