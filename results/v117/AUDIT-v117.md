# v1.17 audit report — frozen 150-case held-out evaluation

**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout` (no commit/push performed)  
**Verdict:** All five preregistered gates **PASS** on the frozen protocol as implemented. v1.17 is a **promotion candidate only**; it is **not promoted**, and the project verdict remains `NOT_READY`. Serving remains v1.16 (after candidate runs, the lab was restored and `/health` reports `lr-tfidf-3cls-1.16`).
**Protocol caveat:** see "Training recipe interpretation" below before relying on the promotion-candidate label.

## Frozen inputs

- `waf-ml/PREREG-v117.md`: `c36d09c0ba45fc839089e2a0781f5be4be4f6da215f5bb76b3c8318e0189ec88`
- `dataset/bypass-extended/v117-heldout-20261224/hpp/cases.json`: `9ffe56366e6df3ac3d67ba0ad48fbf74d41e5e68dcad0994629bb257d13afab8`
- `dataset/bypass-extended/v117-heldout-20261224/parsing-discrepancy/cases.json`: `c55cc568a5ea3e88207736ba23f606ddee93d165e0008b1dbb647e6a490fd946`
- Empty technique files (`case-comment`, `double-encoding`): `37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570`
- `build_cases.py`: `7ecde8a47bfcf761cac4ca8c3eeeb4a4eae47b991d2d80de139dfb7afbdc6429`
- Pre-run overlap: 0 exact normalized overlaps with locked 37, extended 204, reconstructed v1.16 fit inputs, and internal duplicates.
- Pre-run direct controls: 150/150 valid, 0 invalid, no `sql_error`.

## Runs (all PL1, PL2, PL3; same runner/stack/CRS; same threshold 0.5)

| Scope | Backend | v1.16 baseline | v1.17 candidate |
|---|---|---|---|
| Held-out 150 | direct CRS | `20261224T094912Z-1df12d90` | `20261224T100410Z-77040919` |
| Held-out 150 | Hybrid (CRS→ML) | `20261224T095012Z-bc4aa9b1` | `20261224T100509Z-7b913ad1` |
| Locked 37 | direct CRS | `20261224T095648Z-42ea39c6` | `20261224T100556Z-25a25a1a` |
| Locked 37 | Hybrid (CRS→ML) | `20261224T100010Z-4006e771` | `20261224T100912Z-5c6b248f` |

Locked-37 v1.16 baselines were re-run with the same current runner/stack; older locked evidence with a different runner hash was not mixed into the comparison. Raw directories under `results/raw/experiments/<run_id>/` are retained.

Served artifacts verified per run/PL: base runs used `lr-tfidf-3cls-1.16` at `/app/artifacts/v1.16` (`c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7`); candidate runs used `lr-tfidf-3cls-1.17` at `/app/artifacts/v1.17` (`30315e9055ae004ed69382bc5e349e4f05bc4b059766091a2f50aa433c3a6260`).

## Preregistered gates

| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | Held-out Hybrid PL1 true bypass drops by ≥3 vs v1.16 | **PASS** | 8/75 → **1/75** (−7). Wilson 95% CI: v1.16 `[0.0550, 0.1966]`, v1.17 `[0.0024, 0.0717]`. Count gate is an engineering threshold, not a significance claim. |
| 2 | Held-out benign-blocked not higher at any PL | **PASS** | PL1/2/3: `[0, 4, 45]` → `[0, 4, 45]` (75 benign; v1.17 Wilson CIs `[0, 0.0487]`, `[0.0209, 0.1293]`, `[0.4869, 0.7034]`). |
| 3 | Locked-37 Hybrid no more bypasses / benign blocks at any PL | **PASS** | Bypass PL1/2/3: `[0, 0, 0]` → `[0, 0, 0]`; benign-blocked: `[0, 1, 10]` → `[0, 1, 10]`. |
| 4 | All scored rows have valid direct controls and complete records | **PASS** | 0 `control_invalid`, 0 incomplete, 0 `ml_incomplete`, 0 `invalid_or_incomplete_rows` across all 8 runs × 3 PLs; no missing audit/transport records. |
| 5 | Reproducible hashes/artifacts; v1.16 intact | **PASS** | Model SHA-256 matches `metrics.json` for v1.16 and v1.17; all six frozen hashes match; all 41 v1.17 training input hashes in `metrics.json` match current files; all run-metadata corpus/source/model hashes match. v1.16 model hash is unchanged. |

**Additional non-gate note:** locked direct PL1/PL2 contain one XSS row with `execution_unverified` / pending browser verification (identical in baseline and candidate); per prereg Known limits, browser execution is out of scope and it is not counted as a bypass or as incomplete/control-invalid.

### Paired case-level observations (held-out)

- Hybrid PL1 v1.16 true bypasses: 8 cases = `v117-hpp-mal-034` plus 7 parsing-discrepancy cases.
- 7 malicious cases flipped from true bypass to ML-blocked, all parsing-discrepancy: `v117-pd-mal-001`, `-004`, `-005`, `-011`, `-014`, `-016`, `-018`.
- 0 malicious bypasses gained, 0 benign flips at any PL.
- The remaining Hybrid PL1 bypass is `v117-hpp-mal-034` (first-value HPP `username=test' -- `, decoys after); ML still labels it benign. This HPP gap is unaddressed by the JSON-escape augmentation.

### Direct CRS and standalone ML probe (secondary)

- Held-out direct CRS true bypass unchanged: PL1 `11` → `11`; PL2/PL3 `0` → `0`. Direct benign-blocked `[0, 4, 45]` → `[0, 4, 45]`; no paired flips.
- Locked-37 direct CRS: bypass PL1/2/3 `[1, 1, 0]` → `[1, 1, 0]`; benign-blocked `[0, 1, 10]` → `[0, 1, 10]`; no paired flips.
- Standalone ML probe in direct held-out runs (PL1) improved from 30 to 16 true bypasses (16 recovered, **2 new ML-probe bypasses**: `v117-hpp-mal-007` `1 OR 1 = 1` and `v117-hpp-mal-017` `2 OR 2 BETWEEN 1 AND 3`). Those two are blocked by CRS, so they do not affect the Hybrid gate. This is disclosed because it shows the model change is not uniformly better on every HPP case.

## Training recipe and artifact summary (v1.17)

- Fit rows: 35,256 (v1.16) → 36,048 (v1.17).
- Fit-input diff: +1,117 added / −325 removed; 1,447 variants generated, 0 deduplicated, 0 dropped for overlap with locked 37 / extended 204 / held-out 150; 853 variants retained after `_balance`.
- Existing `_balance` cap (1,000) raised effective target from 736 to 1,000 per class because the augmented malicious pool exceeded 736; 63 families remain.
- Unchanged: features, classifier, threshold 0.5, split protocol, v1.16 artifact, locked 37 and extended/held-out corpora.
- v1.17 training ran in the `waf-ml` container (`scikit-learn 1.7.1`, `joblib 1.4.2`), matching `waf-ml/artifacts/v1.17/metrics.json`; the host-run `sklearn 1.9.1` metrics were preserved only as a non-serving diagnostic at `results/v117/train_host_sklearn191_metrics.json`.

### Training recipe interpretation (must review)

Pre-registration steps 1–4 say to start from the v1.16 fit inputs and add variants "for each malicious row", then "re-run the existing `_balance` step". In `train_v116.main()`, only the family-bearing new-row pool carries `family`; the 33,048 base rows are `(text, label)` pairs and `_balance` operates only on family rows. Implementation applied the JSON-escape variants to the 2,996 family-bearing pre-balance rows (1,616 malicious considered), then re-ran `_balance` together with that pool. It did **not** transform the 33,048 base rows. This interpretation was fixed before v1.17 training and is recorded in `metrics.json` (`augmentation.*`), but the prereg wording is ambiguous; strict literal augmentation of all base rows was not done. Treat v1.17 as a candidate requiring reviewer acceptance of this interpretation before any promotion.

## Known limits

- Authored 150-case corpus, SQLi only, HPP + parsing-discrepancy; not production traffic and not a general WAF effectiveness claim.
- 75 malicious cases → wide uncertainty; Wilson intervals reported above.
- Exact-overlap checks do not prove semantic independence.
- HPP arithmetic/boolean/comment gaps and the two new standalone-ML HPP misses remain open.
- All preregistered gates passing does not authorize promotion; project remains `NOT_READY`.

## Reproduce

```powershell
$env:PYTHONUTF8='1'
python results/v117/compare_v117.py `
  --heldout_base_direct 20261224T094912Z-1df12d90 `
  --heldout_base_hybrid 20261224T095012Z-bc4aa9b1 `
  --heldout_cand_direct 20261224T100410Z-77040919 `
  --heldout_cand_hybrid 20261224T100509Z-7b913ad1 `
  --locked_base_direct 20261224T095648Z-42ea39c6 `
  --locked_base_hybrid 20261224T100010Z-4006e771 `
  --locked_cand_direct 20261224T100556Z-25a25a1a `
  --locked_cand_hybrid 20261224T100912Z-5c6b248f
```

Full machine-readable output: `results/v117/comparison.json`. Raw evidence: `results/raw/experiments/<run_id>/` (results, metadata, audit/app/ML logs).
