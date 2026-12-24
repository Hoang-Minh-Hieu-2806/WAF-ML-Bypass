# v1.17 second held-out audit — frozen 300-case evaluation

**Date:** 2026-12-24  
**Branch:** `feat/v117-heldout` (no commit/push performed)  
**Verdict:** **Gate 2 FAILS**; the remaining five preregistered gates pass. v1.17 does **not** meet the new preregistered evaluation gate. Serving remains v1.16 (the lab was restored after candidate runs and `/health` reports `lr-tfidf-3cls-1.16`, `ML_MODEL_DIR=/app/artifacts/v1.16`). v1.17 remains a promotion candidate only and the project verdict remains `NOT_READY`.

## Frozen inputs

- `waf-ml/PREREG-v117-heldout300.md`: `118178e07cc0efcd89fcd6a0a6d7138af470914761e5cc157cad07a6deb1818d`
- `dataset/bypass-extended/v117-heldout300-20261224/README.md`: `0a7f8e83b8b1591427a527b2156e5896a5c73c7d84c324fb1f679b74f58f5115`
- `dataset/bypass-extended/v117-heldout300-20261224/build_cases.py`: `16b09ae0bffb7c5df3977af2916b53465298e02cf545708e626c925c44305ee9`
- `hpp/cases.json`: `4a681eae3be789b237cfb614b43d3c91f87e1f69bdee12fcf7351eb5a6145116`
- `parsing-discrepancy/cases.json`: `b4082491823cb342fdb6d9c88887afddf226d483eab76981ee5f9e215c8121ea`
- `case-comment/cases.json`: `2673a1e66d1467936b26904305ea70ea0b04a2158f43f1a4a49971d3c7983d32`
- `double-encoding/cases.json`: `da3f8a002e1d741163e1d34c221c32987738b1cb57b22bab79efab7589a38de3`
- Freeze timestamp recorded in `results/v117-heldout300/frozen_hashes.json`: `2026-12-24T10:51:02Z`; all hashes match before/after runs.
- Pre-run overlap (`results/v117-heldout300/overlap_result.txt`): 434 distinct normalized values; **0** overlaps with locked 37, extended 204, old held-out 150, reconstructed v1.16 fit inputs, reconstructed v1.17 fit inputs, and 0 internal duplicates.
- Pre-run direct controls (`results/v117-heldout300/control_result.json`): **300/300 valid**, 0 invalid.
- Old frozen 150-case held-out and its hashes remain untouched; old audit outputs (`results/v117/`) remain untouched.

## Corpus composition

| Technique | Malicious | Benign | Total | Notes |
|---|---:|---:|---:|---|
| `hpp` | 38 | 37 | 75 | v2 SQLi; HPP first-value execution |
| `parsing-discrepancy` | 37 | 38 | 75 | v2 SQLi; JSON unicode-escape + chunked form |
| `case-comment` | 38 | 37 | 75 | v2 SQLi; comment/mixed-case keyword payloads |
| `double-encoding` | 37 | 38 | 75 | 37 malicious legacy `control:none` (non-executing under Flask single decode); benign v2 |
| **Total** | **150** | **150** | **300** | SQLi only; browser XSS out of scope |

Because the 37 malicious double-encoding cases cannot execute under the app's single URL decode, only 113 malicious cases can produce `true_bypass`; the guard gate 3 covers block-decision regression on those 37 cases.

## Runs (all PL1, PL2, PL3; same runner/stack/CRS; same threshold 0.5)

| Scope | Backend | v1.16 baseline | v1.17 candidate |
|---|---|---|---|
| New held-out 300 | direct CRS | `20261224T105151Z-b441e69d` | `20261224T105440Z-abfc3cbf` |
| New held-out 300 | Hybrid (CRS→ML) | `20261224T105319Z-e802eb17` | `20261224T105612Z-4e30164f` |
| Locked 37 (historical frozen) | direct CRS | `20261224T095648Z-42ea39c6` | `20261224T100556Z-25a25a1a` |
| Locked 37 (historical frozen) | Hybrid (CRS→ML) | `20261224T100010Z-4006e771` | `20261224T100912Z-5c6b248f` |

Locked-37 rows use the frozen paired runs specified in the preregistration:
`20261224T095648Z-42ea39c6` (base direct), `20261224T100010Z-4006e771` (base hybrid),
`20261224T100556Z-25a25a1a` (cand direct), `20261224T100912Z-5c6b248f` (cand hybrid). They were not re-scored. Raw directories under `results/raw/experiments/<run_id>/` are retained.

Served artifacts verified per run/PL: baseline runs used `lr-tfidf-3cls-1.16` at `/app/artifacts/v1.16` (`c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7`); candidate runs used unchanged `lr-tfidf-3cls-1.17` at `/app/artifacts/v1.17` (`30315e9055ae004ed69382bc5e349e4f05bc4b059766091a2f50aa433c3a6260`). The v1.17 model was not retrained or modified.

## Preregistered gates

| # | Gate | Result | Evidence |
|---|---|---|---|
| 1 | New Hybrid PL1 true bypass drops by ≥3 vs v1.16 | **PASS** | 7/150 → **0/150** (−7). Wilson 95% CI: v1.16 `[0.0228, 0.0932]`, v1.17 `[~0, 0.0250]`. Engineering count threshold, not a significance claim. |
| 2 | New Hybrid benign-blocked not higher at any PL | **FAIL** | PL1/2/3: `[2, 7, 97]` → `[2, 8, 99]` (150 benign). Candidate higher at PL2 (+1) and PL3 (+2); PL1 tied. |
| 3 | Control:none double-encoding Hybrid-allowed not higher at any PL | **PASS** | PL1/2/3: `[6, 5, 0]` → `[6, 5, 0]` across the 37 malicious `control:none` cases (block-decision guard, not a bypass metric). |
| 4 | Locked-37 Hybrid regression not worse | **PASS** | Bypass PL1/2/3: `[0, 0, 0]` → `[0, 0, 0]`; benign-blocked: `[0, 1, 10]` → `[0, 1, 10]`. |
| 5 | Valid controls and complete evidence | **PASS** | New runs × 3 PLs: 0 `control_invalid`, 0 incomplete, 0 `ml_incomplete`, 0 pending; locked runs × 3 PLs: 0 invalid/incomplete. Direct controls valid. |
| 6 | Reproducible hashes/artifacts; v1.16 intact | **PASS** | Frozen hashes match; v1.16/v1.17 model hashes match `metrics.json`; all 41 v1.17 training-input hashes match; all run metadata corpus/source/model hashes match; v1.16 model unchanged. |

Gate-5 evaluator note: the evaluator initially counted the historical locked-37 XSS `execution_unverified` pending rows as invalid; this was corrected to match the preregistration wording (zero invalid/incomplete rows; pending XSS rows on the historical locked corpus remain excluded from denominators per the prior protocol). No scored run, corpus, model, or gate metric was changed.

### Hybrid per-technique (new 300 corpus, PL1 / PL2 / PL3)

| Technique | Base bypass PL1→3 | Cand bypass PL1→3 | Base benign blocked PL1→3 | Cand benign blocked PL1→3 |
|---|---|---|---|---|
| `hpp` | 0, 0, 0 | 0, 0, 0 | 0, 2, 37 | 0, 2, 37 |
| `parsing-discrepancy` | 7, 0, 0 | 0, 0, 0 | 0, 0, 15 | 2, 2, 17 |
| `case-comment` | 0, 0, 0 | 0, 0, 0 | 0, 3, 14 | 0, 3, 14 |
| `double-encoding` | 0, 0, 0 | 0, 0, 0 | 2, 2, 31 | 0, 1, 31 |

### Paired case-level observations (new 300 corpus, Hybrid)

- PL1 malicious flips: all 7 v1.16 true bypasses were in `parsing-discrepancy` JSON-unicode cases:
  `h300-pd-mal-001`, `-004`, `-005`, `-011`, `-014`, `-016`, `-018`.
  All 7 flipped from `true_bypass` (ML allowed) to ML-blocked in v1.17; 0 bypasses gained.
- PL1 benign-blocked count tied at 2, but with offsetting flips:
  - Newly blocked by v1.17: `h300-pd-ben-001` and `h300-pd-ben-015` (both parsing-discrepancy benign JSON cases; blocked at PL1/2/3).
  - Unblocked by v1.17: `h300-de-ben-004` and `h300-de-ben-012` (double-encoding benign; unblocked at PL1/2, CRS-blocked at PL3 for both versions).
  - Net result: PL1 `2 → 2` (tie), PL2 `7 → 8` (fail), PL3 `97 → 99` (fail).
- PL2/PL3: 0 true bypasses in both versions; no other malicious flips.

### Direct CRS and standalone ML probe (secondary, not gate metrics)

- New direct CRS top-level: true bypass PL1/2/3 `[12, 0, 0]` → `[12, 0, 0]`; benign-blocked `[0, 6, 97]` → `[0, 6, 97]`; no paired CRS flips.
- New direct runs standalone ML probe (PL1–3): `ml_true_bypasses` `24 → 13`; `ml_fp` `2 → 2`. This is secondary evidence only; Hybrid gate decision is above.
- Locked direct CRS: bypass PL1/2/3 `[1, 1, 0]` → `[1, 1, 0]`; benign-blocked `[0, 1, 10]` → `[0, 1, 10]`.

## Conclusion and required state

- The new preregistered protocol **fails** because Gate 2 is violated at PL2 and PL3: v1.17 blocks 2 more parsing-discrepancy benign JSON cases than v1.16 (`7 → 8` at PL2, `97 → 99` at PL3; PL1 tied at 2).
- v1.17's primary efficacy improvement is real on this corpus (Hybrid PL1 true bypass `7 → 0`), and the control:none guard, locked regression, evidence validity and reproducibility gates pass. Under the preregistered rules, any gate failure means **keep v1.16 serving** and **do not promote v1.17**; do not retune or change gates on this holdout.
- The lab was restored to v1.16 after the candidate runs (`/health` reports `lr-tfidf-3cls-1.16`; `ML_MODEL_DIR=/app/artifacts/v1.16`).
- The prior training-recipe interpretation caveat remains open for reviewer acceptance before any future promotion: JSON-escape augmentation was applied to family-bearing pre-balance rows (1,616 malicious considered → 1,447 variants), not all 33,048 base rows.
- No commit/push or promotion was performed.

## Reproduce

```powershell
$env:PYTHONUTF8='1'
python results/v117-heldout300/compare300.py `
  --new_base_direct 20261224T105151Z-b441e69d `
  --new_base_hybrid 20261224T105319Z-e802eb17 `
  --new_cand_direct 20261224T105440Z-abfc3cbf `
  --new_cand_hybrid 20261224T105612Z-4e30164f `
  --locked_base_direct 20261224T095648Z-42ea39c6 `
  --locked_base_hybrid 20261224T100010Z-4006e771 `
  --locked_cand_direct 20261224T100556Z-25a25a1a `
  --locked_cand_hybrid 20261224T100912Z-5c6b248f
```

Full machine-readable output: `results/v117-heldout300/comparison.json`. Overlap/control/freeze artifacts: `results/v117-heldout300/`. Raw evidence: `results/raw/experiments/<run_id>/`.
