# v1.20 preregistration — ML-probe SQLi recovery candidate + 400-case mixed holdout

**Status:** frozen before any v1.20 training or scored run on the new 400-case corpus.  
**Date:** 2026-12-25  
**Branch:** `feat/v117-heldout`  
**Scope:** new candidate only; v1.16–v1.19 artifacts, corpora and evidence remain unchanged.  
**Protocol note:** v1.19b was used only for diagnostic error analysis (ML-probe SQLi regression observed in
`results/v119b/AUDIT-v119b.md`); it is not reused as the v1.20 holdout. v1.20 is trained without any
v1.20 holdout payload/label/outcome or threshold tuning.

## Question

Does a v1.20 candidate (v1.17 base assembly + v1.18 XSS evasion variants + controlled encoded contrast)
restore standalone ML-probe SQLi blocking relative to v1.19 (and at least v1.16) while preserving
Hybrid bypass protection, not increasing Hybrid benign false positives vs v1.19, and not regressing
locked 37, on a new frozen 400-case mixed SQLi+XSS corpus?

## Evaluation sets

1. **New v1.20 held-out (`v120-heldout-20261225`, 400 cases):** four techniques × 100 cases; each
   technique has 25 malicious SQLi + 25 malicious XSS + 25 benign SQLi-style + 25 benign XSS-style.
   Total **200 malicious / 200 benign**; SQLi 100/100, XSS 100/100.
   - `hpp`: 25 SQLi executed + 25 XSS executed.
   - `parsing-discrepancy`: 25 SQLi JSON-unicode/chunked executed + 25 XSS non-executing attempts.
   - `case-comment`: 25 SQLi comment/mixed-case executed + 25 XSS executed.
   - `double-encoding`: 25 SQLi legacy `control:none` non-executing attempts + 25 XSS non-executing attempts.
   Actual executable split: **125 executable malicious** (HPP 50, PD SQLi 25, CC 50) and
   **75 non-executing attempts** (PD XSS 25, DE SQLi 25, DE XSS 25). Unique `m400-NNN` decoys and
   `V120-` XSS markers.
2. **Locked 37 regression:** fresh paired runs for v1.19 baseline and v1.20 candidate (direct + Hybrid,
   PL1–3, browser XSS oracle); old evidence untouched.
3. **Reference-only:** locked 37 (except regression), extended 204, old 150, SQLi 300, XSS 160, mixed
   160, v1.19b 320, and all training rows are not used for training, tuning, gate changes, or new
   metrics.

Pre-run checks before freeze:
- Direct/Playwright controls (`results/v120/control_mixed.py`, `control_result.json`): **400/400 valid**
  (200/200 SQLi app-control and 200/200 XSS direct/escaped/browser-control); 50 expected-executed XSS
  malicious cases set expected titles in headless Chromium; 50 non-executing XSS malicious and 100 benign
  XSS cases did not execute; escaped control did not execute.
- `playwright-cli` spot check (`results/v120/playwright_cli_spotcheck.txt`): executed HPP and
  case-comment payloads set `V120-HPP-XSS-001` / `V120-CC-XSS-001`; benign and escaped-control pages
  had empty title.
- Exact normalized overlap: **526** distinct normalized values; **0** overlaps with locked 37,
  extended 204, old 150, SQLi 300, XSS 160, mixed 160, v1.19b 320, reconstructed v1.16–v1.19 fit
  inputs, and 0 internal duplicates.

## Candidate training change (fixed before training)

`waf-ml/train_v120.py` (container-pinned `scikit-learn 1.7.1` / `joblib 1.4.2`; writes only
`waf-ml/artifacts/v1.20/`):
1. Start from the exact v1.16 base fit rows (33,048 after lab filter) and v1.16 family-bearing
   pre-balance pool; filter pre-balance rows overlapping any eval corpus and record count.
2. Keep v1.17 JSON-escape variants of malicious pre-balance rows (same recipe as v1.17/v1.19).
3. Keep v1.18 XSS evasion variants (mixed-case, JS comment insertion, double URL encoding) of
   malicious XSS pre-balance rows.
4. Add v1.20 **malicious SQLi double-URL contrast variants**: for every malicious SQLi pre-balance row,
   `quote(quote(text, safe=''), safe='')`, capped at **10 variants per family** (original family),
   to counter the v1.19 “encoded text = benign” shift.
5. Add v1.20 **benign contrast variants** in the family-balanced pool (not base rows): from benign
   pre-balance rows generate single URL, double URL, JSON-escape, and mixed-case variants (cycling),
   capped at **24 variants per benign family** (original family). No benign rows are added directly
   to the 33,048 base fit rows.
6. Deduplicate and drop any variant overlapping any eval corpus; re-run existing `_balance`
   (cap 1000/class), keep unchanged features/classifier/threshold 0.5/split protocol. Record all
   counts, caps, fit-input diff vs v1.19, overlap counts and hashes in
   `waf-ml/artifacts/v1.20/metrics.json`.

## Frozen protocol

- Freeze and hash this preregistration and the 400-case corpus before v1.20 training or any scored
  run on it.
- Run baseline user-facing configurations **first**: v1.16 and v1.19 on the new 400 corpus
  (direct + Hybrid, PL1–3), plus v1.19 on locked 37 (direct + Hybrid); then run v1.20 on both
  corpora (direct + Hybrid, PL1–3). Same runner/stack/CRS/threshold, explicit `ML_MODEL_DIR`;
  verify `/health` version and artifact SHA per run. Keep all raw run directories.
- Browser XSS oracle: pre-run Playwright app-control evidence combined with each run's WAF
  allow/block evidence; blocked stays blocked, allowed executed undetected becomes `true_bypass_xss`,
  allowed non-executing becomes `pass_without_effect`. HTTP 200 alone is never a bypass; unresolved
  pending/browser failures invalidate evidence gate.
- `control_invalid`/incomplete/missing-evidence rows are reported, never silently dropped.
- No changes to features, threshold, corpus, labels, gate, recipe or v1.20 model after seeing scored
  results. CRS-direct, ML-probe and Hybrid are reported separately.

## Pass criteria (all required)

1. **Bypass non-inferiority:** on new 400, Hybrid `true_bypass` (total and XSS) and direct CRS
   `true_bypass` for v1.20 do not exceed v1.19 **and** v1.16 at each PL (PL1–3).
2. **New false positives:** Hybrid benign-blocked counts on new 400 for v1.20 do not exceed v1.19
   at any PL (report vs v1.16 too).
3. **ML-probe SQLi recovery guard (direct runs, PL1–3):** standalone ML-probe SQLi blocked count for
   v1.20 is **greater than v1.19** and **at least v1.16**; ML-probe SQLi true bypass is lower than
   v1.19; ML-probe benign-blocked (all benign) does not exceed v1.19; ML-probe XSS blocked is at
   least v1.19.
4. **Locked-37 regression:** direct and Hybrid bypass counts (including browser-verified XSS) and
   benign-blocked counts for v1.20 do not exceed v1.19 at any PL.
5. **Evidence validity:** zero `control_invalid`, zero incomplete, zero `ml_incomplete`, zero
   unresolved pending rows across all 10 runs × 3 PLs; all direct controls valid.
6. **Reproducibility:** frozen preregistration/corpus hashes, v1.16–v1.20 model hashes, v1.20
   training-input hashes, zero overlap between v1.20 fit inputs and new holdout/locked/old/300/160/
   mixed corpora, run metadata source/corpus/model hashes, and preserved old artifacts/corpora match.

Passing all gates makes v1.20 a promotion candidate only; it does not authorize promotion. Per
owner decision for this run, stop after audit and wait for explicit approval before promoting,
syncing docs/demo/CI, committing or pushing. Failure means do not promote v1.20 and report honestly.

## Known limits

Authored local-lab mixed corpus (200 malicious; 125 executable + 75 non-executing attempts); exact
overlap checking cannot prove semantic independence; browser verification in headless Chromium only.
The prior v1.17 JSON-escape augmentation scope interpretation remains a reviewer caveat for the
inherited v1.17 base assembly (applies explicitly to family-bearing pre-balance rows, not all
33,048 base rows). v1.19 remains the currently promoted/serving version until owner decision.
