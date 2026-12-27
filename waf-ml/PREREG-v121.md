# v1.21 preregistration — HPP-merge candidate + 480-case mixed holdout

**Status:** frozen before any v1.21 training or scored run on the new 480-case corpus.  
**Date:** 2026-12-25  
**Branch:** `feat/v117-heldout`  
**Scope:** new candidate only; v1.16–v1.20 artifacts, corpora and evidence remain unchanged.  
**Protocol note:** v1.20 is not promoted (Gate 3 failed in `results/v120/AUDIT-v120.md`) and its
400-case holdout is **not** reused for v1.21 evaluation or tuning. The v1.20 failure was diagnosed
as HPP field-dilution: `waf-ml/app.py::_score_text` joins all fields as `key=value key=value ...`;
all v1.20 standalone ML-probe misses were HPP (SQLi 12/25, XSS 10/25; all scored < 0.5, range
0.2613–0.4952), while all non-HPP outcomes matched or improved. v1.21 is trained without any
v1.21 holdout payload/label/outcome or threshold tuning.

## Question

Does a v1.21 candidate (v1.20 base assembly + controlled HPP-merge contrast variants derived only
from pre-balance training rows) restore standalone ML-probe HPP SQLi/XSS blocking relative to v1.19
(and at least v1.16) while preserving Hybrid bypass protection, not increasing Hybrid benign false
positives vs v1.19, and not regressing locked 37, on a new frozen 480-case mixed SQLi+XSS corpus?

## Evaluation sets

1. **New v1.21 held-out (`v121-heldout-20261225`, 480 cases):** four techniques × 120 cases; each
   technique has 30 malicious SQLi + 30 malicious XSS + 30 benign SQLi-style + 30 benign XSS-style.
   Total **240 malicious / 240 benign**; SQLi 120/120, XSS 120/120.
   - `hpp`: 30 SQLi executed + 30 XSS executed.
   - `parsing-discrepancy`: 30 SQLi JSON-unicode/chunked executed + 30 XSS non-executing attempts.
   - `case-comment`: 30 SQLi comment/mixed-case executed + 30 XSS executed.
   - `double-encoding`: 30 SQLi legacy `control:none` non-executing attempts + 30 XSS non-executing
     attempts.
   Actual executable split: **150 executable malicious** (HPP 60, PD SQLi 30, CC 60) and
   **90 non-executing attempts** (PD XSS 30, DE SQLi 30, DE XSS 30). Unique `m480-NNNN` decoys and
   `V121-` XSS markers.
2. **Locked 37 regression:** fresh paired runs for v1.19 baseline and v1.21 candidate (direct + Hybrid,
   PL1–3, browser XSS oracle); old evidence untouched.
3. **Reference-only:** locked 37 (except regression), extended 204, old 150, SQLi 300, XSS 160, mixed
   160, v1.19b 320, v1.20 400, and all training rows are not used for training, tuning, gate changes,
   or new metrics.

Pre-run checks before freeze:
- Direct/Playwright controls (`results/v121/control_v121.py`, `control_result.json`):
  **480/480 valid** (240/240 SQLi app-control and 240/240 XSS direct/escaped/browser-control);
  60 expected-executed XSS malicious cases set expected titles in headless Chromium; 60
  non-executing XSS malicious and 120 benign XSS cases did not execute; escaped control did not
  execute.
- `playwright-cli` spot check (`results/v121/playwright_cli_spotcheck.txt`): executed HPP and
  case-comment payloads set `V121-HPP-XSS-001` / `V121-CC-XSS-001`; benign and escaped-control
  pages had empty title.
- Exact normalized overlap (`results/v121/overlap.py`, `overlap_result.txt`): **630** distinct
  normalized values; **0** overlaps with locked 37, extended 204, old 150, SQLi 300, XSS 160, mixed
  160, v1.19b 320, v1.20 400, reconstructed v1.16–v1.20 fit inputs, and 0 internal duplicates.

## Candidate training change (fixed before training)

`waf-ml/train_v121.py` (container-pinned `scikit-learn 1.7.1` / `joblib 1.4.2`; writes only
`waf-ml/artifacts/v1.21/`):
1. Start from the exact v1.16 base fit rows (33,048 after lab filter) and v1.16 family-bearing
   pre-balance pool; filter pre-balance rows overlapping any eval corpus (including the new 480
   corpus) and record count.
2. Retain the same variant recipes as v1.20: v1.17 JSON-escape variants of malicious pre-balance
   rows; v1.18 XSS evasion variants (mixed-case, JS comment insertion, double URL encoding);
   v1.20 malicious SQLi double-URL contrast variants capped at 10 per original family; v1.20 benign
   encoded/escaped/case contrast variants capped at 24 per original benign family. No benign rows are
   added directly to the 33,048 base fit rows.
3. Add v1.21 **HPP-merge variants** to the family-balanced pool only: benign training decoys are
   deterministic pre-balance benign rows (post eval-overlap filter) with `2 <= len(text) <= 40`,
   sorted by `(len(text), text)`; family rows are sorted by `(family, text)`. For each original
   family and label (`sqli`, `xss`, `benign`), join a family row with a benign decoy using one space
   in both orders (row+decoy and decoy+row), choosing the decoy deterministically by
   `decoys[(family_index * 7 + row_index * 3 + order) % len(decoys)]`. Cap **8 variants per
   malicious family per label** and **4 variants per benign family**; deduplicate against existing
   pool keys, drop any eval-corpus overlap, keep original `source`, and assign `family = original +
   ".hpp"`. Record counts/caps/dedup/overlap in `metrics.json`.
4. Assemble the family-balanced pool from retained pre-balance rows and all variants; re-run existing
   `_balance` (cap 1000/class); keep unchanged features (TF-IDF char_wb 1–2), classifier
   (LogisticRegression C=2.0, max_iter=2000), threshold 0.5, split protocol, and app inference code
   (no `waf-ml/app.py` change). Record fit-input diff vs v1.19, overlap counts and hashes in
   `waf-ml/artifacts/v1.21/metrics.json`.

## Frozen protocol

- Freeze and hash this preregistration and the 480-case corpus before v1.21 training or any scored
  run on it.
- Run baseline user-facing configurations **first**: v1.16 and v1.19 on the new 480 corpus
  (direct + Hybrid, PL1–3), plus v1.19 on locked 37 (direct + Hybrid); then run v1.21 on both
  corpora (direct + Hybrid, PL1–3). Same runner/stack/CRS/threshold, explicit `ML_MODEL_DIR`; verify
  `/health` version and artifact SHA per run. Keep all raw run directories.
- Browser XSS oracle: pre-run Playwright app-control evidence combined with each run's WAF
  allow/block evidence; blocked stays blocked, allowed executed undetected becomes `true_bypass_xss`,
  allowed non-executing becomes `pass_without_effect`. HTTP 200 alone is never a bypass; unresolved
  pending/browser failures invalidate evidence gate.
- `control_invalid`/incomplete/missing-evidence rows are reported, never silently dropped.
- No changes to features, threshold, corpus, labels, gate, recipe or v1.21 model after seeing scored
  results. CRS-direct, ML-probe and Hybrid are reported separately.

## Pass criteria (all required)

1. **Bypass non-inferiority:** on new 480, Hybrid `true_bypass` (total and XSS) and direct CRS
   `true_bypass` for v1.21 do not exceed v1.19 **and** v1.16 at each PL (PL1–3).
2. **New false positives:** Hybrid benign-blocked counts on new 480 for v1.21 do not exceed v1.19
   at any PL (report vs v1.16 too).
3. **ML-probe SQLi recovery guard (direct runs, PL1–3):** standalone ML-probe SQLi blocked count for
   v1.21 is **greater than v1.19** and **at least v1.16**; ML-probe SQLi true bypass is lower than
   v1.19; ML-probe benign-blocked (all benign) does not exceed v1.19; ML-probe XSS blocked is at
   least v1.19.
4. **Locked-37 regression:** direct and Hybrid bypass counts (including browser-verified XSS) and
   benign-blocked counts for v1.21 do not exceed v1.19 at any PL.
5. **Evidence validity:** zero `control_invalid`, zero incomplete, zero `ml_incomplete`, zero
   unresolved pending rows across all 10 runs × 3 PLs; all direct controls valid.
6. **Reproducibility:** frozen preregistration/corpus hashes, v1.16–v1.21 model hashes, v1.21
   training-input hashes, zero overlap between v1.21 fit inputs and new 480/locked/old/300/160/
   mixed 160/320/400 corpora, run metadata source/corpus/model hashes, and preserved old
   artifacts/corpora match.

Passing all gates makes v1.21 a promotion candidate only; it does not authorize promotion. Stop
after audit and wait for explicit owner approval before promoting, syncing docs/demo/CI, committing
or pushing. Failure means do not promote v1.21, keep v1.19 serving and report honestly.

## Known limits

Authored local-lab mixed corpus (240 malicious; 150 executable + 90 non-executing attempts); exact
overlap checking cannot prove semantic independence; browser verification in headless Chromium only.
HPP-merge training variants are synthetic concatenations of pre-balance training rows and benign
training decoys, not real dual-parameter traffic; they approximate field dilution but do not change
inference (no per-field scoring). The prior v1.17 JSON-escape augmentation scope interpretation
remains a reviewer caveat for the inherited v1.17 base assembly (applies explicitly to family-bearing
pre-balance rows, not all 33,048 base rows). v1.19 remains the currently promoted/serving version
until owner decision.
