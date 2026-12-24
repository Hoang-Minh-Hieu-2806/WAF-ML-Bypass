# Final technical & delivery audit — v1.19 (2026-12-25)

**Scope:** final repository state before audit-report commit, `HEAD=origin/main=67387b5` (`feat/v117-heldout` same tree); serving/demo runtime; CI/CD; model/corpus/hash integrity; demo evidence; disclosure of caveats.  
**Audit verdict:** **PASS WITH CAVEATS** for technical delivery/demo. **Submission verdict remains `NOT_READY`** (see open caveats; no promotion/acceptance is implied by this technical audit).

## 1. Git / commit / sync

- Latest code commit verified: `67387b5` (`feat(demo): update demo console to v1.19 with V1.19B replay and XSS live step`), pushed to `main` and `feat/v117-heldout`; local `origin/main` = `67387b5`.
- Prior v1.19 commits pushed: `de9bc6d` (candidate/corpus/promotion), `1c4edc2` (project docs/config sync).
- Working tree at audit start: clean except three pre-existing unrelated untracked items left untouched: `.playwright-cli/`, the source PDF, `demo script code.txt`.
- Frozen v119b inputs intact: `results/v119b/frozen_hashes.json` 7/7 hashes match.
- Trained artifacts intact: v1.16, v1.17, v1.18, v1.19 model SHA-256 each match its `metrics.json`; v1.19 artifact SHA-256 `04c8b7500500cdf37b42946ad5c0b02e7f47b12428c8bcfe291ba694a23c1838`.
- Demo evidence package `evidence/v1.19b-320case-20261225/` (7 files) matches `MANIFEST.sha256`; replay hashes for `V1.19B BASE-B`, `V1.19B CAND-A`, `V1.19B CAND-B` all match.

## 2. CI/CD

- GitHub Actions workflow `CI` run **51637116950** on `main` SHA `67387b575ff0610462f5e23f1a230a8f6956bd95`: **completed / success**; job `tests` success (2026-12-24T17:44:49Z → 17:45:21Z).
- Prior v1.19 commits also CI-success on `main`: `1c4edc2` run 51634122142 success; `de9bc6d` run 51631191553 success.
- Local CI-equivalent checks at audit time:
  - `waf-crs pytest`: 9 passed (+13 subtests)
  - `scripts pytest`: 36 passed
  - `web-app pytest`: 12 passed (+5 subtests)
  - `demo-console pytest`: 69 passed; `node --check demo-console/static/app.js` OK; `ruff check demo-console` OK
  - `docker compose config --quiet` and demo override config OK
  - Note: local pytest warned `.pytest_cache` permission warnings only (environment permission, tests passed).

## 3. Model, corpus, evaluation evidence

- v1.19b 320-case mixed corpus (160 malicious / 160 benign; SQLi 80/80, XSS 80/80; 4 techniques × 80): pre-run direct/Playwright controls 320/320 valid; Playwright + `playwright-cli` XSS spot checks pass; overlap with all earlier corpora/fits 0 (frozen 7/7 hashes match).
- Paired gates (`results/v119b/comparison.json`): **5/5 PASS** — Hybrid true bypass PL1–3 `[0,0,0] → [0,0,0]` (XSS and direct also `[0,0,0]`), Hybrid benign-blocked `[8,55,114] → [7,54,114]`, locked 37 unchanged (`bypass [0,0,0]`, `benign-blocked [0,1,10]`), zero invalid/incomplete/pending, reproducibility checks passed at scoring time.
- Raw run directories verified on disk: 8 runs, row counts 960 (320-case ×3 PL) and 111 (locked 37 ×3 PL), 0 invalid; v1.19 training source hash keys = 42; v1.19 fit overlap: locked/old/heldout300/xss/mixed = 0; extended reference-only = 8 (pre-existing base-fit overlap, not gate data).
- Runtime at audit: Docker services `waf-app`, `waf-crs`, `waf-crs-pl2`, `waf-crs-pl3`, `waf-ml`, `waf-db` all healthy; `/health` = `lr-tfidf-3cls-1.19`; demo console `LIVE` with `matrix_ready=true`, all upstreams ok; `/api/replay` returns 960 rows/hash match; live journeys `hpp-mal-004`/`xss-hpp-mal-001` Hybrid → `blocked`.

## 4. Findings / caveats (must disclose)

1. **Post-promotion source-hash delta (disclosed; medium-low).** Re-running the historical v119b `check_reproducibility()` now flags 8 runs' `source_sha256` mismatch because after scoring we changed two serving defaults for promotion: `docker-compose.yml` (`ML_MODEL_DIR` default `/app/artifacts/v1.16` → `/app/artifacts/v1.19`) and `docker/waf-ml/Dockerfile` (`ENV ML_MODEL_DIR=/app/artifacts` → `/app/artifacts/v1.19`). Verified: all other 15 recorded source files match current; reconstructing just those two pre-promotion byte strings matches every run's recorded hashes; model artifacts, frozen corpus/prereg, training inputs and gate values are unchanged. **If strict source-current reproducibility is required for external sign-off, rerun the v119b paired runs under the current commit/config.**
2. **Standalone ML-probe SQLi regression (disclosed).** Direct runs' ML probe: SQLi ML-blocked `79→49/80`, ML true bypass `1→12`; XSS ML-blocked `68→73/80`, ML FP `1→0`. Hybrid gates pass because CRS blocked all SQLi malicious in this corpus; do not over-claim general Hybrid superiority outside CRS-covered traffic.
3. **Prior v1.17 augmentation interpretation caveat** remains for reviewer acceptance.
4. **60/160 malicious v1.19b cases are non-executing attempts** (PD XSS 20, DE SQLi 20, DE XSS 20); true bypass is only possible for executable cases. Extended reference-only overlap 8 is not a gate set.
5. **Submission packaging gaps:** official PDF/PPTX/slides not re-rendered for v1.19; some historical docs deliberately keep v1.16/v1.4 records labelled historical; `NOT_READY` verdict remains pending reviewer/owner closure. `.env` with local secret is intentionally untracked; raw experiment dumps are ignored (summaries/evidence package/audits are committed).
6. **Demo replay scale:** `V1.19B` replay tables have 960 rows, heavier than old 111-row replay; the evidence package adds ~15 MB to Git.

## 5. Verdict & recommended closure steps

- **Repository/code/CI/demo/model audit: PASS WITH CAVEATS.** No frozen evidence or trained artifact was altered by the final docs/demo/config sync.
- Before declaring the project submission-ready: (a) decide on strict rerun for source-current hash or record acceptance of Finding 1; (b) render updated PDF/PPTX/slides from current Markdown and refresh hashes/evidence rows; (c) reviewer accepts ML-probe caveat + v1.17 interpretation; (d) close `NOT_READY` only through explicit owner/reviewer decision.
- This audit made no model, corpus, threshold, artifact, or evidence changes.
