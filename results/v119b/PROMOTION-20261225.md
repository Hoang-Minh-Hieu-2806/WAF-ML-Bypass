# v1.19 promotion record — 2026-12-25

**Decision:** project owner instructed promotion of the newest model (`v1.19`) to the primary/serving version and synchronization/commit/push of the repository.

## Evidence

- Frozen v1.19b 320-case mixed SQLi+XSS held-out (`dataset/bypass-extended/v119b-heldout-20261224/`): 160 malicious / 160 benign; SQLi 80/80, XSS 80/80; 4 techniques × 80.
- Pre-run checks: 320/320 direct/browser controls valid; Playwright XSS titles verified; `playwright-cli` spot check verified; zero overlap with all older corpora/fits.
- Paired evaluation v1.16 vs v1.19 (`v119b` + fresh locked 37): all five preregistered gates PASS; details in `results/v119b/AUDIT-v119b.md` and `comparison.json`.
  - Hybrid true bypass PL1/2/3: `[0,0,0] → [0,0,0]` (and XSS `[0,0,0] → [0,0,0]`; direct `[0,0,0] → [0,0,0]`).
  - Hybrid benign-blocked PL1/2/3: `[8,55,114] → [7,54,114]`.
  - Locked 37: bypass `[0,0,0] → [0,0,0]`; benign-blocked `[0,1,10] → [0,1,10]`.
  - Evidence validity: 0 `control_invalid`, 0 incomplete, 0 `ml_incomplete`, 0 unresolved pending; hashes/reproducibility PASS.
- Model artifact: `waf-ml/artifacts/v1.19/model.joblib`, version `lr-tfidf-3cls-1.19`, SHA-256 `04c8b7500500cdf37b42946ad5c0b02e7f47b12428c8bcfe291ba694a23c1838`.

## Changes

- Serving defaults updated: `.env` (local, ignored) and `.env.example` `ML_MODEL_DIR=/app/artifacts/v1.19`; `docker-compose.yml` default; `docker/waf-ml/Dockerfile` default `ENV ML_MODEL_DIR=/app/artifacts/v1.19`.
- Docs updated: `README.md`, `SETUP.md`, `waf-ml/MODEL_CARD.md`, `SUBMISSION-READINESS.md` (verdict remains `NOT_READY` with caveats).
- New evaluation artifacts committed: corpora/pre-registrations/training scripts/artifacts/metrics/audits.

## Disclosed caveats

- Standalone ML probe in direct runs: SQLi `ML-blocked 79/80 → 49/80`; `ML true bypass 1 → 12`; Hybrid gates pass because CRS blocked all SQLi cases in this corpus. Not a claim that v1.19 beats all earlier versions on every metric.
- Prior v1.17 JSON-escape augmentation interpretation caveat remains for reviewer acceptance.
- Official PDF/PPTX/slides were not re-rendered for v1.19 in this change.

## Runtime verification after promotion

Verified after promotion via `docker compose` health check: model version `lr-tfidf-3cls-1.19`, `ML_MODEL_DIR=/app/artifacts/v1.19`.
