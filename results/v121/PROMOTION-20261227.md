# v1.21 promotion record — 2026-12-27 (owner override)

**Decision:** project owner explicitly directed that the newest model (`v1.21`) be the primary/serving version for the project. This is an **owner override**, not a preregistered gate promotion.

## Prereg status (unchanged)

- Frozen 480-case mixed SQLi+XSS held-out (`dataset/bypass-extended/v121-heldout-20261225/`, 240 malicious / 240 benign; SQLi 120/120, XSS 120/120; 4 techniques × 120).
- Paired evaluation vs v1.16 and v1.19: **5/6 gates PASS, Gate 5 (evidence validity) FAILS** (`results/v121/compare_v121.out`, `comparison.json`).
- Gate 5: **15 unique invalid/incomplete rows** (28 violation counts) across 6 runs; all 15 are operational/evidence-capture failures (15s timeouts against the slow bind-mounted app log, `/healthz` interleaving into the ModSecurity audit log, and 8 manual probe app-log lines corrupting 5 records), not model-verdict failures. Both locked-37 runs are clean; 0 pending.
- Per prereg wording, failure meant "do not promote v1.21, keep v1.19 serving"; v1.19 was restored at 2026-12-27 15:10:54 UTC+7. This record documents the owner's subsequent overriding decision.

## Evidence and disclosure

- Model artifact: `waf-ml/artifacts/v1.21/model.joblib`, version `lr-tfidf-3cls-1.21`, SHA-256 `29921fcb068527e0e1edd2bbea11fa00275c44a754ec6e5fd4311e47dba090cb`.
- Metrics: fit rows 36,048; family-disjoint OOF macro-F1 0.9274 (v1.19: 0.9607); external payload-level macro-F1 0.9970.
- Behavioral gates 1–4 and 6 passed: on the 480-case corpus, end-to-end Hybrid true bypass is 0 at PL1–3 and benign-blocked is identical to v1.19; the measurable gain is standalone ML-probe SQLi blocking 70→98 per PL (true bypass 20→11), with 0 ML benign blocks and XSS blocked 109 (≥ v1.19). Locked-37 outcomes are identical to v1.19.
- Disclosed limitations: Gate 5 fails; 15 invalid/incomplete rows were not silently dropped or relabeled; OOF macro-F1 is lower than v1.19; no end-to-end bypass/FP improvement was observed; no rerun was performed.

## Changes

- Serving defaults updated: `.env` (local, ignored), `.env.example`, `docker-compose.yml` fallback, `docker/waf-ml/Dockerfile` default `ENV ML_MODEL_DIR=/app/artifacts/v1.21`; `.github/workflows/ci.yml` contract tests use `artifacts/v1.21`.
- Demo console model default updated to `waf-ml/artifacts/v1.21` with matching model SHA-256 (`demo-console/server.py`).
- Owner-facing docs/dashboard banners updated to state v1.21 is primary/serving by owner override while Gate 5 fails; v1.19 remains the last gate-passing version and historical evidence is preserved.

## Runtime verification after switch

- 2026-12-27 16:11 UTC+7: `docker compose up -d --no-build --no-deps waf-ml` recreated `waf-ml`; `/health` returned `{"status":"ok","model_version":"lr-tfidf-3cls-1.21"}`; `/score` returned a non-degraded v1.21 response. The image already contained `waf-ml/artifacts/v1.21` from the frozen training run.
- No commit/push performed. No rerun or new evaluation was performed.
