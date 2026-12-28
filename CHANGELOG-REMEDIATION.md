# T03 Remediation Changelog

## 2026-12-28 — Final release v1.21: owner-approved package and READY verdict

On 2026-12-28 the project owner approved the nine EV-40 Markdown documents as the v1.21 final submission package under the 2026-12-27 owner override and set the verdict **`READY`** with the definition: "READY = chủ đồ án đã duyệt gói nộp v1.21 theo owner override, các caveat được công bố đầy đủ. READY KHÔNG có nghĩa mọi gate đã đạt." This is an owner decision (EV-58), a management record and not experimental evidence: Gate 5 of the v1.21 480-case evaluation remains **FAIL** (15 invalid/incomplete rows, 28 violations; no rerun), v1.21 OOF macro-F1 0.9274 < v1.19 0.9607, there is no end-to-end bypass/FP improvement on the 480-case corpus, the 204-case headline was chosen post-hoc (EV-50), v1.19 standalone ML-probe SQLi regression and the v1.17 JSON-escape interpretation remain disclosed, and v1.19 remains the last gate-passing version. After approval the owner directed correcting the slide status sentence from `NOT_READY` to `READY` (data/caveats unchanged); `report/slides-t03.md` SHA-256 `8240d44a73726cf81099b74a3cc3a1242cae876274dd955ba532b12cd28808bd` was re-rendered with Marp CLI 4.5.1 into PDF SHA-256 `88006a1e057eb7b25fa891a0e0aa0b1f3b30a23557e24dc2b22b4d809aa7c124` (21 pages, 0 out-of-page text blocks) and PPTX SHA-256 `b568786397fcf19751db6eca75671c4bd0420a93bf9d4c304f71c97fa05ba7fc` (21 slides, 21 PNG images 2560×1440, 0 text shapes); all 21 pages/slides were visually reviewed and stale-status text checks returned 0 (EV-59; supersedes EV-57 hashes). `feature/test-case` was merged docs-only (`647c5e2`: four experiment READMEs + `dataset/bypass/README.md`); the four experiment READMEs' owner-review sentences were aligned to the 28/12 status. Current-facing docs (`README.md`, `dashboard.html`, `SUBMISSION-READINESS.md`, `REMEDIATION-TRACKER.md`, `waf-ml/MODEL_CARD.md`, report/DEMO/demo READMEs) were synced to READY while keeping all caveats and historical labels. Local checks on the final worktree: `demo-console` 69 passed; `scripts` 36 passed; `web-app` 12 passed + 5 subtests; `waf-crs` 9 passed + 13 subtests; `waf-ml -k "not ScoreContract"` 25 passed / 2 deselected (backend `127.0.0.1:5001` not started locally); `node --check demo-console/static/app.js`; `docker compose -f docker-compose.yml -f docker-compose.demo.yml config --quiet`; `git diff --check`; frozen `results/v121/frozen_hashes.json` 7/7 match committed LF blobs; no secret patterns in `e59340a..HEAD`/worktree diff. Not verified on 2026-12-28: Docker/live `/health` (daemon unavailable; 27/12 EV-55 remains the last live check), Playwright, pinned scikit-learn 1.7.1 environment (host Python 3.13.2 unable to build pinned numpy 1.26.4; host sklearn 1.9.1 load warnings persist — L-03), local `ScoreContract` tests, and CI for the final commit (`gh` installed 2.105.0 but unauthenticated in session; recorded in final handoff). Re-probes kept L-01 open (invalid `Content-Length` still HTTP 500 in FastAPI TestClient; raw uvicorn returns 400) and L-02 open (loopback redirect to another loopback port followed; non-loopback rejected). No frozen artifact, raw result, evidence file or audit was edited; no rerun was performed. Final branch `release/t03-final-v1.21` merged to `main` and tagged `t03-final-v1.21-20261228`; historical tag `t03-submission-20261204` remains at `06ca419` (EV-60).

## 2026-12-28 — Re-rendered official slide exports from v1.21 source and synced status docs (superseded by final READY release)

Re-rendered `report/slides-t03.pdf` and `report/slides-t03.pptx` with Marp CLI 4.5.1 (via npx) from the updated v1.21 `report/slides-t03.md` (SHA-256 `aa73573468cdd1cf571ca53c15824715638297bcf7610f63480a6d92bf85356b`). Fixed slide 1b vertical overflow (trimmed title/bullets/caveat; full text including `NOT_READY` visible) and corrected slide 1 pagination cross-references (`slide 6–11`, `slide 12–14`). PDF: 21 pages, 960×540 pt, 0 text blocks outside page bounds, SHA-256 `e4d58bde93c70a0ef8a43d33cbd4214b4601ecb99a07c1d87deb5d04539fcdf9`. PPTX: 21 slides, 21 PNG images 2560×1440, 0 text shapes, 21 slide images mapped, SHA-256 `5031752f76bfa4186561f96d92c5d8f4369f1425e65308091fd26378459e2668`. All 21 pages/slides visually reviewed; stale-claim text checks returned 0. Recorded in EV-57 and synced current-facing readiness/tracker/README/index wording. Verdict remains `NOT_READY`; owner content/export approval, CI/browser/runtime checks on the final commit remain pending. No frozen artifacts, corpora, evidence, audits or history were modified.

## 2026-12-27 — Owner override to v1.21 and full project sync/audit

The owner directed **v1.21** (`lr-tfidf-3cls-1.21`, SHA-256 `29921fcb068527e0e1edd2bbea11fa00275c44a754ec6e5fd4311e47dba090cb`) to be primary/serving by explicit **owner override**, not by gate promotion. The frozen 480-case mixed SQLi+XSS v1.21 evaluation passed gates 1–4 and 6 but **failed Gate 5** with 15 unique invalid/incomplete rows (28 violations) across six `new_*` runs; the 15 rows were caused by runtime timeouts and log corruption, not model-verdict failures, and no rerun was performed. v1.21 was therefore not gate-promoted; **v1.19 remains the last gate-passing version** (`results/v119b/AUDIT-v119b.md`). The override and Gate 5 failure are recorded in `results/v121/PROMOTION-20261227.md`, `results/v121/AUDIT-v121.md`, and `results/v121/compare_v121.out` (5/6 gates PASS, `all_required_gates_pass: false`). v1.21 has 36,048 fit rows, family-disjoint OOF macro-F1 0.9274 (v1.19: 0.9607), external payload-level macro-F1 0.9970; measurable gain is standalone ML-probe SQLi blocking 70→98 per PL, with no end-to-end bypass/FP improvement on the 480-case corpus and locked-37 outcomes identical to v1.19. Serving defaults updated to `/app/artifacts/v1.21` in `.env` (local ignored), `.env.example`, `docker-compose.yml`, and `docker/waf-ml/Dockerfile`; CI contract tests and `demo-console/server.py` default model dir/hash updated; `/health` verified `lr-tfidf-3cls-1.21`. Synced current-facing docs, dashboard, demo, report, and slides to v1.21 while preserving frozen v1.4–v1.20 artifacts, corpora, raw evidence, and audits unchanged. Official-name `report/slides-t03.pdf`/`.pptx` remained v1.16-era exports at that time and were not yet re-rendered; they were refreshed from the v1.21 source on 2026-12-28 (EV-57). Verdict remains `NOT_READY`. Audit: `results/v121/AUDIT-v121.md`; promotion record: `results/v121/PROMOTION-20261227.md`.

## 2026-12-25 — Promote v1.19 and sync project to v1.19

Promoted **v1.19** (`lr-tfidf-3cls-1.19`, SHA-256 `04c8b7500500cdf37b42946ad5c0b02e7f47b12428c8bcfe291ba694a23c1838`) to primary/serving after the frozen **v1.19b 320-case mixed SQLi+XSS held-out** (160 malicious/160 benign; 4 techniques × 80) passed all five preregistered gates against v1.16: Hybrid true bypass PL1–3 `[0,0,0] → [0,0,0]`; Hybrid benign-blocked `[8,55,114] → [7,54,114]`; locked 37 unchanged; 0 invalid/incomplete/pending; hashes reproducible. Serving defaults updated to `/app/artifacts/v1.19` in `.env` (local ignored), `.env.example`, `docker-compose.yml`, `docker/waf-ml/Dockerfile`; `/health` verified `lr-tfidf-3cls-1.19`. Synced configs/docs/dashboard/demo/docs/report/slides to v1.19 while retaining v1.16/v1.4 historical evidence unchanged. Disclosed caveats remain: standalone ML-probe SQLi regression (`79→49/80` blocked, `1→12` bypass), prior v1.17 augmentation interpretation, `NOT_READY` verdict and unrendered official exports. Audit: `results/v119b/AUDIT-v119b.md`; promotion record: `results/v119b/PROMOTION-20261225.md`. Initial commit+push: `de9bc6d` on `main` and `feat/v117-heldout`; follow-up sync commit pushed after doc/config sync.

## 2026-12-21 — Owner-requested correction pass from audit v2

Applied the source corrections listed in `AUDIT-FULL-20261221-v2.md` after the project owner asked for them: `report/final-report-t03.md` A-11 (PL2 benign FP is `xss-pd-ben-001` with `932200`/`941320`, not `932350`/`id`) and A-14 (parsing-discrepancy benign denominators 0/5, 1/5, 2/5 by PL, recounted from both locked v1.4 JSON files); `report/final-report-t03.md` §7 and `report/slides-t03.md` slide 9 A-12 (the measured hybrid PL1 and PL2 outcomes are identical with 0/15 vs 1/15 benign blocks, so the data does not support "PL2 + hybrid" as the balanced choice); `report/slides-t03.md` A-07 (0.210/0.266 relabeled as SQLi probabilities; documented total attack score 0.276), A-08 (test/CI line now dated to the audited commit) and A-16 (WAF-A-MoLE CRS-only 03/12 vs ML-target 08/12 scope, with the missing raw JSON caveat). Added a dated correction note under the historical recommendation in `results/tables/t03-final-synthesis-20261115.md` instead of rewriting it. Updated EV-08/EV-09 hashes and marked the official-name PDF/PPTX stale relative to the new source (EV-43, readiness). No run, model, locked result, tag or Git history was changed.

## 2026-12-21 — Re-rendered official slide exports from current source

Re-rendered `report/slides-t03.pdf` and `report/slides-t03.pptx` with Marp CLI 4.5.1 (via npx) from the current `report/slides-t03.md` (SHA-256 `67069c0cb0ae68504aed09cde459bdf122a7cbae627a1722602d27b57589699f`). The PDF has 20 pages (960×540 pt) with zero text blocks outside the page bounds and intact Vietnamese text; the PPTX contains 20 slides. New hashes: PDF `9afc577805f5e0edf8b0556ac5b4d6b85d0d06c9010c4a16757c5d36690d27b4`, PPTX `433faeb6a62db135963b81a27fcbdfd6a3f72a27cf2e293e33e07f41c26833d1`. Updated EV-43 and the readiness record. Visual review of every new page/slide and owner approval remain pending.

## 2026-12-21 — Parsing-discrepancy extended corpus: JSON unicode escape bypasses waf-ml

Attempted to reproduce a parsing-discrepancy bypass against the running lab. ~40 exploratory payloads (JSON duplicate keys and unicode escapes, duplicate Content-Type, multipart variants, chunked framing, CL/TE desync, NUL bytes, invalid percent encodings, HPP and whitespace/number obfuscation) produced no CRS bypass: `waf-crs` answered 403, 400, or closed the connection without reaching the app. One ML-layer bypass was found and reproduced deterministically: a JSON body with the SQLi characters escaped as `\uXXXX` is allowed by `waf-ml` (attack score 0.2534) while Flask decodes it and executes the SQLi; CRS still blocks it.

To record it officially, `scripts/run_experiment.py` now accepts an optional `request.raw_body` (sent verbatim instead of form encoding; validated as a string and mutually exclusive with `form`) and `scripts/test_experiment_tools.py` covers it (22 tests pass). The separate extended corpus `dataset/bypass-extended/pd-json-unicode-20261221` (malicious `pd-mal-004` plus benign `pd-ben-004`) was run at PL1-3 direct: run `20261221T102645Z-0be3a019` shows CRS blocking 1/1 at every PL with 0/1 benign blocks, and the standalone ML probe allowing the case at every PL with `true_bypass=true`. Evidence is indexed as EV-44 and summarized in `results/tables/parsing-discrepancy-json-unicode-20261221.md`. The locked 37-case corpus and its evidence were not touched.

## 2026-12-21 — WAF-A-MoLE rerun against v1.16

`http_ml_driver.py` now records the served `ml_model_version` in its output/summary instead of a hardcoded v1.4 note. Reran WAF-A-MoLE `SqlFuzzer` against the v1.16 `waf-ml` service with the same budget and seeds as the 08/12 v1.4 run (rounds 40, size 15): run `20261221T095117Z-f8854fe5`, model `lr-tfidf-3cls-1.16`, `results.json` SHA-256 `566760ef5e3892b1324a58e5641ffc5786c5fadab91380c0f7c77efa2a8f14a8`. Seed `1 OR 1=1` again produced three ML-only true bypasses (best score 0.0428, all returning five rows) and all were blocked by CRS PL1; the `admin' OR 1=1#` seed reached best 0.5313 (no payload below threshold) versus 0.4774 on v1.4. Recorded in `results/tables/wafamole-ml-adversarial-v116-20261221.md` and cited in the report and slide 16. Raw artifacts remain under the gitignored `results/raw/wafamole-ml/`.

## 2026-12-21 — Candidate export and owner-review package

Rendered the conditional 20-slide Marp source with Marp CLI 4.5.1 into separate candidate PDF/PPTX files. Reviewed all 20 PDF pages and all 20 PPTX slide images. Corrected an initial slide 7 clipping issue, rebuilt both candidates, checked final PDF text bounds and PPTX ZIP/media structure, and recorded exact source/export hashes in EV-41. The old official-name exports were preserved.

Created `FINAL-PRESENTATION-READINESS-REPORT.md` for project-owner review, with path-specific v1.16 counts, PL3 benign false positives, application-effect interpretation, training-overlap and browser limits, explicit acceptance points, and remaining blockers. Updated README, readiness, tracker and evidence index to distinguish the reviewed candidate pair from stale old exports. Verdict remains `NOT_READY`; no project-owner approval, commit, push, model change or rerun is asserted.

## 2026-12-21 — Conditional v1.16 presentation draft

Read the user-provided `CONDITIONALLY_APPROVED_FOR_PRESENTATION` instruction (EV-40). It permits preparing v1.16 report and slide content with limitations, but is not project-owner or lecturer approval. Rechecked current branch, HEAD, worktree and stash before editing. No commit or push was made.

Added a separate v1.16 section to `report/final-report-t03.md` and path-separated result slides to `report/slides-t03.md`, using EV-30/31/33/36 counts. CRS direct, independent full-corpus ML probe and hybrid keep their own denominators; PL3's 10/15 benign false positives are prominent. Historical v1.4 tables remain labeled and unchanged. The new text retains the missing fit-sample manifest, browser-oracle scope, curated-corpus limits and lack of final-commit test/CI/runtime verification.

Updated README, demo-console guide and demo script to distinguish conditional presentation results from historical v1.4 Replay and a single LIVE example. The `/score` probabilities remain illustrative. Updated tracker, readiness and evidence index for conditional draft status; no original run, manifest, screenshot, model artifact, locked evidence or serving configuration was edited. Export status and any visual review are recorded separately in the final presentation readiness report.

## 2026-12-20 — Targeted follow-up to independent v1.16 review

Marked the three exact `/score` probability vectors in `report/DEMO.md` as illustrative because no matching preserved capture was found; removed the unsupported claim that every demo command ran on 15/12. Updated EV-11 and readiness with the new demo hash and live-check condition. No demo or model test was run.

In the existing 44-file portable evidence package, changed only the two copied browser JSON `screenshot_path` values to filenames beside their records, retaining the original raw paths as `source_screenshot_path`. Updated the two manifest hashes; original raw JSON, screenshot PNGs, experiment files, and locked v1.4 evidence remain unchanged. EV-34 and the review copy now distinguish 44/44 source matches at copying time from the current 42/44 byte-identical originals. Browser `not_executed` remains limited to the two recorded `xss-de-mal-001` checks; it does not settle other `pass_without_effect` cases.

Restored the missing EV-29 row for the historical v1.4 source-table check and dated the old EV-06/EV-26 no-run statements. Updated the readiness inventory to EV-01–EV-39 and narrowed the report's XSS/oracle and artifact-overlap wording. Verdict stays `NOT_READY`; owner review and Markdown approval remain pending. No export, commit, or push was made.

## 2026-12-20 — Separate v1.16 corpus evaluation recorded

Ran the 37-case corpus at PL1/2/3 on the observed v1.16 runtime in two separate paths: RUN-A direct CRS plus standalone ML probe (`20261220T134434Z-d9079f65`) and RUN-B hybrid (`20261220T134740Z-6987cfa9`). Each run contains 111 rows, identifies model `lr-tfidf-3cls-1.16`, and records corpus file hashes, source hashes, runtime/image metadata and result JSON. Inspected `hpp-mal-004` path-specific records. Ran the XSS browser verifier for RUN-A CRS-only PL1 and PL2; `xss-de-mal-001` was `not_executed`, HTTP 200, in both checks.

Added EV-30–EV-33 and updated the readiness gate and M-01 tracker. Created `results/tables/v1.16-37case-review-20261220.md` with path-separated counts, denominators and record-level dispositions for every `pass_without_effect` row. The summaries contain these observations: RUN-A 3/3/0 and RUN-B 1/1/0 across PL1/2/3; the rows have no recorded app effect, and XSS browser checks recorded `not_executed` for `xss-de-mal-001` at PL1/2. Owner review and final claim adoption remain pending. Updated README, report, slide and demo wording so they no longer say no v1.16 run exists; they state the runs await review and do not yet change conclusions. Existing PDF/PPTX remain stale, Markdown approval remains pending, and verdict remains `NOT_READY`. No locked v1.4 result, model, dataset or Git history was changed.

The new raw run directories are ignored by Git. Copied both complete experiment directories and four browser evidence files into `evidence/v1.16-37case-20261220/`, generated `MANIFEST.sha256`, and compared every copied file with its raw source: 44/44 SHA-256 matches (EV-34). The review sheet now links to these portable copies. The evidence directory remains untracked pending normal project review.

Compared every `(PL, case_id)` row across locked v1.4 RUN-A/B and the two v1.16 runs. All 111 embedded `request` objects, labels, techniques, vulnerability types and expected WAF/app outcomes match in each comparison to locked RUN-A (EV-35). This strengthens the frozen-corpus provenance without changing any locked evidence.

Reconciled readiness and tracker wording after EV-33–EV-35: the separate runs and pass-without-effect dispositions are recorded, while owner adoption and Markdown approval remain pending. Removed stale statements that the v1.16 evaluation result was absent or its case-level disposition had not been recorded.

Independently recounted all six v1.16 path/PL partitions from packaged row data. Totals, HTTP 403 blocks, true-bypass flags and pass-without-effect counts matched their run summaries; standalone RUN-A ML enforcement counts also matched. Verified all populated ML model-version fields say v1.16 (EV-36). The review copy and readiness record now cite this recount; it does not grant owner approval or change the historical v1.4 conclusions.

Reviewed the public-tool corroboration table against report §6 and slide 7. The report's “PL2–PL3 khép lại” wording conflicted with locked v1.4 `hpp-mal-004` at PL2, and the slide implied all three tamper scripts were measured at PL3 when the source table has only `space2comment` there. Scoped both documents to the measured sqlmap cells, retained the PL2 corpus bypass, and recorded EV-37. The dated source table itself remains unchanged.

Checked the wafw00f provenance note in the final synthesis: its raw terminal log was not retained. Updated report §6 and slide 7 to present the WAF/vendor statement as a dated summary observation with that limitation (EV-38). No tool run was added or inferred.

Scoped the historical 22/37 exact training-input overlap to the v1.4 lab-data audit. The v1.16 trainer filters normalized lab payload keys and its metrics report 70 base-fit rows removed, but the final v1.16 fit-input overlap was not independently reconstructed. Updated report, slides, review copy and readiness to avoid transferring the 22/37 number to v1.16; recorded EV-39. Confirmed the embedded trainer source-hash mismatch follows commit `8f9c7af`'s model-version label correction rather than a documented training-logic change.

Follow-up data-only reconstruction used the current v1.16 recipe and available source files without fitting a model. It produced 33,118 original base rows, 70 excluded, 2,208 balanced family rows (736/class), and 35,256 final rows, all matching artifact metrics; 0 final rows matched normalized lab payload keys. The HTTP train/test file hashes match metrics. Updated EV-39 and source wording to report this stronger recipe-level evidence while retaining the original artifact sample-manifest limit.

## 2026-12-20 — Existing PPTX visual inspection

Opened the unchanged `report/slides-t03.pptx` read-only as a ZIP package. Its 13 slides each reference one 2560×1440 PNG and have no extractable text shapes. Inspected a contact sheet and then all 13 slide images at full resolution. Text was legible with no obvious clipping. Slides 1/10 say v1.4 is serving; slide 3 treats historical `:8083` as an unqualified architecture port; slide 8 repeats a WAFFLED mechanism attribution narrowed in current Markdown; slide 9 omits the residual PL2 hybrid bypass; slide 12 retains the broader ML/hybrid conclusion; slide 13 presents `:8083` as current. The current Markdown contains 14 numbered slides. Updated EV-13, M-02, E-02 and readiness to report these as verified old-export conflicts. This review does not validate a future export or inspect font packages. No export file, source, tag, run or model was changed.

## 2026-12-20 — Per-technique count and recommendation scope

Rechecked the current worktree and the v1.4 per-technique source table against report §4 and slide 9. Corrected the report's double-encoding prose: CRS-only allowed 3/5 malicious cases at PL1–2 and blocked 5/5 at PL3, from the SQLi and XSS rows in `results/tables/g3-candidate-metrics-v1.4-37case-20261114.md`. The previous “2–4/5” and “4/4” did not match that denominator. Clarified that PL2 hybrid in RUN-B v1.4 still missed `hpp-mal-004` (21/22 malicious blocked, 1/15 benign blocked), so the dated lab recommendation does not claim complete protection or apply as a verified v1.16 recommendation. Added EV-29, updated source hashes EV-08/EV-09, and kept Decision A and `NOT_READY` unchanged. No run was performed.

## 2026-12-20 — Inventory and Decision A source alignment

Read the T03 v1.16 alignment brief and rechecked the current worktree, stash, source tables and dated exports. Preserved the existing edits, locked evidence and Git state. Added a file/content/version/source/status inventory to `SUBMISSION-READINESS.md`; it distinguishes current drafts, historical records and stale exports.

Corrected four source-document inconsistencies identified in the prior review: README's completed badge, current-vs-historical model wording and 37-case runner count; report's §12 cross-references and dated 10,211/10,209 holdout scope; slide 6's v1.1 control score versus v1.4 locked score; and Decision A wording in README, report, slides and DEMO. The 10,211 denominator comes from `results/tables/v1.4-promotion-20261201.md`; 10,209 comes from `results/tables/v1.11-full-fit-external-20261204.md`. These are different dated evaluation sets, not an arithmetic correction.

Recomputed SHA-256 for the four edited source files and updated EV-08–EV-11 and the readiness matrix. `git diff --check` passed. No new 37-case v1.16 evaluation, owner approval, runtime check, export or CI run was supplied by these documentation edits. Decision A remains unmet and verdict remains `NOT_READY`.

Reviewed the Presenter speaker notes in `demo-console/static/app.js`. Steps 2, 4 and 6 previously stated or implied a current/broad LIVE outcome from a single recorded case and did not identify Replay as v1.4 historical evidence. Narrowed those notes to conditional LIVE checks and explicitly scoped Replay. `node --check` and `git diff --check` passed; no browser session or service was run. Added EV-27 and kept browser verification pending.

Updated `demo-console/README.md` step 4 and the dated manual-verification paragraph to identify the v1.16 block as one 19/12 LIVE observation. Added a current-demo check and a link to Decision A; Replay remains v1.4 historical evidence. No runtime behavior or result file changed.

Prepared the post-approval export workflow in `SUBMISSION-READINESS.md`: freeze approved source hashes and commit, record renderer version, export to candidates, inspect every page/slide, reconcile numbers against run evidence, and sign off hashes/reviewer/date. File inventory found only the existing slide PDF/PPTX; no final-report PDF was located. No export was produced or marked successful.

## 2026-12-20 — Owner Decision A documentation gate

Read the new owner instruction and rechecked `HEAD`, `origin/main`, worktree and stash before editing. Updated `REMEDIATION-TRACKER.md` and `SUBMISSION-READINESS.md` to make Decision A the active closure path; removed present-tense statements that A/B was still pending, while preserving dated review history. Added EV-24 (owner decision) and EV-25 (Markdown/export approval gate) to `EVIDENCE-INDEX.md`. Confirmed source hashes EV-08–EV-11 still match the current files. No source Markdown, locked evidence, model, result, export, Git history or stash was modified in this gate pass. No finding was closed and verdict remains `NOT_READY`.

Checked `results/raw/locked/` and `results/raw/v1.16/` with `rg --files --no-ignore`. Added EV-26 as a scoped inventory check; it does not prove that no unindexed local run exists elsewhere. Rechecked the decision attachment SHA-256 and recorded it in EV-24.

## 2026-12-20 — Final-review gate follow-up

### Mechanism attribution correction

Follow-up terminology scan across README, DEMO, report and slides found no remaining statement in the final-result sections that claims the observed `1+1` bypass was caused by duplicate-parameter parser mismatch. README's WAF/application parser diagram is part of the general planned method, not a measured-result claim. The report and slide explicitly state the observed mechanism's limit. This is a wording audit, not a new experiment.

`report/final-report-t03.md` §8 and `report/slides-t03.md` slide 8: removed the statement that the `1+1` case reproduces the parser mismatch mechanism described by WAFFLED. The single-parameter control in `results/gates/HPP-arithmetic-bypass-20261113.md` and the synthesis table show the causal mechanism is a CRS arithmetic rule blind spot, with a real SQL application effect; parameter duplication is not causal. The report now attributes v1.1 control scores (0.210/0.266) and v1.4 locked-case score (0.250) to their respective runs and avoids an unverified n-gram novelty claim. Recomputed both Markdown hashes in the evidence index/readiness document. No experimental data changed.

### Direct evidence hash verification

Counted top-level `semantic_effect=true` for malicious rows in locked v1.4 RUN-A CRS and RUN-B hybrid. Each records only `hpp-mal-004` at PL1–2, none at PL3. Added EV-23 with a scope note: ML-only app effect is stored separately and was not counted by this pass. No measurements changed.

Follow-up to EV-23: counted ML-only `ml_enforcement.semantic_effect` and its nested `app_evidence.semantic_effect` in RUN-A. Both record only `hpp-mal-004`, 1/22 at each PL, and agree with `ml_enforcement.true_bypass`. Updated EV-23/readiness to include this evidence. No run or artifact was modified.

Recounted HTTP 403 block rates for malicious and benign rows by CRS-only, ML-only and hybrid across PL1–3 in the locked v1.4 JSON. All 18 aggregate counts match `results/tables/t03-final-synthesis-20261115.md`; added EV-22. This confirms the reported block/benign-FP trade-off for the locked run, not any v1.16 run or production environment.

Recomputed the malicious true-bypass matrix by technique, PL and path from the locked v1.4 RUN-A/B JSON, using RUN-A top-level `true_bypass` for CRS, RUN-A `ml_enforcement.true_bypass` for ML-only, and RUN-B top-level `true_bypass` for hybrid. All 36 matrix cells match the synthesis/report/slide tables. Added EV-21; this did not recalculate blocked/FP or effect aggregates and did not change source measurements.

Directly counted locked v1.4 RUN-A PL1 rows: 37 total, 22 malicious/15 benign; technique totals 11/8/9/9 and malicious denominators 8/5/5/4. Added EV-20 and noted scope in readiness. This confirms the corpus denominators used by report/slides without changing results or asserting the full matrix was recomputed.

Directly inspected `hpp-mal-004` rows after the hash check: RUN-A/B top-level true bypass is recorded only for this case at PL1–2, PL3 is blocked; the populated v1.4 ML evidence shows attack score 0.25012611908783966 and `allowed`. Added EV-19 with the precise scope of this check. No historical result was edited.

Read the current locked RUN-A/B JSON and v1.16 artifact/metrics files without modifying them. SHA-256 for all four files matches the existing index. Each run has 111 rows and 37 unique cases at each of PL1/2/3. All populated RUN-A/B `ml.model_version` fields are v1.4 (RUN-A 111; RUN-B 42, with 69 rows lacking that field). v1.16 metrics JSON declares `candidate_only` and sklearn 1.7.1. Updated EV-02 through EV-05 from “audit record” to direct file verification. No model was loaded and no experiment was rerun.

### Port provenance in presentation materials

`report/DEMO.md` now identifies `:8080` as the Compose default direct-app port and notes `WEBAPP_PORT` can override it. `report/slides-t03.md` architecture diagram now uses `:8080` as the default, while the recorded `:8083` direct-app control is explicitly labeled as a historical override. Source: `docker-compose.yml` (`WEBAPP_PORT:-8080`), `.env.example`, and `docs/quickstart-lab.md`. This preserves the historical output without presenting `:8083` as the current default. Updated source hashes in `EVIDENCE-INDEX.md` and readiness record; no runtime test or export was performed.

### Conclusion scope correction

`report/final-report-t03.md` §5/§11 and `report/slides-t03.md` slides 6/12: replaced broad “ML blind outside training distribution → hybrid needed” wording with the recorded v1.4 corpus counts (ML-only 21/22 malicious blocked, 0/15 benign blocked per PL; hybrid PL1–2 also missed `hpp-mal-004`, PL3 blocked it alongside 10/15 benign). Source: `results/tables/t03-final-synthesis-20261115.md`. This limits conclusions to observed lab evidence and does not change measurements. Recomputed both source hashes in the evidence index and readiness document.

### Corpus overlap wording

`report/final-report-t03.md` §2: replaced “corpus only used for test, not train” with the precise distinction that the 37-case file was not fed directly into training, while 22/37 input values occur in lab training data. Reason: the old phrase could imply independent evaluation despite the disclosed exact overlap. No measurement changed. Report hash updated in `EVIDENCE-INDEX.md` and `SUBMISSION-READINESS.md`.

Checked local Markdown links in the nine required documents: README 20, DEMO 2, readiness 2, with no missing local targets in those links. This check does not validate plain code-formatted paths, numeric claims, or anchor fragments.

Follow-up path check: scanned backtick tokens beginning with repository directories in `report/final-report-t03.md` (23 path tokens), `report/slides-t03.md`, `report/DEMO.md`, and `README.md`; no missing path target among the tokens matched by this pattern. It does not validate line anchors, data values, or paths written outside code spans.

### Slide page-break review

`report/slides-t03.md`: added the missing Marp `---` separator before numbered slide 14. Previously the candidate v1.12 section flowed into numbered slide 13, consistent with the old PDF having 13 pages. The source now has 14 numbered slides; no PDF/PPTX was generated or visually verified. Recomputed source SHA-256 in `EVIDENCE-INDEX.md`. A suspected DEMO link issue was checked against the current file and was absent, so no DEMO link change was made in this follow-up.

### Academic source wording pass

- `README.md`: replaced the premature completion claim with the current submission gate and marked the slide export checklist pending. Reason: PDF/PPTX are stale; the 37-case result belongs to v1.4.
- `report/DEMO.md`: changed the model heading to a live `/health` check and made the presenter line conditional on the actual response. Reason: demo model version does not establish the model used for locked runs.
- `report/slides-t03.md`: dated the source update, expressed the 1/22 denominator as one case among 22 malicious cases, and scoped the PL2+hybrid recommendation to v1.4 runs. Reason: avoid reading historical findings as v1.16 evaluation.
- `report/final-report-t03.md`: no additional edit in this pass; its existing distinctions remain subject to final source review.

No metrics, run artifacts or exports were changed. Hashes of edited sources were recomputed in `EVIDENCE-INDEX.md`.

Read the attached final-review instructions and rechecked Git before edits. Updated all four management documents with the unchanged Git snapshot, two newly identified wording concerns (README completion claim and DEMO model heading), the pending owner choice A/B, and export-tool availability. No source document or export was edited in this follow-up. No option was selected, no finding closed and no test/experiment run. The complete nine-document/numeric review remains pending; this follow-up records a targeted scan only.

## 2026-12-20 — Documentation consistency and evidence inventory

**Repository base:** `e4ccc20206ff9b6c18ce6a4e9054eb86db45e34c` (`main` and `origin/main`). No commit was created for this work.

### Pre-existing working-tree edits reviewed

These were present before this remediation pass and were preserved:

- `README.md` — limits the 37-case claim to the recorded v1.4 RUN-A/RUN-B evidence and describes v1.16 as the later owner-overridden serving configuration.
- `report/DEMO.md` — clarifies that the dated tag is historical and distinguishes v1.16 runtime configuration from v1.4 corpus evidence.
- `report/final-report-t03.md` — separates original promotion/evaluation history from the 13/12 v1.16 override and, at this earlier pass, stated that v1.16 had not been evaluated on the 37-case corpus. The later runs at the top of this log supersede that dated absence statement.
- `report/slides-t03.md` — updates the serving statement and labels the 37-case findings as v1.4 evidence.

These source changes improve the stated scope but do not provide a new experiment or close M-01. The exports were not modified.

### Files changed/created by this remediation pass

- `REMEDIATION-TRACKER.md` — replaced the draft tracker with audit-aligned IDs, status definitions, closure criteria, evidence gaps, and worktree provenance. Corrected the draft's misuse of audit I-01/I-02; those IDs remain reserved for the audit's informational Git observations.
- `SUBMISSION-READINESS.md` — replaced the draft with current, directly checked export evidence and explicit NOT READY gates. Does not claim tests or CI were rerun.
- `CHANGELOG-REMEDIATION.md` — this file; records scope and rationale.
- `EVIDENCE-INDEX.md` — indexes audit, model, run, export, Git and environment evidence with provenance and verification status.

### Checks performed

- Confirmed `HEAD` and `origin/main` both equal `e4ccc20206ff9b6c18ce6a4e9054eb86db45e34c`; `stash@{0}` remains present. No fetch, stash mutation, checkout, reset, stage, commit, push, or history rewrite was performed.
- Read the current report, slide source, README and demo-note diffs; indexed their current hashes.
- Extracted text from all 13 pages of the existing PDF. Page 1 says `Serve: v1.4`; page 10 says `v1.4 (đang serve)`. Thus it conflicts with current Markdown.
- Inspected PPTX package structure: 13 slide XML files, slide bodies are images with no text shapes. Existing PPTX hash remains the one recorded by the audit.
- No Marp, LibreOffice/soffice, or PDF text-rendering CLI was available on PATH to rebuild the slide exports from the Markdown during this pass. Existing PDF content could still be inspected with the installed PyMuPDF library.
- Did not run tests, CI, Docker, Playwright, live service checks, redirect probes, or 37-case experiments. No result was fabricated or updated.

### Scope and impact

Only the four remediation-management Markdown files listed above were created/rewritten in this pass. No report, slide source, export, code, dataset, model artifact, locked result, or baseline was changed by this pass. The four pre-existing modified documentation files remain modified and unstaged.

## 2026-12-21 — Owner selects v1.16 as the project primary version

Recorded the owner's decision (EV-42) to use v1.16 as the primary version across the project. Updated the README, dashboard, final-report opening, slide opening, model card, demo guidance and readiness/tracker framing. Preserved v1.4 run attribution and historical results. This choice does not change measurements or close remaining limitations; `NOT_READY` remains because official exports are stale and review/correction gates remain open.

## 2026-12-21 — Regenerated primary-version presentation exports

Rendered the current 20-slide source with Marp CLI 4.5.1 to the official-name PDF and PPTX. Verified 20 pages/slides, checked PDF text bounds (zero blocks outside page), visually reviewed the 20-page contact sheet, and recorded source/output hashes in EV-43. The v1.4 evidence and model artifacts were not changed. Full submission readiness remains NOT_READY while content and other project gates remain open.
