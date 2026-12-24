# T03 Remediation Tracker

**Updated:** 2026-12-21  
**Repository state inspected:** `main` / `origin/main` at `e4ccc20206ff9b6c18ce6a4e9054eb86db45e34c`; worktree has pre-existing edits (see below).  
**Audit evidence baseline:** `AUDIT-FULL-20261220.md`, whose code/test observations were recorded against `a31f2f4` unless the audit says otherwise.

**Active decision gate (updated 2026-12-25):** Owner promoted **v1.19** to primary/serving on 2026-12-25 after the frozen v1.19b 320-case mixed SQLi+XSS held-out (160 malicious/160 benign) passed all five preregistered gates vs v1.16 (`results/v119b/AUDIT-v119b.md`). Prior 2026-12-21 selection of v1.16 (EV-42) and all v1.16/v1.4 run evidence remain historical. Disclosed caveats remain: standalone ML-probe SQLi regression (`79→49/80` blocked, `1→12` bypass) and prior v1.17 augmentation interpretation; document approval, final exports and verdict `NOT_READY` remain open.

**Targeted review follow-up:** Demo `/score` probabilities are now labeled illustrative (EV-11); the two portable browser JSON records resolve their screenshot filenames beside the records while retaining original paths (EV-34). The `not_executed` oracle outcome is limited to `xss-de-mal-001` at CRS PL1/PL2 (EV-32). These documentation and portability fixes do not close M-01, L-05, owner approval, or export gates.

## Status vocabulary

- **Verified:** the specific statement has direct evidence at the stated source/commit. This does not mean the finding is remediated.
- **Partially verified:** evidence supports part of the statement, but a required check or closure condition is missing.
- **Not verified:** no adequate evidence for the current state.
- **Blocked:** the required verification cannot currently be performed with available tools/evidence.
- **Not applicable:** no remediation action applies; the item is informational or a disclosed limitation accepted as a project constraint.

Finding status describes evidence and closure readiness. **No technical finding is closed by this tracker.** The document edits already present in the worktree are not experimental evidence.

## Findings

| ID | Finding | Priority | Evidence | Status | Affected documents | Remaining work / closure condition |
|---|---|---:|---|---|---|---|
| M-01 | Locked 37-case RUN-A/RUN-B evidence is for v1.4; the separate v1.16 evaluation required by Decision A is now the owner-selected primary version (EV-42); technical and documentation closure remains open. | P0 | EV-02/03 locked v1.4 runs; EV-30/31 v1.16 RUN-A/B, each 111 rows over 37 cases × PL1–3; EV-33 dispositions `pass_without_effect`; EV-35 confirms identical embedded inputs; EV-36 recounts aggregates; EV-42 records owner selection of v1.16 as project primary. | **Partially verified — open.** The separate runs and review copy are recorded; report §13 and slides 11–13 now contain path-specific v1.16 observations with PL3 10/15 benign FP and limitations. The owner version decision is recorded; remaining finding dispositions and full document/export approval are still open. | `report/final-report-t03.md`, `report/slides-t03.md`, `README.md`, `report/DEMO.md`, `demo-console/README.md`, PDF/PPTX, this tracker. | Owner reviews full run evidence, wording, denominators and limitations, then approves or requests corrections to Markdown. Keep v1.4 history distinct and record the decision. |
| M-02 | Existing PDF/PPTX exports contradict the updated source and current serving description. | P0 | PDF page 1 says `Serve: v1.4`; page 10 says `v1.4 (đang serve)`. All 13 old PPTX images were inspected at full resolution (EV-13); several slides carry superseded wording. Current owner-selected v1.16 Markdown source has 20 numbered slides. Old PDF SHA-256 `28e3937c73b2377aa2d4bb19958a35b2db0de51f77b9dfc35fc796f91f2bbf06`; old PPTX SHA-256 `783081158ea80636fa0dc192bd4b708a2274731bb215f21c6ecd035830f14218`. | **Prior exports stale; refreshed official-name exports now match current source (EV-43); final content review remains open.** The separate 20-slide PDF/PPTX candidate pair was rendered and visually inspected (EV-41). | `report/slides-t03.md`, old exports, `report/final-report-t03.md`, README and demo notes. | Current export hashes and page/slide checks are in EV-43. |
| L-01 | Invalid `Content-Length` caused `/api/explain` to return HTTP 500 in the prior TestClient check. | P2 | Exact reproduction is recorded in audit section D-01; normal request returned 200 in that audit. | **Not verified** on current `e4ccc20`; prior audit evidence is tied to its recorded baseline. No code fix is part of the current edits. | `demo-console/server.py`, `demo-console/test_server.py`, readiness record. | Decide whether to fix; if fixed, add regression test and verify both TestClient and runtime behavior. Otherwise retain as an open known issue. |
| L-02 | Redirect handler accepted arbitrary loopback ports in direct handler checks; runtime end-to-end behavior was not tested. | P2 | Audit D-02 records acceptance of `127.0.0.1:9999` and `localhost:22`, and rejection of an external hostname. | **Partially verified** — unit-level evidence only; runtime behavior remains unverified. | `demo-console/server.py`, `demo-console/test_server.py`, readiness record. | Threat-model the allowed upstream ports; test controlled loopback redirects through runtime, or document accepted risk. Do not close based only on direct handler calls. |
| L-03 | Audit host scikit-learn was 1.9.1 while repository/artifact pin was 1.7.1; model loading emitted version warnings. | P2 | Audit records four `InconsistentVersionWarning` messages and repository requirement pin. | **Not verified** on current host/session; this is a prior-environment observation. | `waf-ml/requirements.txt`, model card, runtime/evaluation metadata, readiness record. | Capture runtime and artifact versions on the target environment and run under the supported pinned environment; retain the historical caveat until then. |
| L-04 | Two local `waf-ml` tests failed when backend `127.0.0.1:5001` was unavailable. | P2 | Audit records 25 passed / 2 failed locally and CI setup for the service. | **Not verified** on current worktree/commit; no new test run was performed in this remediation pass. | `waf-ml/test_app.py`, `.github/workflows/ci.yml`, readiness record. | Verify the backend-dependent tests locally with the service and verify CI on the final submission commit. Record exact SHA and run URL/output. |
| L-05 | Historical v1.4 lab-data audit records 22/37 exact input overlaps, limiting independent generalization claims for that evaluation; v1.16 overlap needs separate scope. | P1 | EV-07 historical audit; EV-39 data-only reconstruction of current v1.16 recipe matches artifact row counts and has 0 normalized lab-key matches, but no original sample manifest binds it to the artifact. | **Historical limitation verified; current v1.16 recipe reconstructed; original artifact-fit overlap not directly proven.** | Final report, slide source/exports, model card, readiness record. | Keep 22/37 tied to v1.4. For v1.16, report the reconstructed 0 normalized lab-key matches with its artifact-level limit; do not claim independent generalization from the curated corpus alone. |
| L-06 | Historical tag `t03-submission-20261204` points to a 14 December commit whose tag message says v1.16 served. | P2 | `git cat-file -p` shows target `06ca419b270c455c1e071b69c1aa8d6e3b84ac8a`; commit timestamp is 2026-12-14 14:40 +0700; tag name contains 20261204. | **Verified historical discrepancy; not remediated by design.** | Tag metadata (read-only), `README.md`, `report/DEMO.md`, readiness record. | Keep tag/history unchanged. If a new release marker is needed, owner must choose and create a separate correctly named tag through the normal release process. Explain the old tag as historical. |

## Evidence gaps tracked separately from audit finding IDs

| ID | Gap | Status | Evidence / closure condition |
|---|---|---|---|
| E-01 | GitHub Actions result for tag target `06ca419` was not established in the audit. | **Not verified** | Need a workflow run attached to the exact SHA, or keep this status in final materials. The recorded successes for `a31f2f4` and PR `a4f5a9f` do not establish this tag's CI result. |
| E-02 | Exported PPTX uses slide images without text shapes, so text extraction cannot validate its wording. | **Refreshed exports visually checked** (EV-43); PPTX slide text remains image-based. | Rebuild from reviewed source and render all slides; inspect each page/slide visually (or OCR plus visual review) and record reviewer, date, hashes and source commit. |

## Informational audit entries (not remediation findings)

Audit I-01 (merge `00c29b3` has the same tree as its first parent) and I-02 (the checked remote branches have no commits outside `origin/main`) are informational Git observations. They are **Not applicable** to submission remediation and are not reused as IDs for the evidence gaps above.

## Worktree provenance

### Conditional presentation preparation (2026-12-21)

The nine documents named by EV-40 are being reconciled against EV-30–EV-39. The v1.16 table is in report §13 and slides 11–13 as the current v1.16 result section; the 10/15 PL3 benign false positives, artifact-sample overlap gap and limited browser oracle remain visible. This is a documentation change and owner version decision, not a rerun or blanket approval of every conclusion. Candidate export and visual review are recorded in EV-41 and `SUBMISSION-READINESS.md`; owner approval remains pending.

### Historical follow-up review gate (2026-12-20; superseded by EV-43 export)

M-02 remains open: the prior scan found a README completion claim and ambiguous DEMO heading; later Markdown edits corrected those sentences. Export rebuild remains BLOCKED pending owner approval of Markdown, adoption of the separate Decision A run findings, and an export tool. Marp/LibreOffice/Pandoc were unavailable on checked PATH. The v1.16 runs are recorded, but their owner review condition is not yet closed (`SUBMISSION-READINESS.md`). No finding has been closed.

The README status sentence, DEMO heading/presenter line, and slide date, denominator wording and PL2 recommendation scope were subsequently corrected in their Markdown sources. M-02 remains open because the exports still carry old content. No experimental finding is closed by these edits.

Source review found that numbered slide 14 lacked its own Marp page separator. The separator was added to `report/slides-t03.md`; M-02 remains open until approved source is exported and both artifacts are reviewed.

Report §2 wording was clarified so “corpus file not directly used in training” does not obscure the documented historical v1.4 22/37 input overlap. Later review scoped that figure to v1.4 and reconstructed the current v1.16 fit recipe (EV-39). L-05 remains open because the original artifact has no sample manifest that directly proves its exact fit inputs.

The ML conclusion in report §5/§11 and slides 6/12 was narrowed to the v1.4 corpus counts from `results/tables/t03-final-synthesis-20261115.md`. The previous broad out-of-distribution/hybrid claim exceeded that evidence because hybrid PL1–2 also missed `hpp-mal-004`. M-01 remains open for v1.16.

Presentation source port wording now distinguishes the Compose default direct-app `:8080` from a recorded historical `:8083` override. This resolves that source-level ambiguity, but runtime and export verification remain open.

Report §8 and slide 8 no longer equate the arithmetic rule blind spot with WAFFLED-style parser mismatch. The single-parameter control supports the narrower mechanism; source wording was corrected without changing G3 results or the locked corpus.

At the start of this remediation pass, `README.md`, `report/DEMO.md`, `report/final-report-t03.md`, and `report/slides-t03.md` were already modified; `REMEDIATION-TRACKER.md` and `SUBMISSION-READINESS.md` already existed as untracked drafts. These edits were preserved and reviewed. `stash@{0}` remains untouched. No model, dataset, baseline, test output, locked result, tag, or Git history was changed.
