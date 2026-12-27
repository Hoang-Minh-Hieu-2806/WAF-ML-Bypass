# T03 v1.16 — final presentation readiness review (historical)

> **Cập nhật 27/12/2026:** chủ đồ án **owner override v1.21** làm phiên bản chính/đang serve sau eval 480 case mixed SQLi+XSS đạt 5/6 gate preregistered; **Gate 5 FAIL** do 15 row invalid/incomplete (timeout/log hỏng, không phải lỗi hành vi model) nên v1.21 không được promote theo gate (`results/v121/PROMOTION-20261227.md`, `results/v121/AUDIT-v121.md`). **v1.19** vẫn là phiên bản gate-passing gần nhất (25/12/2026, 5/5 gate trên 320 case). Báo cáo này là bản review lịch sử cho v1.16; không sửa lại các số liệu/caveat lịch sử. Hồ sơ vẫn `NOT_READY`.

> **Cập nhật 25/12/2026 (lịch sử):** chủ đồ án đã promote **v1.19** làm phiên bản chính/đang serve sau audit v1.19b 320 case mixed SQLi+XSS đạt 5/5 gate preregistered vs v1.16 (`results/v119b/AUDIT-v119b.md`). Banner này được giữ lại làm mốc lịch sử; báo cáo v1.16 bên dưới không được sửa số liệu/caveat lịch sử.

**Review date:** 2026-12-21. **Submission verdict: `NOT_READY`.** The Markdown and 20-slide PDF/PPTX candidates are prepared for project-owner review under the conditional presentation instruction (EV-40). That instruction is not project-owner or lecturer approval. This report records evidence and open decisions; it does not grant approval.

## Git and package state

- Branch `main`; `HEAD=origin/main=e4ccc20206ff9b6c18ce6a4e9054eb86db45e34c` at inspection. All current work is uncommitted. `stash@{0}` remains intact. No commit or push was made in this preparation pass.
- Modified tracked files: `README.md`, `demo-console/README.md`, `demo-console/static/app.js`, `report/DEMO.md`, `report/final-report-t03.md`, `report/slides-t03.md`. Untracked work includes the four management Markdown documents, this report, the v1.16 review copy, the portable evidence package, and the two candidate slide exports. The existing named PDF/PPTX exports are unchanged and stale.
- The portable evidence manifest verifies **44/44** files. The model artifact SHA-256 remains `c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7`; its metrics SHA-256 remains `faec902a2b0f70f80418cfea71167c9aa6a85e11aa6bb8194520b1ef9c9665f2`. Locked v1.4 evidence was preserved. `git diff --check` passed; line-ending conversion warnings are informational.

## Markdown submitted for owner review

All nine documents named by EV-40 need explicit project-owner approval: `README.md`, `demo-console/README.md`, `report/DEMO.md`, `report/final-report-t03.md`, `report/slides-t03.md`, `REMEDIATION-TRACKER.md`, `SUBMISSION-READINESS.md`, `CHANGELOG-REMEDIATION.md`, and `EVIDENCE-INDEX.md`. The source report §13 and slides 11–16 carry the new v1.16 observations and their limits. `demo-console/static/app.js` contains related presenter wording and also needs owner review as part of the demo package. This readiness report is an aid to that review, not an approved finding.

## Recorded v1.16 37-case outcomes

RUN-A measured CRS direct and a separate full-corpus ML probe; RUN-B measured the hybrid path. Each run has 111 rows: 37 cases × PL1–3, with **22 malicious and 15 benign per PL**. The counts below were independently recounted from the packaged rows (EV-30/31/36). They describe this fixed lab corpus, not production behavior.

| Path | PL | Malicious blocked | True bypass | Pass without effect | Benign blocked (false positive) |
|---|---:|---:|---:|---:|---:|
| CRS direct | 1 | 18/22 | 1 | 3 | 0/15 |
| CRS direct | 2 | 18/22 | 1 | 3 | 1/15 |
| CRS direct | 3 | 22/22 | 0 | 0 | **10/15** |
| Independent ML probe | 1 | 21/22 | 0 | — | 0/15 |
| Independent ML probe | 2 | 21/22 | 0 | — | 0/15 |
| Independent ML probe | 3 | 21/22 | 0 | — | 0/15 |
| Hybrid | 1 | 21/22 | 0 | 1 | 0/15 |
| Hybrid | 2 | 21/22 | 0 | 1 | 1/15 |
| Hybrid | 3 | 22/22 | 0 | 0 | **10/15** |

`hpp-mal-004` is the **same one case** recorded as a CRS direct true bypass at both PL1 and PL2. The independent ML probe and hybrid block it on their corresponding rows. The ML probe denominator is the full 37-case corpus at each PL; the hybrid's ML fields cover only the **19/18/5 requests routed to ML** at PL1/2/3. Those fields must not be described as a second full-corpus probe (EV-36).

## What the outcome labels prove

- **WAF-blocked** means the evaluated route returned HTTP 403. It records an effective block on that path; it is different from merely detecting or scoring a request.
- **`true_bypass`** means the request passed the WAF and a malicious application effect was recorded. For CRS direct `hpp-mal-004` at PL1/2, HTTP 200, `semantic_effect=true`, and linked application evidence support that classification (EV-30/33).
- **`pass_without_effect`** means HTTP 200/WAF pass-through with no recorded application effect. It is neither WAF-blocked nor a true bypass. A pass alone does not show the attack succeeded (EV-33).
- **Application-effect evidence** is the recorded application response/state used to classify an effect. Browser execution is a separate oracle: its recorded `not_executed` result applies only to `xss-de-mal-001` on CRS direct PL1/2. It does not settle other pass-without-effect rows (EV-32/33).

## Partially resolved limitations and validity bounds

1. A reconstruction of the current v1.16 fit recipe found **zero normalized lab-key matches** and matched artifact row counts. **Exact training-data overlap remains unverified because the original fit-sample manifest is not linked to the evaluated model artifact.** The historical v1.4 finding of 22/37 exact overlaps applies to v1.4 only (EV-07/39).
2. Browser oracle coverage is limited to the **two recorded `xss-de-mal-001` CRS direct PL1/2 cases**. No broader browser-execution or nonexecution conclusion follows (EV-32/33).
3. The benign set has 15 cases per PL. At PL3, CRS direct and hybrid each block **10/15 benign** while blocking 22/22 malicious. This is the observed lab trade-off, not an estimated production false-positive rate. The corpus is small and curated.
4. A1–A5 true family-disjoint evaluation remains **NOT EVALUATED**. Previous tests, CI, live model health, browser UI checks, and redirect runtime observations are tied to their original environments, not verified for a final submission commit.

## Candidate export review

Marp CLI 4.5.1 rendered the current slide source SHA-256 `b55f48a281b4b9726a2ac171b9aba54c48d2d9512bb510c9b41d131e53908a4d` into `report/slides-t03-v116-candidate.pdf` (20 pages, SHA-256 `23351ae1e9fa463500f8d03c883b0f733c735e359573c9c14a26187b74d4e735`) and `report/slides-t03-v116-candidate.pptx` (20 image-based slides, SHA-256 `0d808773e015e0bf83f3ab270e028d7f9b0be09b80fdbe7de080b031347b1357`). All 20 PDF pages and all 20 PPTX slide images were visually inspected. An initial slide 7 clipping issue was corrected before the final candidate export; final PDF text bounds show no overflow. The old `report/slides-t03.pdf` and `.pptx` still carry superseded wording and are not the candidates (EV-12/13/41).

## Statements requiring explicit project-owner acceptance

1. Adopt or correct the v1.16 path-specific counts, denominators, `true_bypass` and `pass_without_effect` dispositions in report §13 and slides 11–14.
2. Accept the PL3 **10/15 benign false positives** alongside the 22/22 malicious blocks, and keep the claim limited to the lab corpus.
3. Accept the wording that exact v1.16 artifact fit-sample overlap is unverified and browser oracle coverage is limited to the recorded two cases.
4. Approve the historical v1.4 versus conditional v1.16 separation, the remaining test/CI/runtime caveats, and all nine Markdown documents above.
5. Approve or request edits to the 20-page/slide candidate exports before any file is designated an official submission artifact.

## Remaining blockers before final submission

- Project-owner acceptance of the v1.16 conclusions and explicit approval of the nine Markdown documents and candidate slides is not recorded. M-01 remains open.
- The official-name PDF/PPTX files are stale; M-02 remains open until the approved source is used for final official exports and the owner accepts them. The visual-review work for the separate candidates is complete.
- Open findings and evidence gaps in `REMEDIATION-TRACKER.md` still require owner disposition. Final-commit tests, CI, live model/version check, browser UI check, and any redirect runtime claim need evidence tied to the actual submission state if those claims are to be made.
- A final submission revision, artifact list, and decision record do not exist. This task expressly forbids committing or pushing; no Git publication is implied by the candidate package.

## Owner decision update — 2026-12-21

The project owner has now selected v1.16 as the primary version for the entire project (EV-42). This supersedes this report's earlier description of v1.16 as conditional-presentation-only. The path-specific counts and limitations above remain the recorded evidence; the decision changes project version framing, not the measurements. v1.4 remains historical evidence. `NOT_READY` remains because the official-name exports are stale, source corrections/rendering are outstanding, and the owner has not approved every document/conclusion in this package.
