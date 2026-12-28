# T03 Submission Readiness

**Updated:** 2026-12-28
**Export base revision:** `2d51c4cd6e5381dc032b8333b604823b610b0417`; the slide source was subsequently revised (v1.16-era source hash in EV-09, exports rendered in EV-43). Current v1.21 source/export hashes are recorded in EV-57; the official-name PDF/PPTX were re-rendered from the v1.21 source on 2026-12-28 (21 pages/slides, EV-57) and await owner content approval.
**Audit evidence baseline:** `AUDIT-FULL-20261220.md` (test and runtime observations refer to the commits/environments stated there, not automatically to the current worktree).

## Verdict

# `NOT_READY`

## Owner override update — 2026-12-27

**Owner decision:** v1.21 is the project's primary/serving version by explicit owner override (`results/v121/PROMOTION-20261227.md`), replacing v1.19 as serving. v1.21's frozen 480-case mixed SQLi+XSS evaluation passed gates 1–4 and 6 but **failed Gate 5** (15 invalid/incomplete rows, 28 violation counts, caused by runtime timeouts and log corruption — not model-verdict failures), so v1.21 was **not gate-promoted** (`results/v121/compare_v121.out`, `results/v121/AUDIT-v121.md`). Serving config (`ML_MODEL_DIR=/app/artifacts/v1.21`), CI contract tests and demo model default were updated; `/health` reports `lr-tfidf-3cls-1.21`. v1.19 remains the last gate-passing version and historical evidence; statements below describing v1.19 as serving/primary are superseded by this override. Disclosed caveats: Gate 5 failure; v1.21 OOF macro-F1 0.9274 vs v1.19 0.9607; no end-to-end bypass/FP improvement on the 480-case corpus; existing v1.19 caveats remain. Verdict remains `NOT_READY`.

## Owner promotion update — 2026-12-25 (historical)

**Owner decision:** v1.19 is promoted to serving/primary version after the frozen v1.19b 320-case mixed SQLi+XSS held-out evaluation passed all five preregistered gates against v1.16 (`results/v119b/AUDIT-v119b.md`): Hybrid true bypass PL1/2/3 `[0,0,0] → [0,0,0]`; Hybrid benign-blocked `[8,55,114] → [7,54,114]`; locked-37 unchanged `[0,0,0]` bypass / `[0,1,10]` benign-blocked; 0 invalid/incomplete/pending; hashes/artifacts reproducible. `ML_MODEL_DIR` default is `/app/artifacts/v1.19`; `/health` reports `lr-tfidf-3cls-1.19`.

**Caveats still open:** standalone ML-probe SQLi regression in direct runs (`ML-blocked 79→49/80`, `ML true bypass 1→12`), the prior v1.17 JSON-escape augmentation interpretation requiring reviewer acceptance, and earlier documentation/export checks (`NOT_READY` verdict remains; official PDF/PPTX/slides were not re-rendered for v1.19 in this change).

## Final review decision gate — 2026-12-21

**Gate status: OWNER OVERRODE TO v1.21 PRIMARY/SERVING (2026-12-27; Gate 5 fail disclosed); v1.19 WAS THE LAST GATE-PASSING PROMOTION (EV-51); v1.16 SELECTION (EV-42) IS HISTORICAL; TECHNICAL/DOCUMENTATION CLOSURE AND FINAL SUBMISSION REVIEW PENDING.** This supersedes the prior v1.19 and v1.16 serving framing and does not waive disclosed limitations or close remaining submission blockers.

**Owner decisions:** Option A (2026-12-20; EV-24) required a separate v1.16 evaluation; on 2026-12-21 the owner selected v1.16 as primary for the whole project (EV-42); on 2026-12-25 the owner promoted v1.19 to primary/serving (EV-51); on 2026-12-27 the owner overrode to v1.21 as primary/serving with its Gate 5 failure disclosed (EV-54/EV-55). These are management decisions, not experimental evidence.

| Decision A item | Status | Evidence / note |
|---|---|---|
| Option A selected by owner | **Recorded** | Management record in this file (EV-24); not experimental evidence |
| v1.4 results are historical evidence | **Verified** | Locked 2026-11-14 RUN-A/B JSON (EV-02/EV-03); v1.4 must not be replaced by unconfirmed data |
| v1.16 37-case evaluation is a required closure condition | **Runs recorded; v1.16 result draft prepared** | Separate direct + ML-probe RUN-A and hybrid RUN-B exist (EV-30/31), each 111 rows; report §13 and slides 11–13 show path-specific counts and limitations under EV-40 |
| Decision A evaluation/version selection | **Recorded** | The v1.16 37-case runs are present and were selected primary on 21/12/2026 (EV-30/31/42); v1.19 was promoted on 25/12/2026 (EV-51); on 27/12/2026 the owner overrode to v1.21 with its Gate 5 failure disclosed (EV-54/EV-55); v1.19 remains last gate-passing and v1.16/v1.4 remain historical; interpretation limits and final document review remain open |
| Markdown owner approval | **Pending** | Owner has not approved the Markdown; no document is marked APPROVED |
| Official-name PDF/PPTX export | **Refreshed 28/12/2026 from v1.21 source; owner acceptance pending** | 21-page PDF and 21-slide PPTX re-rendered 28/12/2026 from v1.21 slide source (EV-57): 0 out-of-page text blocks, 21 image-based slides (2560×1440 PNG each), all pages/slides visually reviewed; owner content/export approval remains open |
| Verdict | **NOT_READY** | Unchanged |

Option B (submit with v1.16 not evaluated on the 37-case corpus) was **not selected**.

**Headline history (2026-12-24, EV-50):** the owner chose the extended 204-case corpus (r2+r3, plus EV-44 for CRS direct) as the headline result, after the raw recount in EV-49 was available. That choice was made after seeing results and must be disclosed as such. The 2026-12-25 v1.19 promotion adds the frozen v1.19b 320-case mixed SQLi+XSS held-out result (EV-51); the 2026-12-27 v1.21 owner override (Gate 5 failure disclosed; EV-54/EV-55) is current, while v1.19 remains last gate-passing. The v1.16/v1.4 and extended-corpus observations remain historical/separate. Overlap limits (EV-49) and the browser `not_executed` limits (EV-47) apply wherever those numbers are cited. The verdict remains `NOT_READY`.

The old exports contained superseded v1.4 serving wording (EV-12/13). They were re-rendered on 2026-12-21 from the then-current v1.16-era source (EV-43) and then superseded by the v1.19 and v1.21 syncs. On 2026-12-28 the official-name PDF/PPTX were re-rendered from the current v1.21 slide source SHA-256 `aa73573468cdd1cf571ca53c15824715638297bcf7610f63480a6d92bf85356b` (EV-57): PDF is 21 pages, PPTX is 21 image-based slides, 0 out-of-page PDF text blocks, all pages/slides visually reviewed. Tests, CI, live service state, Playwright, and redirect runtime have not been revalidated on a final submission commit. The 2026-12-27 worktree checks are recorded in EV-56; checks on the 2026-12-28 worktree are recorded in the final doc-sync evidence/commit.

The prior candidate pair remains indexed in EV-41 as historical; the 21/12/2026 official-name export pair remains indexed in EV-43 as historical. The official-name PDF/PPTX currently on disk were re-rendered on 2026-12-28 from the v1.21 slide source SHA-256 ``aa73573468cdd1cf571ca53c15824715638297bcf7610f63480a6d92bf85356b``: PDF SHA-256 ``e4d58bde93c70a0ef8a43d33cbd4214b4601ecb99a07c1d87deb5d04539fcdf9`` (21 pages); PPTX SHA-256 ``5031752f76bfa4186561f96d92c5d8f4369f1425e65308091fd26378459e2668`` (21 slides, 21 PNG images 2560×1440, no text shapes). PyMuPDF found 0 text blocks outside the PDF page bounds and all pages/slides were visually reviewed (EV-57). This records layout and export integrity for the v1.21 export, not owner approval of every report conclusion or a live runtime check.

## Documentation review — 2026-12-21

**Review status: v1.21 owner-override sync applied; v1.19/v1.16-era review retained as history; OWNER APPROVAL PENDING.** The nine documents named by EV-40 were originally reconciled against the recorded v1.16 runs, synced to v1.19, and are now synced to v1.21 where applicable (EV-54–EV-57), with official v1.21 exports refreshed 28/12/2026 (EV-57). Additional context includes `demo-console/static/app.js`, `waf-ml/MODEL_CARD.md` and `AUDIT-FULL-20261220.md`; this is not a full review of every repository file. Source hashes and evidence are indexed in EV-08–EV-13 (historical where superseded), EV-27–EV-41 (v1.16-era), EV-51–EV-53 (v1.19), and EV-54–EV-57 (v1.21). No document is marked owner APPROVED. v1.21 is the current primary/serving version by owner override with Gate 5 failure disclosed; v1.19 is last gate-passing; v1.16/v1.4 observations are historical and retain their path, denominator and limitations.

### Project inventory

| File | Nội dung | Model version | Evidence source | Trạng thái |
|---|---|---|---|---|
| `README.md` | Giới thiệu, vận hành, tiến độ | v1.21 owner override (Gate 5 fail disclosed); v1.19 last gate-passing; v1.16/v1.4 lịch sử | EV-54/55/56, EV-51/52/53, EV-30/31/36/40 | Synced to v1.21; chờ chủ đồ án duyệt |
| `report/DEMO.md` | Kịch bản CLI/Presenter | `/health` kiểm tra lúc demo; v1.21 live theo owner override, v1.19/v1.16/v1.4 lịch sử | EV-11 (historical), EV-51/52/53, EV-54/55/56 | Draft; `/score` illustrative, LIVE mới **CHƯA KIỂM CHỨNG** |
| `demo-console/static/app.js` | Speaker notes trong Presenter | LIVE v1.21 phải kiểm phản hồi; v1.19/v1.16/v1.4 Replay lịch sử | Demo console record 19/12, EV-27, EV-51/52, EV-54/55 | Wording/syntax checked; browser **CHƯA KIỂM CHỨNG** |
| `demo-console/README.md` | Kịch bản và record LIVE 19/12 | v1.21 current owner override; v1.19/v1.16/v1.4 historical | EV-30/31/36/40 (historical), EV-51/52/53, EV-54/55/56, manual record 19/12 | Wording updated; LIVE mới **CHƯA KIỂM CHỨNG** |
| `report/final-report-t03.md` | Báo cáo gốc và §13 v1.16 lịch sử | v1.21 update banner; v1.19 historical; v1.1 baseline; v1.4 RUN-A/B; v1.16 run riêng lịch sử | EV-30/31/33/36/39/40, EV-51/53, EV-54/55/56 | Draft; số liệu mới có giới hạn, owner approval pending |
| `report/slides-t03.md` | Nguồn Marp 21 slide | v1.21 update block; v1.19/v1.4/v1.16 historical ở slide 6–17 | EV-30/31/33/36/39/40/41, EV-51/53, EV-54/55/56/57 | Draft; source updated to v1.21; official exports refreshed 28/12/2026 (EV-57); owner content review pending |
| `waf-ml/MODEL_CARD.md` | Phiên bản, dữ liệu, giới hạn model | v1.21 served by owner override; v1.19 last gate-passing; v1.16–v1.18/v1.4 lịch sử | Artifact metrics, EV-51/53, EV-54/55/56 | Nguồn hiện có; `/health` v1.21 đã kiểm 27/12 |
| `AUDIT-FULL-20261220.md` | Audit tại baseline được ghi trong file | v1.4 evidence; v1.16 cấu hình audit | Audit record, run/artifact hashes | Lịch sử; không coi là test hiện tại |
| `EVIDENCE-INDEX.md` | Nguồn, hash và mức xác minh | v1.21 owner override/sync + v1.19/v1.16/v1.4 historical | EV-01–EV-57 | Draft; chờ duyệt |
| `REMEDIATION-TRACKER.md` | Findings và điều kiện đóng | v1.21 current; tách v1.4/v1.16/v1.19 lịch sử | Audit, EV-24/EV-25, EV-54–EV-57 | Draft; findings còn mở |
| `SUBMISSION-READINESS.md` | Gate và verdict | v1.21 owner override; tách v1.4/v1.16/v1.19 lịch sử | Các nguồn trên | `NOT_READY`; chờ duyệt |
| `CHANGELOG-REMEDIATION.md` | Lịch sử sửa tài liệu và provenance | Tách các lượt 20/12, 21/12, 25/12, 27/12 và 28/12 | EV-30–EV-41, EV-51–EV-57 | Draft; không thay thế raw evidence |
| `report/slides-t03.pdf` | Bản xuất 21 trang trên đĩa | Nguồn v1.21 (EV-57); 0 out-of-page, đã visual review | EV-57, hash `e4d58bde…` | Refreshed 28/12/2026; chờ owner duyệt nội dung/export |
| `report/slides-t03.pptx` | Bản xuất 21 slide dạng ảnh trên đĩa | Nguồn v1.21 (EV-57); 21 ảnh 2560×1440, text không trích xuất được | EV-57, hash `5031752f…` | Refreshed 28/12/2026; chờ owner duyệt nội dung/export |
| `report/slides-t03-v116-candidate.pdf` / `.pptx` | Bản ứng viên 20 trang/slide | v1.16 results, tách v1.4 lịch sử | EV-41, source/export hashes | Prior candidate was reviewed, but source has since changed; not official |
| Final-report PDF | Chưa thấy bản xuất PDF của `report/final-report-t03.md` trong kiểm kê file | Chưa xác định | `rg --files -g '*.pdf' -g '*.pptx'` | Chưa tạo/kiểm; chỉ làm nếu gói nộp yêu cầu |

`report/slides-outline-t03.md` là outline draft ngày 15/11 (12 slide, mô tả v1.4 serve lúc đó), không phải nguồn slide hiện hành; chỉ dùng như tài liệu lịch sử.

### New v1.16 corpus run package — separate from locked history

> Historical record of the 20/12/2026 v1.16 review package; v1.19 promotion (EV-51/EV-52) and the current v1.21 owner override (EV-54–EV-56) are recorded above.

Two new runs were recorded on 2026-12-20 from base commit `e4ccc20206ff9b6c18ce6a4e9054eb86db45e34c`; locked v1.4 files were left intact. RUN-A direct path and standalone ML probe: `20261220T134434Z-d9079f65`. RUN-B hybrid path: `20261220T134740Z-6987cfa9`. Each has 111 rows, 37 unique cases × PL1/2/3, and uses the same four corpus file hashes recorded in its `metadata.json`. The runtime metadata reports model `lr-tfidf-3cls-1.16`, artifact hashes matching EV-04/EV-05, Windows 11 host, Python 3.13.2, Docker 29.8.2 and Compose 5.6.0. Summary SHA-256 values and paths are in EV-30/EV-31.

The frozen-corpus check compared all 111 embedded requests and case expectations across both locked v1.4 runs and both v1.16 runs: keys and values matched with zero differences (EV-35). This verifies the recorded inputs and expectations, while runtime behavior remains version-specific.

An independent recount of the packaged v1.16 rows matched the six path/PL summary partitions for totals, blocks, true bypasses and pass-without-effect counts; the RUN-A standalone ML counts also matched (EV-36). Populated ML model-version fields have no conflicting version. Owner selected v1.16 as the project primary (EV-42); path-specific corpus observations and limitations remain recorded.

The raw experiment directories are ignored by Git. A 44-file package of both runs and their browser evidence now resides in `evidence/v1.16-37case-20261220/` with `MANIFEST.sha256`. At copying time 44/44 files matched the originals; the two packaged browser JSON records now use screenshot filenames relative to their own directories and preserve the original paths in `source_screenshot_path`. The manifest was updated for those two records; 42/44 files still match the originals byte-for-byte, including both screenshots and all experiment files (EV-34). The directory is currently untracked and is not an approved submission artifact.

The runner’s aggregate recorded direct-path outcomes (malicious blocked /22; benign blocked /15; `pass_without_effect` counts) are PL1 18/0/3, PL2 18/1/3, PL3 22/10/0. Hybrid recorded PL1 21/0/1, PL2 21/1/1, PL3 22/10/0. Independent ML probe malicious blocked is 21/22 with 0/15 benign blocked at each PL. These are raw run observations presented as the historical v1.16 result under EV-42 (superseded by v1.19 promotion, EV-51), with validity limits stated in the report and slides. Hybrid ML fields cover only 19/18/5 routed requests by PL and must not be conflated with the full-corpus probe. For `hpp-mal-004`, RUN-A CRS records one true-bypass case at PL1/2 while its ML probe blocks; RUN-B hybrid blocks at all PLs. At PL3, CRS direct and hybrid each block **10/15 benign**. For `xss-de-mal-001` on CRS-only PL1/PL2, HTTP 200 records WAF pass-through, the run records no app effect, and the browser oracle recorded `not_executed`. Browser coverage is limited to those two checks and does not settle other `pass_without_effect` rows.

### Content already consistent

- Version scope: README TL;DR, report intro/§10/§12/§13, slides 1/5/10–16 and DEMO §1 identify locked v1.4 and separate v1.16/v1.19 observations as historical, and the v1.21 480-case evaluation as the current owner-overridden serving version with Gate 5 failure disclosed (EV-54/EV-55).
- `results/tables/v1.16-balanced-20261213.md` states the 37-case corpus was not re-run against v1.16 as of 13/12/2026 (EV-06); the separate 20/12 runs are indexed in EV-30/31.
- The historical v1.4 22/37 exact-overlap limitation, v1.16 recipe reconstruction and artifact-level limit (EV-39), A1–A5 family-disjoint NOT EVALUATED, arithmetic blind-spot wording, `:8080` default versus historical `:8083` override, and the historical-tag caveat are stated in the reviewed passages.
- The four management documents agree on `NOT_READY`, official v1.21 exports refreshed 28/12/2026 with owner review pending (EV-57), and the v1.21 owner override with Gate 5 failure disclosed (EV-54/EV-55; v1.19 promotion EV-51 and v1.16 selection EV-42 are historical); technical closure and document/owner review remain open.

### Remaining review points

| Document | Location | Issue |
|---|---|---|
| `README.md` | Status/Quick Start/roadmap/checklist | Corrected completion badge, current v1.21 owner override (Gate 5 fail disclosed) vs historical v1.19/v1.16/v1.4, and corpus count; owner review pending. |
| `report/final-report-t03.md` | §5/§12 | 10,211 rows are the 01/12 promotion holdout; 10,209 rows are the 04/12 v1.11 comparison holdout. Both now carry dated source scope; owner review pending. |
| `report/slides-t03.md` | slides 6/9 | Table states v1.1 control score 0.276; bullet separately states v1.4 locked score 0.250. Slide 9 discloses the remaining PL2 hybrid bypass; prior candidate render reviewed; source changed after that render. |
| `report/final-report-t03.md` | §4/§7 | Corrected double-encoding counts to 3/5 allowed at PL1–2 and 5/5 blocked at PL3 (EV-29). PL2 hybrid recommendation now states its 1/22 residual miss; owner review pending. |
| `report/DEMO.md` | Git step | “Clean after commit” is a future expectation, not current Git state; update only after a final commit exists. |
| Presenter speaker notes | Steps 2/4/6 | Static claims were narrowed to per-case LIVE checks and historical Replay scope; browser review pending (EV-27). |
| `demo-console/README.md` | Demo step 4 and 19/12 observation | Scopes v1.16 block to one recorded LIVE case and directs current checks; Replay labeled v1.4. |
| Four main source documents | Decision A / EV-40 wording | Separate v1.16 and v1.19 historical results from the v1.21 owner-override serving result and its disclosed Gate 5 failure; owner approval remains pending. |

### Needs owner approval (not self-approved)

- All nine Markdown documents in EV-40: `README.md`, `demo-console/README.md`, `report/DEMO.md`, `report/final-report-t03.md`, `report/slides-t03.md`, `REMEDIATION-TRACKER.md`, `SUBMISSION-READINESS.md`, `CHANGELOG-REMEDIATION.md`, `EVIDENCE-INDEX.md`.
- Review of the source corrections and the dated holdout denominators above.
- Any decision to fix or accept open findings M-02, L-01..L-06 and evidence gaps E-01/E-02.

### Historical Decision A dependencies (v1.16 review; superseded by v1.19 promotion and v1.21 owner override)

- Review path-specific v1.16 behavior statements and their bypass/FP/effect limits before final submission.
- Closure of M-01 and the condition "v1.16 37-case evaluation exists and has been reviewed".
- Any final-submission verdict change beyond `NOT_READY`; this requires owner review/adoption of the recorded v1.21 owner-override evidence (including disclosed Gate 5 failure), v1.19/v1.16 historical evidence, and approval of the Markdown/export package.

## Evidence status

| Class | Item | Status |
|---|---|---|
| Historical evidence | v1.4 locked 37-case RUN-A/RUN-B (2026-11-14) | **Preserved**; must not be replaced by unconfirmed data |
| v1.16 historical evidence | v1.16 37-case evaluation | **Runs/recount recorded (EV-30/31/36); path-specific counts and caveats preserved; EV-42 selection superseded by v1.19 promotion (EV-51) and v1.21 owner override (EV-55)** |
| v1.19 historical evidence | v1.19b 320-case mixed held-out evaluation | **5/5 preregistered gates passed (EV-51); last gate-passing promotion; superseded as serving by v1.21 owner override (EV-54/EV-55)** |
| v1.21 current evidence | v1.21 480-case mixed held-out evaluation + owner override | **Gates 1–4 and 6 PASS; Gate 5 FAIL (15 invalid/incomplete rows; 28 violations; disclosed, no rerun); owner override serving; `/health` verified v1.21 (EV-54/EV-55)** |
| Documentation review | Nine EV-40 Markdown documents plus supporting context | **Draft synced to v1.21 owner override; owner approval pending** |
| PDF/PPTX export | `report/slides-t03.pdf`, `report/slides-t03.pptx` | **21-page/slide files re-rendered 28/12/2026 from v1.21 source, 0 out-of-page, visually reviewed (EV-57); owner content/export acceptance pending** |

Owner options (recorded for provenance):

- **A — include actual v1.16 evaluation evidence (SELECTED 2026-12-20; historical):** separate run artifacts exist (EV-30/31); EV-40 permits preparing a v1.16 result draft with path-specific results and `pass_without_effect` limits. Historical v1.4 results remain intact. v1.19 promotion (25/12/2026, EV-51) and the current v1.21 owner override (27/12/2026, EV-54/EV-55) supersede the v1.16 primary selection; final submission still awaits owner approval.
- **B — submit with v1.16 not evaluated on the 37-case corpus (NOT SELECTED):** retain the v1.4 result scope and disclose that conclusions do not establish v1.16 corpus behavior.

Owner confirmed Option A on 2026-12-20. Neither option by itself changes the submission verdict.

## Readiness matrix

| Area | Status | Evidence currently available | Remaining work / closure condition |
|---|---|---|---|
| Final report Markdown | **v1.21 owner-override sync applied; owner approval pending** | v1.21 banner with Gate 5 failure disclosed; v1.19/v1.16/v1.4 results remain historical and separate; §13 preserves v1.16 path-specific counts, denominators, PL3 10/15 benign FP and limitations. Current hash is in EV-56. | Owner reviews current claims, limitations and full source before final adoption. |
| Slide-source Markdown | **v1.21 owner-override sync applied; owner review pending** | 21-slide source has the v1.21 update at the top, keeps v1.19/v1.16/v1.4 historical tables/results, and retains limitations and outcome interpretation. Current hash is in EV-57; official PDF/PPTX refreshed 28/12/2026 (EV-57). | Obtain owner approval of content/exports before official submission. |
| README and demo notes | **Partially verified** | Current wording distinguishes v1.21 owner-override status, Gate 5 failure and historical results; hashes are indexed in `EVIDENCE-INDEX.md`. `report/DEMO.md` labels three exact `/score` vectors as illustrative; no matching preserved capture or all-commands 15/12 log was found (EV-11). | Check actual `/score` values and model health during the live demo; do not treat illustrative probabilities as measured evidence. |
| PDF export | **Refreshed 21-page v1.21 export; owner review pending** | PDF SHA-256 ``e4d58bde93c70a0ef8a43d33cbd4214b4601ecb99a07c1d87deb5d04539fcdf9``; 21 pages, 0 out-of-page text blocks, visually reviewed (EV-57). | Final owner review of slide/report content/export remains pending. |
| PPTX export | **Refreshed 21-slide v1.21 export; owner review pending** | PPTX SHA-256 ``5031752f76bfa4186561f96d92c5d8f4369f1425e65308091fd26378459e2668``; 21 image-based slides (2560×1440 PNG each, 0 text shapes), visually reviewed (EV-57). | Final owner review of slide/report content/export remains pending. |
| Model/version statements | **Partially verified** | `MODEL_CARD.md`, Compose default, README, SETUP, architecture and current Markdown source describe v1.21 serving by owner override 27/12/2026 with Gate 5 failure disclosed; `/health` verified `lr-tfidf-3cls-1.21` (EV-55). v1.19/v1.16/v1.4 evidence is labeled historical. | Verify actual model version from the lab at presentation time. Do not infer live state from Compose defaults or historical owner notes. |
| 37-case evaluation | **v1.16 historical evidence; superseded by v1.19 promotion and v1.21 owner override** | Locked runs remain v1.4. v1.16 direct/probe and hybrid runs each contain 111 rows across 37 cases × 3 PL (EV-30/31); counts and `pass_without_effect` rows were recounted/dispositioned (EV-33/36). | Retain as historical v1.16 evidence; do not present as current v1.21 results. |
| Dataset independence | **Historical limitation verified; v1.16 recipe reconstructed** | Audit and v1.5.1 table report 22/37 exact historical v1.4 lab-data overlaps. The v1.16 data-only reconstruction matches artifact row counts and has 0 normalized lab-key matches (EV-39); the artifact has no original fit-sample manifest. | Keep 22/37 scoped to v1.4. Report the reconstructed 0 normalized matches with its artifact-level limit; exact original artifact-fit overlap remains **CHƯA KIỂM CHỨNG**. |
| Test suites | **Partially verified on 2026-12-27 worktree** | This sync ran `python -m pytest -q demo-console` (69 passed), `node --check demo-console/static/app.js`, and `docker compose -f docker-compose.yml -f docker-compose.demo.yml config --quiet`. Audit records older counts: demo-console 68; scripts 35; web-app 12 + 5 subtests; waf-crs 9 + 13 subtests; waf-ml 25 pass / 2 fail without backend `127.0.0.1:5001`. | Run full suites on the final candidate commit in the intended environments; capture exact commands, output and commit. |
| CI | **Not verified for current submission commit** | Audit records success for `a31f2f4` and PR SHA `a4f5a9f`; tag target `06ca419` was not checked; current branch is `feat/v117-heldout`. | Confirm workflow runs for the exact final commit and, if relevant, tag SHA. Save run URL/SHA/status. |
| Runtime dependency | **Partially verified for current runtime** | `waf-ml` container healthy and `/health` reported `lr-tfidf-3cls-1.21` after the 27/12 switch (EV-55); audit previously saw host sklearn 1.9.1 against repository pin 1.7.1 and four load warnings. | Capture actual Python/sklearn versions in the container and verify artifact compatibility in the environment used for final demo. |
| Browser / Playwright | **Not verified** | Prior UI freeze records screenshots and browser checks; no new confirmation for the current docs/worktree was made. | Run browser checks on the final candidate if browser behavior is part of the submission claim; keep prior results labeled with their original commit. |
| Redirect behavior | **Not verified end-to-end** | Audit has direct handler evidence for arbitrary loopback ports; no runtime probe. | Either perform a controlled loopback-only runtime probe or retain the limitation and risk in the submission. |
| Historical tag | **Verified discrepancy; history preserved** | Tag `t03-submission-20261204` points to commit `06ca419` dated 14/12/2026 and message says v1.16 served. | Explain as historical. Do not rewrite or move the tag. Owner decides whether a new release tag is needed. |

## Model interpretation required in the submission

## Source consistency review table

| File | Issue checked | Adjustment / evidence | Status |
|---|---|---|---|
| `README.md` | Premature project-completion claim and checked final-export box | Reworded to current submission gate; export item pending | Source corrected; export open |
| `report/DEMO.md` | Heading implied served model created reported 37-case result | Heading/presenter wording now separates live version from v1.4 evidence | Source corrected; live check pending |
| `report/final-report-t03.md` | Historical v1.4 result versus later v1.16/v1.19/v1.21 evaluations; ambiguous “corpus only test” wording | Opening/§12 separate versions; §13 presents v1.16 results as historical with validity limits; v1.21 update banner with Gate 5 failure disclosed (EV-54/EV-56); v1.19 update retained as historical; §2 scopes historical 22/37 overlap | Source reconciled; owner review pending |
| `report/slides-t03.md` | Historical recommendation could appear to apply to v1.16; new results absent | Dated v1.4 slides 5–10; v1.16 results at slides 11–13 as historical; v1.19 and v1.21 update blocks added (EV-51/EV-54/EV-56) | Source reconciled; owner review pending |
| `AUDIT-FULL-20261220.md` | Historical audit tests/runtime and findings | Preserved as dated evidence; no result reused as current check | Verified as historical record |
| `REMEDIATION-TRACKER.md` | Finding status/closure | M-01/M-02 and L findings remain open with closure conditions | Updated; no closure |
| `results/tables/v1.16-37case-review-20261220.md` | Provisional, path-separated review copy of v1.16 corpus run summaries | EV-30–EV-36 | Review copy with case-level dispositions; v1.16 result draft cites it, owner adoption pending |
| `SUBMISSION-READINESS.md` | Verdict and owner A/B decision | NOT_READY; v1.21 owner override recorded with Gate 5 failure disclosed (EV-54/EV-55; v1.19/v1.16 historical), owner approval pending | Updated; v1.21 sync applied; owner approval pending |
| `CHANGELOG-REMEDIATION.md` | Reasons and scope of document changes | Records current wording changes | Updated |
| `EVIDENCE-INDEX.md` | Source hashes and evidence limits | Recomputed hashes for changed Markdown; prior run/test evidence labeled by version | Updated |

Numeric spot-check: the v1.16 source table records 2,208 balanced family rows (736 per class, 63 families), external macro-F1 0.9989 versus v1.4 0.9959, and says no v1.16 37-case rerun as of that 2026-12-13 table. New 2026-12-20 v1.16 runs are separately indexed in EV-30/31. The v1.4 candidate table identifies locked RUN-A/B IDs and 111 rows each. These checks support the specific version statements above; they are not a full recalculation of every report table.

Additional v1.4 source-table check (EV-29): double encoding CRS-only allowed 3/5 malicious at PL1–2 and blocked 5/5 at PL3; the prior report prose's “2–4/5” and “4/4” were incorrect. The report and slide now also disclose that the recommended PL2 hybrid setting still misses `hpp-mal-004` (21/22 malicious blocked, 1/15 benign blocked). This is historical v1.4 evidence, not a v1.16 result.

Direct corpus-denominator check on locked v1.4 RUN-A PL1 confirms 37 cases (22 malicious, 15 benign), grouped as 11/8/9/9 total and 8/5/5/4 malicious for case-comment/double-encoding/HPP/parsing-discrepancy. The 36-cell bypass-rate matrix matches the synthesis/report/slide tables (EV-21). The 18 blocked/benign-FP aggregate cells also match the synthesis table (EV-22). Malicious app-effect totals are CRS-only/hybrid 1/22, 1/22, 0/22 and ML-only 1/22 at each PL; ML-only nested app evidence agrees with its recorded effect field (EV-23). Other report metrics have not been fully recalculated.

Reference check: 23 repository path tokens in the final report matched an existing path; no missing target was found among the code-formatted paths matched in the four main source documents. Local Markdown links checked earlier also resolved. This does not establish that the cited files support every numeric claim.

Mechanism wording check: final-result sections now identify the `1+1` case as an arithmetic rule blind spot and state that WAFFLED-style parser mismatch was not reproduced by that case. The general parser diagram in README describes the study scope. This check covers terminology, not every experimental claim.

- **v1.4:** model associated with the locked 37-case RUN-A/RUN-B evidence and the report's corresponding bypass-rate conclusions.
- **v1.16:** later owner-overridden lab serving configuration recorded from 13/12/2026; separate corpus runs were recorded on 20/12/2026 (EV-30/31). Selected primary on 21/12/2026 (EV-42), superseded by v1.19 promotion on 25/12/2026 (EV-51) and the v1.21 owner override on 27/12/2026 (EV-55); retains historical v1.16 observations, not an approved final conclusion.
- **v1.19:** promoted 25/12/2026 after passing 5/5 preregistered gates on the 320-case mixed corpus (EV-51); remains the last gate-passing version and historical evidence after the v1.21 owner override (EV-54/EV-55).
- **v1.21:** current serving version by explicit owner override on 27/12/2026; its frozen 480-case mixed evaluation passed gates 1–4 and 6 but failed Gate 5 (15 invalid/incomplete rows, 28 violations, disclosed; no rerun) (EV-54/EV-55).
- Do not transfer v1.4, v1.16 or v1.19 results to v1.21. Keep each version's runs, standalone ML probe and hybrid results distinct, and retain the historical 22/37 overlap limitation for v1.4.
- When discussing generalization, state that the v1.16 recipe reconstruction has 0 normalized lab-key matches but that exact original artifact-fit overlap is **CHƯA KIỂM CHỨNG** without its sample manifest; v1.21's 480-case corpus has 0 overlap with earlier corpora and reconstructed fits (`results/v121/AUDIT-v121.md`).

## Required limits to retain until new evidence exists

1. Local `waf-ml` audit previously lacked backend `127.0.0.1:5001`; two tests failed in that environment.
2. Prior host sklearn was 1.9.1 while the repository pin/artifact training environment was 1.7.1.
3. No new Playwright confirmation is recorded for the current submission state.
4. No redirect runtime probe is recorded.
5. Tag name date differs from target commit date; preserve the tag and explain it.
6. Historical v1.4 lab data have 22/37 exact input overlaps; the v1.16 recipe reconstruction has 0 normalized lab-key matches, while original artifact-fit exact overlap is not directly established (EV-39).
7. v1.16 37-case runs are recorded (EV-30/31) as historical, and `pass_without_effect` rows are dispositioned in EV-33; the v1.16 primary-version selection (EV-42) is superseded by v1.19 promotion (EV-51) and the v1.21 owner override (EV-55); the evidence limitations remain. Browser oracle for the v1.16 locked run covers only `xss-de-mal-001` at CRS PL1/2 (EV-32).
8. v1.21 is serving by owner override, not gate promotion; its frozen 480-case evaluation failed Gate 5 with 15 invalid/incomplete rows (28 violations) across six `new_*` runs. The failure and no-rerun status must be disclosed; v1.19 remains the last gate-passing version (EV-51, EV-54, EV-55).
9. Official-name PDF/PPTX were re-rendered on 2026-12-28 from the v1.21 source and visually reviewed (EV-57); the 21/12/2026 v1.16-era export is historical (EV-43), as are prior candidate exports (EV-41).

## Conditions to change verdict

### Export workflow for candidate after Markdown review

1. Freeze the reviewed Markdown candidate and record the exact worktree revision plus SHA-256 of `report/final-report-t03.md` and `report/slides-t03.md` (current v1.21 hashes in EV-57). Record the v1.21 run IDs/config/hashes (EV-54/EV-55), the v1.19 release evidence (EV-51/EV-52) and historical v1.16/v1.4 runs separately. Do not call the uncommitted candidate an owner-approved source.
2. Record the renderer name/version and environment. Export PDF/PPTX candidate files only after Markdown review, then compute SHA-256. The earlier PATH check found no Marp, LibreOffice/soffice or Pandoc; this session used Marp CLI 4.5.1 via npx.
3. Extract readable text where available and inspect every rendered page/slide visually for fonts, clipping, layout, images and tables. PPTX image slides require visual review even if text extraction returns nothing.
4. Compare every report/slide number and version label with the cited run or table; specifically check v1.4/v1.16/v1.19 historical results versus the v1.21 owner-override serving result and its disclosed Gate 5 failure, PL3 benign FP, overlap and browser limits. Record reviewer, date, source/export hashes and corrections. Owner approval is required before any export is called official; the current on-disk exports were refreshed from v1.21 source on 28/12/2026 (EV-57) and await that approval.

The PDF/PPTX on disk were regenerated on 2026-12-28 from the current v1.21 source (EV-57) and visually reviewed; final owner review of all submission claims remains open.

Change from `NOT_READY` only after the v1.21 owner-override evidence (including the disclosed Gate 5 failure), the v1.19 gate-passing release evidence and historical v1.16/v1.4 observations are accepted, the owner approves the Markdown, exports agree with the current v1.21 source and have been visually checked (EV-57), and every reported number points to evidence. Test/CI/browser/runtime claims must be tied to the exact final commit. Any unresolved caveat remains visible in the report and presentation.

See [REMEDIATION-TRACKER.md](REMEDIATION-TRACKER.md) for finding-level closure conditions and [EVIDENCE-INDEX.md](EVIDENCE-INDEX.md) for sources, hashes and provenance.
