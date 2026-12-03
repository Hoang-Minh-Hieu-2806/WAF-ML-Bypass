# Audit follow-up patch2 — 04/12/2026

Batch vá cuối trước khi nộp. Commit được phép: `865d3dc`; **KHÔNG push**.
Tag local: `t03-submission-20261204`.

## Việc 1 — Khôi phục raw evidence parsing-discrepancy-extended

- **Trạng thái:** raw còn nguyên trên máy, **không phải re-run**.
- Nguồn: `results/raw/experiments/20261203T145149Z-6ac63846/` và
  `results/raw/experiments/20261203T145217Z-ec6ceb45/`. Đã **copy (không move)**
  20 file/run sang `results/raw/parsing-discrepancy-extended/<run-id>/`; thư mục
  gốc trong `results/raw/experiments/` vẫn tồn tại.
- Hash cũ = hash mới, không đổi số liệu:
  - RUN-A2 `20261203T145149Z-6ac63846` — `eebca45db99894d8c39aa28aaf049872c3a71d356c6217c9ef368eb1bfd284d4`
  - RUN-B2 `20261203T145217Z-ec6ceb45` — `060253007bd8bfc72ed3adba019eaac1daab157786f0f4c80497627af2ab4712`
- `.gitignore`: thêm `!results/raw/parsing-discrepancy-extended/` và
  `!results/raw/parsing-discrepancy-extended/**` (cùng cơ chế với wafamole).
- Verify: `git add -f` 41 file; `git grep --cached` thấy run ID trong
  `results/raw/parsing-discrepancy-extended/*/results.json` và hash trong
  `results/tables/parsing-discrepancy-extended-20261203.md` (dòng 29–30).
- Không sửa bảng parsing, không gộp case vào corpus 37-case đã khóa.

## Việc 2 — Sửa claim sai về `model.joblib`

Xác nhận: `git log --oneline -- waf-ml/artifacts/v1.7-pseudo-family-oof/model.joblib`
cho thấy file đã được commit ở `7a89729`. Claim “bị `*.joblib` ignore” là sai.
Grep tìm thấy **2 chỗ**, đã sửa cả hai.

**Trước — `report/audit-followup-20261203.md`:**
> `tools/wafa-mole/` là clone upstream; `model.joblib` trong artifact OOF bị rule `*.joblib` ignore như các artifact khác, `metrics.json` nằm trong worktree để review hash.

**Sau:**
> `tools/wafa-mole/` là clone upstream; `model.joblib` của artifact OOF đã được commit thật ở `7a89729` cùng `metrics.json`, không bị rule `*.joblib` chặn như dự kiến ban đầu — giữ nguyên vì có lợi cho verify hash, không xóa.

**Trước — `results/tables/v1.4-oof-group-disjoint-20261203.md`:**
> `model.joblib` bị `*.joblib` trong `.gitignore` chặn như mọi artifact khác; `metrics.json` và thư mục artifact tồn tại trong worktree để review diff. Không force-add/commit trong audit này.

**Sau:**
> `model.joblib` của artifact này đã được commit thật ở `7a89729` cùng `metrics.json` (xem `git log --oneline -- waf-ml/artifacts/v1.7-pseudo-family-oof/model.joblib`), không bị `*.joblib` chặn như dự kiến ban đầu. Giữ nguyên để tiện verify hash.

Grep lại `bị rule.*joblib.*ignore|Không force-add` trên `*.md`: sạch.

## Việc 3 — Fresh-clone smoke test (2026-12-04)

**Kết quả: FAIL ở bước build.** Theo yêu cầu đã dừng, không sửa code/dataset để làm pass.

- Clone: `C:\Users\HOANGM~1\AppData\Local\Temp\opencode\t03-fresh-865d3dc`,
  checkout `865d3dc`, worktree sạch; đã xóa sau test.
- Lần 1: `docker compose up` fail vì fresh clone thiếu `.env` (gitignored).
  Theo `docs/quickstart-lab.md:8-14`, copy `.env` local vào clone (không commit,
  không log giá trị) rồi thử lại.
- Lần 2: `docker compose up -d --build --wait` fail:
  `target waf-ml: failed to solve: ... "/dataset/raw/httpparamsdataset": not found`.
  HttpParams là raw input gitignored nên Dockerfile `COPY dataset/raw/httpparamsdataset`
  không build được từ clean clone.
- Không có `/health` hay benign/SQLi response từ clone. Không tự copy raw dataset vào clone.
- Working copy lab đã khôi phục: 4 service healthy, `/health` = `lr-tfidf-3cls-1.4`, CRS PL1.
- Ghi đầy đủ tại `report/audit-followup-20261203.md` mục `## 5`.
- Đây là rủi ro tái lập do raw source không track, không phải lỗi serve. Cần chủ đồ án
  quyết định có đính kèm raw source hay không.

## Việc 4 — Tag release

- Tag annotated local: **`t03-submission-20261204`**
- Tại commit: `865d3dc8fd0898d74fe32099d72414893677c115`
- Message: `T03 final submission — audit complete, parsing raw evidence restored`
- **KHÔNG push tag** (đúng yêu cầu chờ chủ đồ án review/push).

## Việc 5 — Proofread (chính tả ONLY)

Đã sửa 1 lỗi rõ ràng:

| File | Trước | Sau |
|---|---|---|
| `report/final-report-t03.md` §5, cột “Điểm mạnh” | `Chặn ch crisp các family trong rule set` | `Chặn chắc các family trong rule set` |

Không đụng số liệu/hash/run ID/kết luận kỹ thuật. `report/slides-t03.md` không có lỗi chính tả rõ.

**Câu nghi gợ kỹ thuật — KHÔNG tự sửa, để chủ đồ án review:**
- `report/slides-t03.md:15`: `Số liệu: v1.1 serve (G3 ký) · v1.4 candidate · corpus 37-case hash-khóa`
  — mâu thuẫn với slide §10 và quyết định promote 01/12 (`v1.4` đã serve). Đây là
  câu trạng thái kỹ thuật, không phải lỗi chính tả, nên giữ nguyên để review.

## `git diff --stat` thật của toàn bộ batch

Gốc so sánh: `c2ef567`. Bao gồm commit `865d3dc` và các sửa docs chưa commit
(smoke result, proofread, file patch2 này).

```text
 .gitignore                                         |    3 +
 report/audit-followup-20261203-patch2.md           |  143 +
 report/audit-followup-20261203.md                  |   25 +-
 report/final-report-t03.md                         |    2 +-
 .../20261203T145149Z-6ac63846/metadata.json        |   95 +
 .../pending_browser_verification.json              |    1 +
 .../20261203T145149Z-6ac63846/pl1-app.json         |  200 ++
 .../20261203T145149Z-6ac63846/pl1-audit.json       |  551 ++++
 .../pl1-effective-config.txt                       | 1028 +++++++
 .../20261203T145149Z-6ac63846/pl1-ml.json          |  143 +
 .../20261203T145149Z-6ac63846/pl1-responses.json   | 1037 +++++++
 .../20261203T145149Z-6ac63846/pl2-app.json         |  200 ++
 .../20261203T145149Z-6ac63846/pl2-audit.json       |  633 ++++
 .../pl2-effective-config.txt                       | 1028 +++++++
 .../20261203T145149Z-6ac63846/pl2-ml.json          |  143 +
 .../20261203T145149Z-6ac63846/pl2-responses.json   | 1041 +++++++
 .../20261203T145149Z-6ac63846/pl3-app.json         |  179 ++
 .../20261203T145149Z-6ac63846/pl3-audit.json       |  819 ++++
 .../pl3-effective-config.txt                       | 1028 +++++++
 .../20261203T145149Z-6ac63846/pl3-ml.json          |  143 +
 .../20261203T145149Z-6ac63846/pl3-responses.json   | 1034 +++++++
 .../20261203T145149Z-6ac63846/results.csv          |   19 +
 .../20261203T145149Z-6ac63846/results.json         | 3108 ++++++++++++++++++++
 .../20261203T145149Z-6ac63846/summary.json         | 1141 +++++++
 .../20261203T145217Z-ec6ceb45/metadata.json        |   95 +
 .../pending_browser_verification.json              |    1 +
 .../20261203T145217Z-ec6ceb45/pl1-app.json         |  142 +
 .../20261203T145217Z-ec6ceb45/pl1-audit.json       |  555 ++++
 .../pl1-effective-config.txt                       | 1028 +++++++
 .../20261203T145217Z-ec6ceb45/pl1-ml.json          |   25 +
 .../20261203T145217Z-ec6ceb45/pl1-responses.json   |  814 +++++
 .../20261203T145217Z-ec6ceb45/pl2-app.json         |  142 +
 .../20261203T145217Z-ec6ceb45/pl2-audit.json       |  637 ++++
 .../pl2-effective-config.txt                       | 1028 +++++++
 .../20261203T145217Z-ec6ceb45/pl2-ml.json          |   25 +
 .../20261203T145217Z-ec6ceb45/pl2-responses.json   |  818 +++++
 .../20261203T145217Z-ec6ceb45/pl3-app.json         |  121 +
 .../20261203T145217Z-ec6ceb45/pl3-audit.json       |  819 ++++
 .../pl3-effective-config.txt                       | 1028 +++++++
 .../20261203T145217Z-ec6ceb45/pl3-ml.json          |    1 +
 .../20261203T145217Z-ec6ceb45/pl3-responses.json   |  727 ++++
 .../20261203T145217Z-ec6ceb45/results.csv          |   19 +
 .../20261203T145217Z-ec6ceb45/results.json         | 2355 +++++++++++++++
 .../20261203T145217Z-ec6ceb45/summary.json         | 1141 +++++++
 results/tables/v1.4-oof-group-disjoint-20261203.md |    6 +-
 45 files changed, 25261 insertions(+), 10 deletions(-)
```

## Commit/push

- Đã `git commit` việc 1+2 tại `865d3dc`. Không push.
- Tag local đã tạo. Không push tag.
- Các sửa docs sau smoke (mục §5, proofread) và file patch2 này **để uncommitted**
  cho chủ đồ án review diff trước khi tự push.
