# Audit follow-up T03 — 03/12/2026

Audit lại từ đầu rồi xử lý 4 gap. Tại thời điểm audit gốc: HEAD `8af05bf`,
không commit/push. Batch patch2 sau đó commit local `865d3dc` (xem
`report/audit-followup-20261203-patch2.md`). Lab cuối audit:
`/health` = `lr-tfidf-3cls-1.4`, CRS `BLOCKING_PARANOIA=1`.

## 1. Tóm tắt 4 việc

| Việc | Trạng thái | Evidence path | Đổi khuyến nghị so với `t03-final-synthesis-20261115.md`? |
|---|---|---|---|
| 0. Tự audit | Xong | `report/implementation-status-20261203.md` (file mới, format bảng cũ); waf-crs 9 tests OK, web-app 12 OK, waf-ml train 9 OK trong container, corpus 37 OK; `test_app.py` ML NOT RUN do thiếu `httpx2` | Không |
| 1. WAF-A-MoLE | Xong, **kết quả âm** | `results/tables/wafamole-corroboration-20261203.md`; raw `results/raw/wafamole/<run>/plN/results.json`; PL1 `3bde8da8…`, PL2 `03fd3bd5…`, PL3 `20ba85a3…`; 0 allowed / 0 true bypass | Không. Chỉ corroboration; không thêm payload vào corpus khóa; đề xuất G4 nếu chạy seed khác |
| 2. OOF/group v1.4 | Xong, bằng chứng **bổ sung** | `results/tables/v1.4-oof-group-disjoint-20261203.md`; artifact `waf-ml/artifacts/v1.7-pseudo-family-oof/` (model `892aede1…`, metrics `eee86878…`); OOF macro-F1 0.9975, external 0.9960 | Không đổi promote. Pseudo-family ≠ family metadata thật; A1–A5 dạng ký tên vẫn NOT EVALUATED |
| 3. Parsing-discrepancy mở rộng | Xong, **kết quả âm có root-cause** | `results/tables/parsing-discrepancy-extended-20261203.md`; RUN-A2 `20261203T145149Z-6ac63846` sha `eebca45d…`, RUN-B2 `20261203T145217Z-ec6ceb45` sha `06025300…`; 18 rows/run, 0 true bypass | Không. Bonus “parser mismatch dương” chưa đạt; phụ lục giải thích tại sao âm |
| 4. README/version | Xong | `README.md` (checklist tick, dòng trạng thái 03/12, tool/ref WAF-A-MoLE); `docs/architecture.md`, `docs/quickstart-lab.md` v1.4; hai bảng cũ chỉ chú thích thời điểm; `report/final-report-t03.md` §§1/10/11, `report/slides-t03.md/.pptx/.pdf`, `report/slides-outline-t03.md` đã sync promotion 01/12 + OOF 03/12 | Không |

Mọi run ID/SHA-256 nằm trong bảng tương ứng; không có số liệu nào được sửa cho đẹp.

## 2. File mới/sửa — `git diff --stat` thật

Batch đầu đã commit/push ở `7a89729`. Sau audit sync lần này (chưa commit):

```text
 report/final-report-t03.md                     | 31 +++++++++++++++++--------
 report/implementation-status-20261203.md       | 10 ++++-----
 report/midterm-giao-an.md                      |  2 +-
 report/slides-outline-t03.md                   |  6 ++---
 report/slides-t03.md                           | 13 ++++++-----
 report/slides-t03.pdf                          | Bin 123396 -> 125060 bytes
 report/slides-t03.pptx                         | Bin 2412252 -> 2498430 bytes
 results/tables/t03-final-synthesis-20261115.md |  2 +-
 8 files changed, 38 insertions(+), 26 deletions(-)
```

`git status --short` hiện tại:

```text
 M report/final-report-t03.md
 M report/implementation-status-20261203.md
 M report/midterm-giao-an.md
 M report/slides-outline-t03.md
 M report/slides-t03.md
 M report/slides-t03.pdf
 M report/slides-t03.pptx
 M results/tables/t03-final-synthesis-20261115.md
```

`git diff --check` sạch. Batch này chưa commit/push. `tools/wafa-mole/`
là clone upstream; `model.joblib` của artifact OOF đã được commit thật ở `7a89729`
cùng `metrics.json`, không bị rule `*.joblib` chặn như dự kiến ban đầu — giữ nguyên
vì có lợi cho verify hash, không xóa.

## 3. Giới hạn/rủi ro còn lại

- **A1–A5 family-disjoint thật vẫn NOT EVALUATED.** OOF pseudo-family cao
  (0.9975) nhưng group được suy từ template văn bản, không phải family id của
  tác giả dataset. Không được ghi thành PASS trong hồ sơ đã ký.
- **WAF-A-MoLE âm là âm thật với budget hạn hẹp**: 30 rounds × 10 mutants, 1 seed
  `admin' OR 1=1#`, mỗi PL. Không phải exhaustive search; không ngoại suy sang
  WAF thương mại (ngoài scope T03). Lần thử JSON header cho HTTP 400 đã giữ lại
  trong phụ lục thay vì xóa.
- **Bonus parser mismatch chưa có case dương.** Phụ lục 6 case chỉ chứng minh
  CRS chặn ở tầng transport/normalization (`920420`, `942100`) hoặc app không có
  effect; kết quả âm được phân tích root-cause, không tự nâng thành thành công.
- **22/37 lab case vẫn trùng train** và Mendeley XSS vẫn safety-neutralized.
  OOF pseudo-family không xóa hai giới hạn này.
- **ML `test_app.py` NOT RUN** vì image thiếu `httpx2`; đây dependency test,
  không phải lỗi ứng dụng. Không cài vào image trong audit này.
- **Không đổi default config:** `docker-compose.yml` vẫn `v1.4` + PL1. Nếu muốn
  promote artifact OOF hoặc đổi PL, cần quyết định riêng của chủ đồ án.

## 4. Kiểm tra không phá locked evidence

| Đối tượng | Giá trị sau audit | Kết luận |
|---|---|---|
| `/health` | `lr-tfidf-3cls-1.4` | đúng serve hiện tại |
| CRS `BLOCKING_PARANOIA` | `1` | đã khôi phục sau runner để PL3 |
| `waf-ml/artifacts/v1.4/model.joblib` | `ba2b8d8ff1008db4e394c769a8710c10c131ca1027266a38517248fb7da2c54c` | khớp bảng gốc |
| locked RUN-A | `72d43c4dbab93f0018123d0d5bb2fc7fe39204f52cce2bf2b550b82e36ddbaa5` | khớp `v1.4-promotion-20261201.md` |
| locked RUN-B | `936b863ae133b38f8fae9c0d51e4f746eb9baf2584d092f069d4771c658620d6` | khớp `v1.4-promotion-20261201.md` |
| `dataset/bypass/*/cases.json` | không có diff | corpus 37-case không đổi |
| `git log -1` | `8af05bf` | không commit/push trong audit gốc |

## 5. Fresh-clone smoke test (2026-12-04)

**Kết quả: FAIL ở bước build** — theo yêu cầu dừng lại, không sửa code/dataset để “cho qua”.

- Clone: `C:\Users\HOANGM~1\AppData\Local\Temp\opencode\t03-fresh-865d3dc`, checkout `865d3dc`, worktree sạch. Đã xóa thư mục clone sau khi test.
- Lần 1: `docker compose up` fail vì fresh clone không có `.env` (file được gitignore). Theo `docs/quickstart-lab.md:8-14`, copy `.env` local vào clone (không commit, không log giá trị) rồi thử lại.
- Lần 2: `docker compose up -d --build --wait` fail: `target waf-ml: failed to solve: failed to compute cache key ... "/dataset/raw/httpparamsdataset": not found`. Dataset HttpParams là raw input bị gitignore; Dockerfile `COPY dataset/raw/httpparamsdataset` không build được từ clean clone.
- Vì build fail, không có kết quả `/health` hay benign/SQLi từ clone. Không tự copy raw dataset vào clone để làm pass.
- Working copy lab đã khôi phục: 4 service healthy, `/health` = `lr-tfidf-3cls-1.4`, CRS PL1.
- Kết luận: đây là rủi ro tái lập của repo (thiếu raw source không track), không phải lỗi serve. Cần chủ đồ án quyết định có đính kèm raw source hay không; không tự ý thêm vào repo.
