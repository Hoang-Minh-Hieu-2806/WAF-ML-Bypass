# AUDIT-FULL-20261220 — Audit toàn repo WAF-ML-Bypass (T03) và demo-console

**Ngày kiểm:** 20/12/2026
**Baseline:** `origin/main` = `a31f2f4` (HEAD đang detached tại baseline)
**Phạm vi thay đổi:** chỉ tạo file này. Không sửa, xóa, format, commit code hoặc dữ liệu. `stash@{0}` (`waf-audit-20261220: pre-existing working tree changes (preserved)`) được giữ nguyên, không pop.

Quy ước: mỗi finding có lệnh/đường dẫn tái lập. Thiếu bằng chứng ghi `CHƯA KIỂM CHỨNG: thiếu <X>`.

---

## 0. Tóm tắt điều hành

| Mức độ | Số finding |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 2 |
| Low | 6 |
| Info | 2 |

**Verdict nộp:** CÓ ĐIỀU KIỆN. Code, test và CI của baseline đều xanh. Nhưng tài liệu nộp (report, slides, tag) đang mô tả model serve là v1.4, trong khi lab đang serve v1.16 từ 13/12/2026 theo owner override. Bộ 37 case khóa chưa được chạy lại trên v1.16. Phải sửa mô tả hoặc ghi rõ giới hạn trước khi nộp.

**Verdict demo:** ĐẠT với caveat. Console chạy được trên `127.0.0.1:8090`, 68 test demo pass, không có lỗi XSS nào được tìm thấy trong luồng đã kiểm. Có 2 lỗi Low ở xử lý input và redirect. Khi demo phải nói rõ model đang serve là v1.16 và kết quả 37 case là của v1.4.

---

## 1. Phạm vi, baseline và phương pháp

- Baseline: `origin/main` `a31f2f4`. Local `main` đang ở `cd443b2`, thiếu 8 commit so với `origin/main`.
- Phương pháp: đọc tài liệu/code, chạy test, đối chiếu hash, gọi API trên stack demo đang chạy ở loopback, so khớp số liệu giữa docs và file kết quả.
- Lab chỉ dùng `127.0.0.1`. Không in secret. Không chạy race condition, load test, không probe redirect sang port loopback khác qua runtime.
- Giới hạn: một số kiểm tra dùng `TestClient` hoặc gọi trực tiếp handler (không qua uvicorn). Ghi chú tại từng finding.

---

## 2. Lịch sử Git, branch và tag

| Mục | Kết quả | Lệnh tái lập |
|---|---|---|
| HEAD | `a31f2f4` (detached, = `origin/main`) | `git rev-parse HEAD origin/main` |
| Local `main` | `cd443b2` (2026-12-19), thiếu 8 commit so với `origin/main` | `git rev-list --left-right --count origin/main...main` → `8 0` |
| Tag `t03-submission-20261204` | object tag trỏ commit `06ca419` (commit ngày 14/12/2026 14:40 +0700, message `feat(ml): add button-driven /demo GUI`). Tagger date cũng là 14/12 | `git cat-file -p t03-submission-20261204` |
| Commit sau tag | 38 commit đến `origin/main` | `git rev-list --count t03-submission-20261204..origin/main` → `38` |
| Tổng commit `origin/main` | 149 | `git rev-list --count origin/main` |
| Remote branch | 9 branch đã kiểm (`feature/crs`, `feature/docker`, `feature/ml-enforcement-report-audit`, `feature/test-case`, `feat/demo-console`, `feat/demo-console-polish`, `feat/demo-ui-final`, `dev`, `audit/v1.8-review`) đều là ancestor của `origin/main`, không có commit riêng | `git rev-list --left-right --count origin/main...<branch>` → vế phải luôn `0` |
| Merge `00c29b3` | Tree bằng tree của first parent (không đổi nội dung) | `git show -s --format=%T 00c29b3 00c29b3^1` |
| Commit đo CRS tiếng Việt `80611ba` | Có trong `origin/main` (file `results/tables/crs-vietnamese-search-20261204.md` tồn tại) | `git cat-file -e origin/main:results/tables/crs-vietnamese-search-20261204.md` |
| Tracking `.env` | Không tracked, bị ignore bởi `.gitignore:40` | `git ls-files .env`; `git check-ignore -v .env` |
| Tác giả | 140 commit `minhiwu_286`, 5 commit `hu` (theo `git shortlog -sne --all`) | — |

**Finding L-06 (Low):** Tag tên `t03-submission-20261204` nhưng trỏ tới commit ngày 14/12, và message tag ghi `T03 final — v1.16 served`. Tên tag, ngày và nội dung báo cáo (v1.4) không khớp nhau. Không sửa tag. Ghi chú trong báo cáo.

**Chưa kiểm chứng:** CI của commit tag `06ca419` — `CHƯA KIỂM CHỨNG: thiếu lần chạy GitHub Actions cho 06ca419` (chỉ có `a31f2f4` và `a4f5a9f`).

---

## 3. Yêu cầu T03 và truy vết bằng chứng

| Yêu cầu | Bằng chứng | Trạng thái |
|---|---|---|
| Tái lập 4 nhóm kỹ thuật: HPP, double encoding, case variation + SQL comment, parsing discrepancy | `report/final-report-t03.md` §2; corpus 37 case (11/8/9/9) | Đạt (mục tả) |
| Corpus 37 case, 22 malicious + 15 benign | Đếm lại từ corpus (xem checkpoint) | Đạt |
| RUN-A và RUN-B mỗi run 111 hàng (37 × PL1–3) | `results/raw/locked/20261114T112812Z-1f47c60b-results.json`, `...T113212Z-ee819911-results.json` | Đạt |
| SHA-256 khớp | RUN-A `ca434bb30cc6e95b62a776ca9046a93d5c3fe31a7493dcc2684d7d612d6f416e`; RUN-B `a142fb3b90d6ef47c822ed295155bfd48e778a089acded0876fe5c92d429a561` | Đạt |
| Bốn khái niệm tách bạch: detected, blocked, true_bypass, pass_without_effect | `final-report-t03.md` §3; `demo-console/server.py` (classify) | Đạt |
| Bypass rate theo kỹ thuật × 3 cấu hình × PL | `results/tables/t03-final-synthesis-20261115.md` | Đạt về nguồn; **không tái tính lại toàn bộ bảng** — `CHƯA KIỂM CHỨNG: thiếu tái tính bảng tổng hợp` |
| Cơ chế gốc của bypass | `final-report-t03.md` §5, `hpp-mal-004` (CRS arithmetic-tautology blind spot) | Đạt theo bằng chứng control single-parameter được ghi trong checkpoint |
| Tính độc lập corpus/train (leakage) | Ghi nhận 22/37 input trùng exact với train lab (`v1.5.1-source-weighted-kaggle-20261114.md`) | Đã khai báo (L-05) |
| Model serve khớp kết luận báo cáo | Xem M-01, M-02 | **Không khớp** |

---

## 4. Số liệu và tính nhất quán

- Hash `waf-ml/artifacts/v1.16/model.joblib` = `c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7` (116,916 byte). `metrics.json` = `faec902a2b0f70f80418cfea71167c9aa6a85e11aa6bb8194520b1ef9c9665f2`.
- `metrics.json` v1.16: `promotion: candidate_only; no promote decision by agent`. Trained với sklearn 1.7.1.
- External payload-level (NOT group-disjoint, 10,205 dòng): macro-F1 v1.4 = 0.9959, v1.16 = 0.9989 (chênh +0.0030, dưới ngưỡng 0.01 như MODEL_CARD ghi).
- OOF family-disjoint v1.16: macro-F1 0.9254 (MODEL_CARD).
- Không có số liệu nào trong báo cáo bị sai so với file nguồn được kiểm. Vấn đề là **phạm vi áp dụng**: số liệu v1.4 được dùng để kết luận cho model đang serve.

---

## 5. Lab, Docker và model serve

- `docker compose -f docker-compose.yml -f docker-compose.demo.yml config --quiet` → pass.
- Ports đều bind `127.0.0.1`: `8080` (web-app mặc định), `8081` (CRS), `8082` (ML), `8084`/`8085` (CRS PL2/PL3 của demo). `8083` là override local của checkpoint, không phải mặc định repo.
- `docker-compose.yml`: `ML_MODEL_DIR: ${ML_MODEL_DIR:-/app/artifacts/v1.16}` → mặc định serve v1.16.
- `BLOCKING_PARANOIA` lấy từ `CRS_PL` hoặc `PARANOIA`, mặc định 1.
- Compose: 6 service healthy (theo checkpoint trước; `CHƯA KIỂM CHỨNG` trong lượt này vì không chạy lại `docker compose ps`).
- `.env.example` dùng `DB_PASS=changeme_strong_pass` (placeholder), không có secret thật được track.

**Finding L-03 (Low):** Môi trường host có sklearn 1.9.1, artifact train bằng 1.7.1. Mỗi lần load model in `InconsistentVersionWarning` (4 cảnh báo). Repo pin `scikit-learn==1.7.1` trong `waf-ml/requirements.txt`, nên đây là drift môi trường host. Tái lập: `python -c "import sklearn"` trong `waf-ml` rồi chạy `python -m pytest -q`.

---

## 6. Model ML và kết luận evaluation

**Finding M-01 (Medium): Kết quả khóa RUN-A/RUN-B đo v1.4, còn lab đang serve v1.16. Đây không phải cùng một model.**

Bằng chứng:
1. Chạy `joblib` trên hai artifact với cùng `ml_text` của `hpp-mal-004` (`'1+1 1'`):
   - v1.4: `sqli` = 0.1935 → dưới ngưỡng, `benign` = 0.7499 → cho qua (khớp RUN-A).
   - v1.16: `sqli` = 0.9476 → vượt ngưỡng, sẽ bị chặn.
2. Stack demo đang chạy trên `127.0.0.1:8090`, gọi `/api/journey` với `mode=hybrid`, `case_id=hpp-mal-004`: `verdict=blocked`, `detected=True`, `blocked=True`, `true_bypass=False`. Trong khi `mode=crs` vẫn cho `true_bypass=True`.
3. Vì vậy, kết luận "hpp-mal-004 là bypass duy nhất" trong báo cáo chỉ đúng với v1.4 (ML-only path của RUN-A). Với v1.16 đang serve, hybrid đã chặn case này.

Giới hạn: response live không in `model_version`. `CHƯA KIỂM CHỨNG: thiếu model_version của response /api/journey live` để chốt 100% hybrid dùng v1.16. Các dữ kiện khác đều đọc được từ artifact.

Hành động: chạy lại corpus 37 case trên v1.16 (xem mục 11), hoặc ghi rõ trong báo cáo rằng kết quả khóa là của v1.4.

**Finding M-02 (Medium): Tài liệu nộp không phản ánh serve v1.16.** Xem mục 8.

**Bằng chứng v1.16 đã có:** `waf-ml/MODEL_CARD.md` ghi rõ "lab serves `lr-tfidf-3cls-1.16` ... by owner override on 13/12/2026" và "candidate_only". Vấn đề là báo cáo chính và slides không đồng bộ với ghi chú này.

**Giới hạn đã khai báo:** external test là payload-level, không group-disjoint. OOF family-disjoint thật của v1.4 vẫn NOT EVALUATED (`final-report-t03.md` dòng 257).

---

## 7. CI và tests

| Bộ test | Kết quả lần này | Ghi chú |
|---|---|---|
| `demo-console` | 68 passed | Khớp con số trong `UI-FREEZE-20261219.md` (58 server + 10 browser) |
| `scripts` | 35 passed | |
| `web-app` | 12 passed, 5 subtests | |
| `waf-crs` | 9 passed, 13 subtests | |
| `waf-ml` | 25 passed, **2 failed** | Hai test `ScoreContract` cần backend ở `127.0.0.1:5001`, không có khi chạy local. CI tự dựng backend (ci.yml dòng ~58) |
| `ruff check demo-console` | All checks passed | |
| `node --check demo-console/static/app.js` | pass | |
| GitHub Actions `a31f2f4` | `completed / success` | |
| GitHub Actions PR `a4f5a9f` | success | |

**Finding L-04 (Low):** Hai test `waf-ml` fail khi chạy thủ công mà không có backend `:5001`. CI đã dựng backend nên không ảnh hưởng CI, nhưng README không nói rõ điều kiện chạy. Tái lập: `python -m pytest -q` trong `waf-ml`.

**Ruff toàn repo:** CI chạy `ruff check ... --exit-zero` (chỉ báo cáo, không fail). `CHƯA KIỂM CHỨNG: thiếu số lượng cảnh báo ruff cho waf-crs/scripts/web-app/waf-ml`.

---

## 8. Report, slides và docs

- Đã kiểm 56 tham chiếu file (`results/`, `report/`, `docs/`, `dataset/`, `waf-ml/`, `demo-console/`, `scripts/`) trong `final-report-t03.md`, `slides-t03.md`, `DEMO.md`, `README.md`, `SETUP.md`, `demo-console/README.md`, `UI-FREEZE-20261219.md`, `MODEL_CARD.md`: **56 tham chiếu, 0 file thiếu**.
- `report/slides-t03.md` dòng 8: `Serve: v1.4 · v1.5–v1.11 không promote · 37 case khóa hash`. Dòng này lỗi thời so với v1.16.
- `report/final-report-t03.md`: ghi v1.4 là model serve từ 01/12. Không có đoạn nào nêu override 13/12 sang v1.16.
- `report/slides-t03.pptx` (sha256 `783081158ea80636fa0dc192bd4b708a2274731bb215f21c6ecd035830f14218`) và `slides-t03.pdf` (sha256 `28e3937c73b2377aa2d4bb19958a35b2db0de51f77b9dfc35fc796f91f2bbf06`): theo checkpoint, hai file này có mtime 05/12, trước override 13/12. Nội dung PPTX/PDF chưa được đọc vì lỗi encoding khi đọc metadata. `CHƯA KIỂM CHỨNG: thiếu nội dung text của pptx/pdf` để xác nhận serve v1.4.
- Hai file hash `final-report-t03.md` = `455c4f47d5b7f0a98da7a0ce675fe3ecdc1f65abbec11132df40b5023038cf51`, `slides-t03.md` = `384eeeaae5f73aa918b6513f8efa7e86178695e5eac2e374f2f6627112a63386`.
- `demo-console/UI-FREEZE-20261219.md` nói diff so với `origin/main` chỉ chạm `demo-console` và `report/DEMO.md`, và `server.py` không đổi. `CHƯA KIỂM CHỨNG: thiếu git diff --stat origin/main..feat/demo-ui-final cho freeze` trong lượt này (chỉ kiểm được tồn tại branch và commit `6ae1e4d`).

**Finding M-02 (Medium):** Báo cáo chính, slides, và tag (message "v1.16 served") mâu thuẫn nhau về model serve. Người chấm đọc slides hoặc báo cáo sẽ hiểu sai model đang chạy.

---

## 9. demo-console B0–B6

Các nhãn B0–B6 không có định nghĩa gốc trong bản ghi kiểm. Lượt này gán nhãn như sau để báo cáo có cấu trúc:

| Nhãn | Nội dung kiểm | Kết quả |
|---|---|---|
| B0 | Baseline: test, lint, syntax, compose config | Pass (68 test, ruff, node check, compose) |
| B1 | Hợp đồng API và stack live (`/api/journey`, `/api/xray`, `/api/matrix`, `/api/replay`) | Live OK; model v1.16; upstream pass |
| B2 | Bảo mật input và redirect | 2 finding Low (D-01, D-02) |
| B3 | UI/browser và XSS smoke | Theo freeze: 72 screenshot, 0 page error, XSS không chạy. Không chạy lại trong lượt này. `CHƯA KIỂM CHỨNG: thiếu chạy lại Playwright` |
| B4 | Tương quan bằng chứng (correlation) WAF → ML → app | `/api/journey` crs `hpp-mal-004`: evidence FRESH, `verified=true`, `correlation=request_id` |
| B5 | Tính nhất quán dữ liệu khóa (`/api/replay`) | Hash RUN-A/RUN-B khớp; số hàng 111 |
| B6 | Claim docs/freeze (README, UI-FREEZE, DEMO.md) | Test count khớp; claim "không có `/demo` route" và "không đổi server.py" chưa kiểm lại đầy đủ |

**Finding D-01 (Low): Content-Length không hợp lệ gây HTTP 500.**
- Tái lập (TestClient, không qua uvicorn):
  ```
  client.post('/api/explain', headers={'Content-Length':'abc'}, content=b'{"text":"1 or 1=1"}')
  ```
  → `500`. Request bình thường trả `200`.
- Tác động: lỗi server với input rác, không lộ dữ liệu. Nên trả 400.
- Chưa kiểm: hành vi qua uvicorn thật. `CHƯA KIỂM CHỨNG: thiếu chạy qua uvicorn`.

**Finding D-02 (Low): Redirect chỉ giới hạn loopback hostname, không giới hạn port/service.**
- Tái lập (gọi trực tiếp `server.LoopbackRedirectHandler.redirect_request`):
  - `http://127.0.0.1:9999/secret` → **accepted**
  - `http://localhost:22/` → **accepted**
  - `http://evil.example/` → rejected (`redirect outside loopback`)
- Tác động: nếu upstream bị kiểm soát, redirect có thể tới service loopback khác. Phạm vi là loopback, nên rủi ro thấp. Nên giới hạn theo allowlist port upstream.
- Chưa kiểm: probe runtime end-to-end. `CHƯA KIỂM CHỨNG: thiếu probe redirect qua stack live`.

**Các kiểm tra không phát hiện lỗi:** không tìm thấy XSS trong luồng đã duyệt (`/api/journey`, `/api/xray`, `/api/matrix`, `/api/explain`). Static asset và trang có `Cache-Control: no-store`.

---

## 10. Tổng hợp findings

| ID | Mức | Tiêu đề | Bằng chứng tái lập |
|---|---|---|---|
| M-01 | Medium | Kết quả khóa đo v1.4, lab serve v1.16 | Mục 6: `joblib` trên hai artifact; `/api/journey` hybrid `hpp-mal-004` = blocked |
| M-02 | Medium | Report/slides/tag ghi v1.4 trong khi v1.16 đang serve | Mục 8: `slides-t03.md` dòng 8; `final-report-t03.md`; tag message |
| L-01 | Low | Lỗi Content-Length → 500 | D-01 |
| L-02 | Low | Redirect loopback không giới hạn port | D-02 |
| L-03 | Low | sklearn 1.9.1 trên host, artifact 1.7.1 | Mục 5, warning khi load |
| L-04 | Low | Hai test waf-ml cần backend `:5001` | Mục 7 |
| L-05 | Low | 22/37 input trùng train lab (đã khai báo) | `v1.5.1-source-weighted-kaggle-20261114.md` |
| L-06 | Low | Tag tên 20261204 trỏ commit 14/12, message v1.16 | Mục 2 |
| I-01 | Info | Merge `00c29b3` không đổi tree so với first parent | `git show -s --format=%T` |
| I-02 | Info | 9 remote branch đã merge hết vào main, không còn commit riêng | Mục 2 |

---

## 11. Hành động ưu tiên (tối đa 7)

1. **Đồng bộ mô tả model serve (M-01, M-02).** Thêm mục "Serve hiện tại: v1.16 từ 13/12 theo owner override" vào `final-report-t03.md` và slide 1, và ghi rõ kết quả 37 case khóa là của v1.4. Không sửa tag; ghi chú vào tài liệu.
2. **Chạy 37 case trên v1.16 (M-01)** bằng quy trình RUN hiện có, rồi ghi kết quả mới thành run khóa riêng. Nếu chưa làm, báo cáo phải nói "CHƯA ĐO v1.16 trên 37 case".
3. **Cập nhật slides export.** Build lại `slides-t03.pptx` và `slides-t03.pdf` từ `slides-t03.md` đã sửa, rồi xác nhận nội dung text.
4. **Sửa parse Content-Length (D-01/L-01)** trả 400 và thêm test trong `demo-console/test_server.py`.
5. **Giới hạn redirect theo port upstream (D-02/L-02)** và thêm test cho `127.0.0.1:9999` và `localhost:22`.
6. **Ghi điều kiện chạy waf-ml test (L-04)** và pin venv sklearn 1.7.1 (L-03), hoặc chạy trong Docker.
7. **Chạy lại CI trên commit cuối cùng nộp** và ghi kết quả vào báo cáo, vì hiện chỉ có `a31f2f4` và `a4f5a9f` được xác minh.

---

## 12. Phụ lục: lệnh tái lập, giới hạn và chưa kiểm chứng

**Lệnh chính:**
```
git status --short
git rev-parse HEAD origin/main
git rev-list --left-right --count origin/main...main
git cat-file -p t03-submission-20261204
python -m pytest -q          # tại demo-console, scripts, web-app, waf-crs, waf-ml
python -m ruff check demo-console --output-format=concise
node --check demo-console/static/app.js
docker compose -f docker-compose.yml -f docker-compose.demo.yml config --quiet
```

**Hash:**
- RUN-A `ca434bb30cc6e95b62a776ca9046a93d5c3fe31a7493dcc2684d7d612d6f416e`
- RUN-B `a142fb3b90d6ef47c822ed295155bfd48e778a089acded0876fe5c92d429a561`
- v1.16 `model.joblib` `c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7`
- v1.16 `metrics.json` `faec902a2b0f70f80418cfea71167c9aa6a85e11aa6bb8194520b1ef9c9665f2`
- `final-report-t03.md` `455c4f47d5b7f0a98da7a0ce675fe3ecdc1f65abbec11132df40b5023038cf51`
- `slides-t03.md` `384eeeaae5f73aa918b6513f8efa7e86178695e5eac2e374f2f6627112a63386`

**Giới hạn của audit này:**
- Không chạy lại 37 case trên v1.16; không chạy race/load; không probe redirect qua runtime.
- Kiểm tra demo qua `TestClient` và gọi trực tiếp handler, không qua uvicorn.
- Không chạy lại Playwright; không tái tính bảng bypass tổng hợp từ đầu.
- Không quét secret (gitleaks chưa chạy): `CHƯA KIỂM CHỨNG: thiếu quét secret toàn lịch sử Git`.
- Không kiểm tra CI cho commit tag `06ca419`.

**Trạng thái sau audit:** không có file nào bị sửa. Chỉ `AUDIT-FULL-20261220.md` được tạo ở root.
