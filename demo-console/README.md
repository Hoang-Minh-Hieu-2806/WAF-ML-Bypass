# Demo Console — T03 WAF-ML-Bypass

Giao diện web tương tác để trình diễn đồ án trước giảng viên. Chạy thật trên lab local
(LIVE) hoặc đọc evidence đã khóa (REPLAY). Không sửa model serve, corpus, hash, hay bất kỳ
file trong `results/tables/`, `results/raw/`, `results/gates/`, `dataset/bypass/`,
`waf-ml/artifacts/`.

## Chạy

Yêu cầu: Docker lab đang chạy (`docker compose up -d --wait`) và Python có `fastapi`,
`uvicorn`, `httpx`, `joblib`, `scikit-learn`. Từ thư mục gốc repo:

```powershell
$env:PYTHONUTF8 = '1'
python -m uvicorn server:app --app-dir demo-console --host 127.0.0.1 --port 8090
```

Mở **http://127.0.0.1:8090**. Tab đầu tiên là **Tổng quan**: 6 card ứng với 6 bước
presenter, bấm card để chuyển tab, điền preset và chạy ngay.

Tuỳ chọn môi trường (mặc định đúng lab hiện tại):

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `DEMO_ML_URL` | `http://127.0.0.1:8082` | ML-WAF |
| `DEMO_CRS_URL` | `http://127.0.0.1:8081` | CRS PL1 |
| `DEMO_APP_URL` | thử `8080` rồi `8083` | App trực tiếp (không WAF) |
| `DEMO_CRS_PL2_URL` | `http://127.0.0.1:8084` | CRS PL2 cho ma trận |
| `DEMO_CRS_PL3_URL` | `http://127.0.0.1:8085` | CRS PL3 cho ma trận |
| `DEMO_MODEL_DIR` | `waf-ml/artifacts/v1.16` | Artifact cho ML Explainer (read-only) |

Mọi upstream nằm trong allowlist cố định và bắt buộc loopback; API không bao giờ nhận URL
từ người dùng nên không có SSRF.

## Kịch bản demo 3 phút

| Bước | Thao tác | Kỳ vọng |
|---:|---|---|
| 1 | Tab **Request Journey**, preset `hpp-ben-001`, mode Hybrid, Gửi | allow, `pass_without_effect`, không app effect |
| 2 | Preset `hpp-mal-001`, Hybrid, Gửi | `blocked`, CRS rule `942100` (+`949110`) |
| 3 | Preset `hpp-mal-004`, mode **CRS-only**, Gửi | `true_bypass`: CRS PL1 cho qua, MySQL trả row 2 thay vì reference row 1 |
| 4 | Vẫn `hpp-mal-004`, mode **Hybrid**, Gửi | `blocked` bởi ML v1.16 (SQLi ~0.75) — minh hoạ phòng thủ nhiều lớp |
| 5 | Tab **Parser X-ray**, Chạy | `?id=1+1` và `?id=1+1&id=1` cùng HTTP 200, cùng row 2; nhân đôi không đổi WAF/DB |
| 6 | Tab **Ma trận so sánh**, `hpp-mal-004`, Chạy | PL1/PL2 CRS allow, PL3 block; ML block ở mọi PL |

Hoặc dùng tab **Presenter** và phím ← → để tự chạy tuần tự 6 bước trên. Mỗi bước có
speaker note lấy từ `report/DEMO.md`; hàng số 1→6 bấm được để nhảy bước.

## Tính năng

- **Tổng quan:** 6 card lớn ứng 6 bước presenter, icon SVG; click = chuyển tab + preset + chạy.
- **Request Journey (P0-1):** chạy request thật qua Client → CRS → ML → App, hiện quyết định,
  HTTP status, rule ID/message, điểm ML 3 lớp, app effect (row IDs so reference), và đúng
  4 khái niệm `detected` / `blocked` / `true_bypass` / `pass_without_effect`.
  Pipeline SVG sáng tuần tự, dừng/nhấp nháy đỏ tại node chặn; thanh latency lấy
  `elapsed_ms` thật của từng stage; click node để xem chi tiết.
- **So sánh CRS-only vs Hybrid:** chỉ hiện khi preset có `case_id`; chạy cùng payload 2 lần
  và kết luận chỉ từ 2 response (nhãn, detected, blocked, true_bypass, app effect, CRS, ML).
- **Parser X-ray (P0-2):** 3 cột WAF thấy / Flask thấy (first-value-wins) / MySQL thực thi,
  so single-parameter control với bản nhân đôi.
- **Replay (P0-3):** nạp RUN-A/RUN-B từ `results/raw/locked/`, bảng 37 case × PL1–3, lọc theo
  kỹ thuật; tự tính SHA-256 và cảnh báo đỏ nếu lệch giá trị trong bảng G3.
- **Ma trận so sánh (P1-1):** 3 đường × PL1–3. Cần `docker-compose.demo.yml`:
  `docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --wait`.
  Không có thì báo rõ và gợi ý chuyển Replay.
- **ML Explainer (P1-2):** top n-gram TF-IDF × hệ số Logistic Regression cho từng lớp; nạp
  artifact read-only, ẩn tính năng nếu không nạp được.
- **Adversarial Loop Replay (P1-3):** biểu đồ điểm ML theo vòng từ run
  `20261208T040252Z-f40398a1`; cần raw evidence local (bị gitignore).
- **FP Explorer (P2):** 10 cặp từ khóa tiếng Việt có/không dấu × PL1–3.
- **Presenter mode (P2):** thanh bước 1→6, phím ← →, speaker notes và dot 1→6 bấm nhảy bước.
- **Chú giải:** tooltip "?" cạnh 8 thuật ngữ (`detected`, `blocked`, `true_bypass`,
  `pass_without_effect`, `anomaly_score`, `paranoia_level`, `degraded`, `semantic_effect`)
  và panel tra cứu đầy đủ ở header. Định nghĩa lấy từ `report/final-report-t03.md` §3.

## Kết quả chạy thử tay (14/12/2026, LIVE v1.16 + CRS PL1)

- `pytest demo-console`: **29 passed** (15/12/2026).
- Journey `hpp-ben-001` hybrid → `pass_without_effect` (detected=false, blocked=false).
- Journey `hpp-mal-001` hybrid → `blocked` bởi CRS `942100`/`949110`.
- Journey `hpp-mal-004` CRS-only → `true_bypass`; Hybrid → `blocked` bởi ML v1.16
  (sqli 0.7548, attack 0.7697). Đây là hành vi của model đang serve, khác bằng chứng v1.4
  trong report (v1.4 cho qua ML) — điểm cộng cho phòng thủ lớp.
- X-ray: cả hai request `200`, MySQL `WHERE id = 1+1` trả row `2`, reference row `1`,
  `semantic_effect=true`; `duplication_changes_waf=false`, `duplication_changes_db_rows=false`.
- Replay RUN-A và RUN-B: **111 rows** mỗi run, SHA-256 khớp, PL 37/37/37; true bypass duy
  nhất là `hpp-mal-004` ở PL1–2.
- Matrix `hpp-mal-004`: PL1/PL2 CRS allow, PL3 CRS block; ML block ở cả 3.
- Explainer: nạp được v1.16; n-gram đóng góp SQLi cao nhất `+`, `+1`, `1+`.
- FP Explorer: 10 cặp, 60 quan sát, bị chặn PL1=0 / PL2=1 / PL3=11.
- Adversarial: nạp được run, 3 seed, hybrid PL1 chặn tất cả mutant vượt ML.

## Giới hạn / fallback

- **Matrix** cần 2 container CRS thêm (`docker-compose.demo.yml`); nếu chưa dựng thì nút báo
  rõ và fallback Replay.
- **Adversarial** cần `results/raw/wafamole-ml/...` (gitignored) — clone sạch sẽ báo không khả dụng.
- **Rule ID CRS** đọc từ audit log local; nếu audit log không có entry mới, cột rule để trống.
- ML-only app effect dùng app direct call; locked RUN-A ghi app evidence riêng nên có thể
  khác `n/a` trong bảng cũ.
- Explainer chạy với sklearn local; có thể hiện `InconsistentVersionWarning` khi version khác
  artifact, nhưng không sửa artifact.

## Test

```powershell
python -m pytest -q demo-console
```

Test không cần Docker: allowlist, redaction, preset lấy từ corpus, đọc locked results đủ
111 hàng/run, kiểm hash (kể cả case lệch), mapping outcome 4 khái niệm, và static page.

## Cấu trúc

```text
demo-console/
  server.py          # FastAPI: static UI + API proxy allowlist + evidence read-only
  static/index.html  # UI tiếng Việt
  static/app.js      # vanilla JS
  static/style.css
  presets.json       # payload preset lấy từ corpus (case id, kỹ thuật, nhãn, mô tả)
  test_server.py     # pytest
  README.md
docker-compose.demo.yml  # override thêm CRS PL2/PL3 ở 8084/8085
```
