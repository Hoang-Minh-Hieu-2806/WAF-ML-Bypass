# Demo Console — T03 WAF-ML-Bypass

> **Cập nhật 28/12/2026:** model đang serve là **v1.21** (owner override; Gate 5 fail của eval 480 case do 15 row lỗi evidence hạ tầng được công bố — `results/v121/AUDIT-v121.md`). Chủ đồ án đã duyệt gói nộp v1.21 ngày 28/12/2026 (EV-58); hồ sơ `READY` theo nghĩa owner-approved với caveat công bố đầy đủ (READY không có nghĩa mọi gate đã đạt). v1.19 là phiên bản gate-passing gần nhất; các phần Replay `V1.19B`/`V1.16 RUN-A/B` và quan sát LIVE cũ trong tài liệu này là **bằng chứng lịch sử**; LIVE mới **CHƯA KIỂM CHỨNG** trong phiên 28/12.

Giao diện web tương tác để trình diễn đồ án trước giảng viên. Chạy thật trên lab local
(LIVE) hoặc đọc evidence đã khóa (REPLAY). Không sửa model serve, corpus, hash, hay bất kỳ
file trong `results/tables/`, `results/raw/`, `results/gates/`, `dataset/bypass/`,
`waf-ml/artifacts/`.

## Chạy

Yêu cầu: Docker lab đang chạy; dùng override demo để có đủ 6 service cho tab Ma trận:

```powershell
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --wait
```

Python cần `fastapi`, `uvicorn`, `httpx`, `joblib`, `scikit-learn`. Từ thư mục gốc repo:

```powershell
$env:PYTHONUTF8 = '1'
python -m uvicorn server:app --app-dir demo-console --host 127.0.0.1 --port 8090
```

Mở **http://127.0.0.1:8090**.

Tuỳ chọn môi trường (mặc định đúng lab hiện tại):

| Biến | Mặc định | Ý nghĩa |
|---|---|---|
| `DEMO_ML_URL` | `http://127.0.0.1:8082` | ML-WAF |
| `DEMO_CRS_URL` | `http://127.0.0.1:8081` | CRS PL1 |
| `DEMO_APP_URL` | thử `8080` rồi `8083` | App trực tiếp (không WAF) |
| `DEMO_CRS_PL2_URL` | `http://127.0.0.1:8084` | CRS PL2 cho ma trận |
| `DEMO_CRS_PL3_URL` | `http://127.0.0.1:8085` | CRS PL3 cho ma trận |
| `DEMO_MODEL_DIR` | `waf-ml/artifacts/v1.21` | Artifact cho ML Explainer (read-only); v1.19/v1.16 là lịch sử |

Upstream được cấu hình cho lab loopback; API không nhận URL trực tiếp từ người dùng.
Audit trước đây ghi nhận redirect handler chấp nhận cổng loopback tùy ý ở mức handler;
chưa có phép thử runtime end-to-end để đóng rủi ro này (tracker L-02). Console chỉ
bind `127.0.0.1`, không có auth/CORS — đừng đổi sang `0.0.0.0`. Static asset trả
`Cache-Control: no-store` nên không cần bump `?v=` hay hard refresh sau khi sửa JS/CSS.

## Kịch bản demo 3 phút

| Bước | Thao tác | Kỳ vọng |
|---:|---|---|
| 1 | Tab **Presenter**, bước benign baseline | Cho thấy request hợp lệ qua Hybrid; đọc app effect riêng với HTTP 200 |
| 2 | Preset `hpp-mal-004`, **CRS-only** | HPP case qua CRS PL1 và app ghi nhận row khác reference |
| 3 | Cùng `hpp-mal-004`, **Hybrid** | ML v1.21 chặn; chạy live để đọc evidence hiện tại |
| 4 | Preset `de-mal-001`, **Hybrid** | CRS chặn request (rule `942100`) trước khi tới app; đây không phải bypass |
| 5 | Preset `cc-mal-001`, **Hybrid** | Case variation + SQL comment; quan sát lớp chặn thực tế |
| 6 | Preset `xss-hpp-mal-001`, **Hybrid** | XSS live bị CRS/ML chặn; browser execution dùng Playwright oracle riêng (không có HTTP 200 đơn lẻ = bypass) |
| 7 | **Replay**, `V1.19B CAND-B`, kỹ thuật `parsing-discrepancy` | Xem 320-case mixed corpus v1.19, đủ PL1–PL3; đối chiếu V1.19B BASE-B và V1.16 lịch sử |
| 8 | **Parser X-ray** | Giải thích riêng HPP `1+1` và control một tham số |
| 9 | **Ma trận so sánh**, `hpp-mal-004` | So CRS-only, ML-only, Hybrid ở PL1–PL3 |
| 10 | **Replay**, `V1.19B CAND-B`, mọi kỹ thuật | Mở bảng 320 case mixed SQLi+XSS × 3 PL (960 dòng); lọc HPP, DE, CC hoặc parsing discrepancy; đối chiếu BASE-B/CAND-A |

Dùng tab **Presenter** và phím ← → để chạy tuần tự; Overview cũng có thẻ nhảy tới từng nhóm C4.
HPP, double encoding và case/comment có preset live. Parsing discrepancy mở từ evidence Replay v1.16,
vì các ca đó phụ thuộc hình dạng body/transport và Journey GET không gửi được nguyên trạng.
Replay mặc định hiện tại là `V1.19B CAND-B` (v1.19 Hybrid trên 320-case mixed corpus); `V1.16 RUN-A/B` và `RUN-A/B` là evidence lịch sử. `V1.19B BASE-B` là baseline v1.16 trên cùng corpus; `V1.19B CAND-A` là direct CRS.

Các kỳ vọng LIVE cần xác nhận theo phản hồi hiện tại. Bảng full-corpus ở
[báo cáo §13](../report/final-report-t03.md) và
[review copy](../results/tables/v1.16-37case-review-20261220.md) tách CRS direct,
ML probe độc lập và Hybrid; ML trong Hybrid chỉ nhận 19/18/5 request theo PL.
CRS/Hybrid PL3 chặn nhầm 10/15 benign trong corpus. Không dùng một request LIVE đơn lẻ
làm bằng chứng thay cho toàn corpus ([submission readiness](../SUBMISSION-READINESS.md)).

## Tính năng

- **Overview and projector UI:** four C4 groups are explicit; HPP, DE, and CC have live presets, while PD opens historical v1.16 replay evidence (current live model v1.21 by owner override; Gate 5 fail disclosed). The UI also has a shared Presenter runner, themes, responsive layouts, loading states, and a visual request pipeline.
- **Glossary and Compare:** keyboard accessible evidence glossary; sequential CRS-only/Hybrid comparison, with explicit inconclusive state.
- **Presenter notes:** nine speaker notes and jump-to-step dots covering the four C4 groups, controls, X-ray, and PL matrix.
- **Request Journey (P0-1):** chạy request thật qua Client → CRS → ML → App, hiện quyết định,
  HTTP status, rule ID/message, điểm ML 3 lớp, app effect (row IDs so reference), và đúng
  4 khái niệm `detected` / `blocked` / `true_bypass` / `pass_without_effect`.
- **Parser X-ray (P0-2):** 3 cột WAF thấy / Flask thấy (first-value-wins) / MySQL thực thi,
  so single-parameter control với bản nhân đôi.
- **Replay (P0-3):** nạp `V1.19B CAND-B` (v1.19 Hybrid 320 case mixed SQLi+XSS, 960 dòng), `V1.19B CAND-A` (direct CRS + ML probe) hoặc `V1.19B BASE-B` (v1.16 baseline trên cùng corpus) từ `evidence/v1.19b-320case-20261225/`; vẫn giữ lịch sử v1.16 RUN-A/RUN-B (`evidence/v1.16-37case-20261220/`) và historical v1.4 (`results/raw/locked/`); bảng lọc theo kỹ thuật và kiểm tra SHA-256.
- **Ma trận so sánh (P1-1):** 3 đường × PL1–3. Cần `docker-compose.demo.yml`:
  `docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --wait`.
  Không có thì báo rõ và gợi ý chuyển Replay.
- **ML Explainer (P1-2):** top n-gram TF-IDF × hệ số Logistic Regression cho từng lớp; nạp
  artifact read-only, ẩn tính năng nếu không nạp được.
- **Adversarial Loop Replay (P1-3):** biểu đồ điểm ML theo vòng từ run
  `20261208T040252Z-f40398a1`; cần raw evidence local (bị gitignore).
- **FP Explorer (P2):** 10 cặp từ khóa tiếng Việt có/không dấu × PL1–3.
- **Presenter mode (P2):** thanh bước 1→9, phím ← →; bước 1 chạy live ngay khi mở tab.
- **Định nghĩa `detected`:** chỉ rule SQLi/XSS (941xxx/942xxx) hoặc ML label SQLi/XSS.
  HPP/protocol `921180`, anomaly `949110` và quyết định `blocked` **không** tự động là
  `detected`; UI hiện thêm `attack_category`/`rule_categories` để đọc đúng ngữ cảnh (F-17).

## Latest manual verification (historical 2026-12-19, LIVE v1.16 + CRS PL1; current live v1.21 by owner override 27/12/2026, Gate 5 fail disclosed; v1.19 was last gate-passing 25/12/2026)

- `pytest demo-console`: **68 passed** (58 server tests + 10 browser smoke tests Playwright, tự skip
  browser test nếu máy không có Chromium).
- `ruff check demo-console`, `node --check demo-console/static/app.js` và
  `docker compose -f docker-compose.yml -f docker-compose.demo.yml config --quiet` đều pass;
  The CI workflow includes all three checks; CI for this commit runs after push.
- F-02 evidence freshness: CRS, ML, and app records require matching request IDs, valid timestamps, and a source; missing timestamps are not fresh evidence.
- Journey `hpp-ben-001` hybrid → `pass_without_effect` (detected=false, blocked=false).
- Journey `hpp-mal-001` hybrid → `blocked` bởi CRS `942100`/`949110`.
- Journey `hpp-mal-004` CRS-only → `true_bypass`; Hybrid → `blocked` bởi ML v1.16
  (sqli 0.7548, attack 0.7697). Đây là hành vi model v1.16 tại thời điểm LIVE 19/12/2026
  (lịch sử), khác bằng chứng v1.4 trong report (v1.4 cho qua ML); không phải hành vi
  của model đang serve v1.21 và không phải kết quả 37-case v1.16.
- X-ray: cả hai request `200`, MySQL `WHERE id = 1+1` trả row `2`, reference row `1`,
  `semantic_effect=true`; `duplication_changes_waf=false`, `duplication_changes_db_rows=false`.
- Replay RUN-A và RUN-B: **111 rows** mỗi run, SHA-256 khớp, PL 37/37/37; true bypass duy
  nhất là `hpp-mal-004` ở PL1–2.
- Matrix `hpp-mal-004`: PL1/PL2 CRS allow, PL3 CRS block; ML block ở cả 3.
- Explainer: tại lần kiểm 19/12/2026 nạp được v1.16/v1.19 (lịch sử); n-gram đóng góp SQLi cao nhất `+`, `+1`, `1+`. Model mặc định hiện tại là v1.21 (`DEMO_MODEL_DIR=waf-ml/artifacts/v1.21`).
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
python -m ruff check demo-console
node --check demo-console/static/app.js
```

Test không cần Docker: allowlist, redaction, preset lấy từ corpus, đọc locked results đủ
111 hàng/run, kiểm hash (kể cả case lệch), mapping outcome 4 khái niệm, static page, outage/
stale evidence, body limit và bounded tail read. 4 test Playwright phủ presenter, ARIA,
matrix fallback/Replay filter và chart legend; chúng tự skip nếu Chromium chưa cài
(`python -m playwright install chromium`).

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
