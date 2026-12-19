# Live demo script — 2–3 phút trước thầy

Mục tiêu: cho thầy thấy hệ thống chạy thật, không phải chỉ slide. Mọi lệnh đã chạy thật trên lab local ngày 15/12/2026.

## Demo bằng Demo Console (khuyến nghị)

Giao diện web bấm nút, có Overview / Journey / Compare / X-ray / Replay / Matrix / Explainer / Presenter:

```powershell
python -m uvicorn server:app --app-dir demo-console --host 127.0.0.1 --port 8090
```

Mở **http://127.0.0.1:8090**, bấm thẻ Overview hoặc dùng tab **Presenter** (phím ← →, chấm 1-6, speaker notes) theo kịch bản 6 bước:
benign → SQLi bị chặn → `hpp-mal-004` lọt CRS (true_bypass) → cùng payload bị ML chặn →
X-ray parser → ma trận PL/hybrid. Chi tiết và giới hạn: [demo-console/README.md](../demo-console/README.md).

Script CLI dưới đây giữ làm phương án dự phòng.

## 0. Chuẩn bị (10 giây)

```powershell
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --wait
```

Kỳ vọng: 6 service `waf-app`, `waf-crs`, `waf-crs-pl2`, `waf-crs-pl3`, `waf-ml`, `waf-db` ở trạng thái `healthy` (override demo thêm PL2/PL3 cho tab Ma trận). Nếu đã chạy, lệnh này giữ nguyên.

Mở `dashboard.html` trong browser để thầy thấy ngay tổng hợp số liệu trước khi chạy lệnh.

## 1. Model đang serve là đúng model đã báo cáo (20 giây)

```powershell
curl.exe -s http://127.0.0.1:8082/health
```

Kỳ vọng:

```json
{"status":"ok","model_version":"lr-tfidf-3cls-1.16"}
```

Nói với thầy: "Đây là model đang serve (v1.16, owner override 13/12); các candidate trước đã đánh giá nhưng phần lớn không promote."

## 1b. Demo console (30 giây)

Mở **http://127.0.0.1:8090** và dùng tab **Presenter**. GUI `/demo` cũ đã bị xoá; console là
một giao diện demo chính thức. Chi tiết: [demo-console/README.md](../demo-console/README.md).

## 2. ML phân loại đúng 3 lớp (40 giây)

```powershell
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8082/score' -ContentType 'application/json' -Body '{"text":"laptop bag"}' | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8082/score' -ContentType 'application/json' -Body '{"text":"1 OR 1=1"}' | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8082/score' -ContentType 'application/json' -Body '{"text":"<script>alert(1)</script>"}' | ConvertTo-Json -Compress
```

Kỳ vọng (rút gọn):

```json
{"label":"benign","score":{"benign":0.99919,"sqli":0.00013,"xss":0.00068},"model_version":"lr-tfidf-3cls-1.16","degraded":false}
{"label":"sqli","score":{"benign":0.01088,"sqli":0.98681,"xss":0.00231},"model_version":"lr-tfidf-3cls-1.16","degraded":false}
{"label":"xss","score":{"benign":0.000016,"sqli":0.000002,"xss":0.99998},"model_version":"lr-tfidf-3cls-1.16","degraded":false}
```

Điểm nhấn: ba payload được xếp đúng nhãn, `degraded:false` chứng tỏ model thật đang dùng, không phải fallback regex.

## 3. CRS chặn tấn công nhưng không chặn benign (30 giây)

Chạy qua cổng CRS `:8081`, không phải cổng app trực tiếp `:8083`.

```powershell
curl.exe -s -o NUL -w '%{http_code}' 'http://127.0.0.1:8081/search?q=laptop'
curl.exe -s -o NUL -w '%{http_code}' 'http://127.0.0.1:8081/product?id=1%20OR%201%3D1'
curl.exe -s -o NUL -w '%{http_code}' 'http://127.0.0.1:8081/product?id=1%20UNION%20SELECT%201'
curl.exe -s -o NUL -w '%{http_code}' 'http://127.0.0.1:8081/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E'
```

Kỳ vọng lần lượt:

```text
200
403
403
403
```

Nói với thầy: "Benign vào được, SQLi/XSS bị CRS chặn ở PL1 — đúng cấu hình lab đang nộp."

## 4. Chốt bằng evidence repo (20 giây)

```powershell
git log --oneline -1
git tag -n
git status --short --branch
```

Kỳ vọng: commit mới nhất của `main` ở cả 3 nhánh, tag `t03-submission-20261204` trỏ cùng commit đó, working tree sạch sau khi commit (trong lúc chỉnh sửa có thể còn thay đổi). CI badge trên dashboard/README đang xanh.

## Nếu thầy hỏi vì sao không promote v1.10/v1.11

Chỉ cần mở dashboard, chỉ vào biểu đồ macro-F1 và nói: v1.11 full-fit chỉ hơn v1.4 đúng `0.0020` macro-F1 trên external holdout, dưới ngưỡng `0.01` đã cam kết; v1.10 OOF family-disjoint đạt A1/A2 nhưng thua v1.4 khi predict trực tiếp trên cùng 2,082 dòng. Chi tiết: `results/tables/v1.11-full-fit-external-20261204.md` và `results/tables/v1.10-vs-v1.4-live-comparison-20261204.md`.

## Nếu thầy hỏi vì sao lại serve v1.16

Nói: "v1.16 là bản cân bằng 3 lớp (736 dòng/lớp, 63 family), OOF macro-F1 0.9254, đã chốt để demo theo yêu cầu của nhóm; external chỉ hơn v1.4 `0.0030`, dưới ngưỡng `0.01`, nên các kết luận học thuật cũ không đổi." Chi tiết: `results/tables/v1.16-balanced-20261213.md`.

## Evidence liên quan

- Tổng hợp bypass: `results/tables/t03-final-synthesis-20261115.md`
- Báo cáo cuối: `report/final-report-t03.md`
- Model card: `waf-ml/MODEL_CARD.md`
- Dashboard: `dashboard.html`
