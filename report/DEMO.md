# Live demo script — 2–3 phút trước thầy

> **Cập nhật 27/12/2026:** live model hiện tại là **v1.21** (`lr-tfidf-3cls-1.21`, owner override sau eval 480 case mixed SQLi+XSS: gate 1–4 và 6 pass nhưng **Gate 5 fail** do 15 row lỗi evidence hạ tầng, không phải lỗi model; v1.21 không promote theo gate và Gate 5 fail được công bố — `results/v121/AUDIT-v121.md`). v1.19 là phiên bản gate-passing gần nhất (25/12/2026); các kết quả/replay v1.19b, v1.16, v1.4 trong tài liệu này là lịch sử. Caveat được công bố đầy đủ: Gate 5 của v1.21, OOF 0.9274 < v1.19 0.9607, ML probe SQLi regression của v1.19 và diễn giải augmentation v1.17. Hồ sơ `READY` theo duyệt của chủ đồ án ngày 28/12/2026 (EV-58; READY không có nghĩa mọi gate đã đạt); export READY đã render lại 28/12/2026 (EV-59); LIVE mới **CHƯA KIỂM CHỨNG** trong phiên 28/12.

Mục tiêu: cho thầy thấy hệ thống chạy thật, không phải chỉ slide. Các lệnh dưới đây là kịch bản demo; đối chiếu phản hồi thực tế khi chạy. Không có log được lưu để xác nhận toàn bộ kịch bản đã chạy ngày 15/12/2026.

## Demo bằng Demo Console (khuyến nghị)

Giao diện web bấm nút, có Overview / Journey / Compare / X-ray / Replay / Matrix / Explainer / Presenter:

```powershell
python -m uvicorn server:app --app-dir demo-console --host 127.0.0.1 --port 8090
```

Mở **http://127.0.0.1:8090**, bấm thẻ Overview hoặc dùng tab **Presenter** (phím ← →, speaker notes) để đi qua đủ bốn nhóm C4:
HPP live → double encoding live → case/comment SQLi live → XSS live (browser oracle) → parsing discrepancy từ Replay `V1.19B CAND-B` (320-case mixed v1.19); `V1.16 RUN-B`/v1.4 là lịch sử.
Kịch bản còn có benign baseline, HPP CRS-only/Hybrid, Parser X-ray và ma trận PL. PD được trình bày từ replay
vì các ca đó phụ thuộc body/transport; không giả lập chúng thành request GET live. Chi tiết: [demo-console/README.md](../demo-console/README.md).

Script CLI dưới đây giữ làm phương án dự phòng.

## 0. Chuẩn bị (10 giây)

```powershell
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --wait
```

Kỳ vọng: 6 service `waf-app`, `waf-crs`, `waf-crs-pl2`, `waf-crs-pl3`, `waf-ml`, `waf-db` ở trạng thái `healthy` (override demo thêm PL2/PL3 cho tab Ma trận). Nếu đã chạy, lệnh này giữ nguyên.

Mở `dashboard.html` trong browser để thầy thấy ngay tổng hợp số liệu trước khi chạy lệnh.

## 1. Xác nhận model đang serve trước khi demo (20 giây)

```powershell
curl.exe -s http://127.0.0.1:8082/health
```

Kỳ vọng:

```json
{"status":"ok","model_version":"lr-tfidf-3cls-1.21"}
```

Nói với thầy: "Chủ đồ án chốt v1.21 làm phiên bản chính/đang serve ngày 27/12/2026 bằng owner override sau khi eval 480 case mixed SQLi+XSS (240 malicious/240 benign) đạt gate 1–4 và 6 nhưng fail Gate 5 do 15 row lỗi evidence hạ tầng (timeout/log hỏng), không phải lỗi hành vi model; v1.21 không được promote theo gate và điều này được công bố công khai. v1.19 vẫn là phiên bản gate-passing gần nhất (5/5 gate trên 320 case, 25/12/2026). Caveat khác: OOF macro-F1 v1.21 0.9274 thấp hơn v1.19 0.9607; ML probe SQLi regression của v1.19 và diễn giải augmentation v1.17. Hồ sơ READY theo duyệt của chủ đồ án ngày 28/12/2026 (EV-58; READY không có nghĩa mọi gate đã đạt)."

(Lịch sử) Trước khi trình bày kết quả 37-case v1.16, đối chiếu [bản review](../results/tables/v1.16-37case-review-20261220.md) và `SUBMISSION-READINESS.md`: nêu riêng CRS direct, ML probe độc lập và hybrid, cùng PL3 chặn nhầm 10/15 benign ở CRS/hybrid. Không gọi một hành trình LIVE đơn lẻ là đánh giá toàn bộ corpus.

## 1b. Demo console (30 giây)

Mở **http://127.0.0.1:8090** và dùng tab **Presenter**. GUI `/demo` cũ đã bị xoá; console là
một giao diện demo chính thức. Chi tiết: [demo-console/README.md](../demo-console/README.md).

## 2. ML phân loại đúng 3 lớp (40 giây)

> Trong Demo Console, bước Presenter 6 đã có **XSS live** (`xss-hpp-mal-001` qua Hybrid v1.21) và bước 7/10 dùng **Replay `V1.19B CAND-B`** (320 case × 3 PL) làm evidence lịch sử. Replay `V1.16 RUN-B` cũng là lịch sử.

```powershell
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8082/score' -ContentType 'application/json' -Body '{"text":"laptop bag"}' | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8082/score' -ContentType 'application/json' -Body '{"text":"1 OR 1=1"}' | ConvertTo-Json -Compress
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:8082/score' -ContentType 'application/json' -Body '{"text":"<script>alert(1)</script>"}' | ConvertTo-Json -Compress
```

Ví dụ minh họa cấu trúc phản hồi (không phải kết quả `/score` được lưu trong evidence; các xác suất dưới đây không được xác minh bằng capture):

```json
{"label":"benign","score":{"benign":0.9993021924666844,"sqli":0.00008692555939851071,"xss":0.0006108819739171445},"model_version":"lr-tfidf-3cls-1.21","degraded":false}
{"label":"sqli","score":{"benign":0.023061445499349197,"sqli":0.9740777878154198,"xss":0.0028607666852312236},"model_version":"lr-tfidf-3cls-1.21","degraded":false}
{"label":"xss","score":{"benign":0.000020652465777150696,"sqli":0.000001578971342901506,"xss":0.9999777685628799},"model_version":"lr-tfidf-3cls-1.21","degraded":false}
```

Khi demo, kiểm tra nhãn, xác suất và `model_version` từ phản hồi thực tế cho từng input. Chỉ kết luận model đang hoạt động bình thường nếu phản hồi live có `degraded:false` và `/health` khớp phiên bản đang dùng; không đọc các xác suất minh họa như số liệu thực nghiệm.

## 3. CRS chặn tấn công nhưng không chặn benign (30 giây)

Chạy qua cổng CRS `:8081`; cổng app trực tiếp mặc định của Compose là `:8080` (`WEBAPP_PORT` trong `.env` có thể đổi).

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

Nói với thầy: "Chủ đồ án chốt v1.21 làm phiên bản chính/đang serve ngày 27/12/2026 bằng owner override sau khi eval 480 case mixed SQLi+XSS (240 malicious/240 benign) đạt gate 1–4 và 6 nhưng fail Gate 5 do 15 row lỗi evidence hạ tầng (timeout/log hỏng), không phải lỗi hành vi model; v1.21 không được promote theo gate và điều này được công bố công khai. v1.19 vẫn là phiên bản gate-passing gần nhất (5/5 gate trên 320 case, 25/12/2026). Caveat khác: OOF macro-F1 v1.21 0.9274 thấp hơn v1.19 0.9607; ML probe SQLi regression của v1.19 và diễn giải augmentation v1.17. Hồ sơ READY theo duyệt của chủ đồ án ngày 28/12/2026 (EV-58; READY không có nghĩa mọi gate đã đạt)."

## 4. Chốt bằng evidence repo (20 giây)

```powershell
git log --oneline -1
git tag -n
git status --short --branch
```

Kỳ vọng: `main` sạch sau khi commit. Tag `t03-submission-20261204` là tag lịch sử, không kỳ vọng nó trỏ tới HEAD hiện tại; kiểm tra object tag/commit riêng bằng `git cat-file -p t03-submission-20261204`. CI badge chỉ phản ánh workflow/run được liên kết, không tự xác nhận commit mới nếu chưa có run tương ứng.

## Nếu thầy hỏi vì sao không promote v1.10/v1.11

Chỉ cần mở dashboard, chỉ vào biểu đồ macro-F1 và nói: v1.11 full-fit chỉ hơn v1.4 đúng `0.0020` macro-F1 trên external holdout, dưới ngưỡng `0.01` đã cam kết; v1.10 OOF family-disjoint đạt A1/A2 nhưng thua v1.4 khi predict trực tiếp trên cùng 2,082 dòng. Chi tiết: `results/tables/v1.11-full-fit-external-20261204.md` và `results/tables/v1.10-vs-v1.4-live-comparison-20261204.md`.

## Nếu thầy hỏi vì sao lại serve v1.21

Nói: "v1.21 là phiên bản chính/đang serve do chủ đồ án owner override ngày 27/12/2026. Eval 480 case mixed SQLi+XSS (240 malicious/240 benign) đạt gate 1–4 và 6 nhưng FAIL Gate 5 với 15 row invalid/incomplete do timeout hạ tầng và log hỏng/ghép dòng (timeout 15s, audit bị /healthz interleave, probe tay làm hỏng record app), không phải lỗi hành vi model; v1.21 không được promote theo gate và điều đó được công bố công khai. v1.19 vẫn là phiên bản gate-passing gần nhất (5/5 gate, 320 case). Caveat được công bố đầy đủ: OOF v1.21 0.9274 thấp hơn v1.19 0.9607; ML probe SQLi regression của v1.19 (79→49/80 blocked, 1→12 bypass) và caveat diễn giải v1.17; đây là corpus lab nhỏ. Hồ sơ READY theo duyệt của chủ đồ án ngày 28/12/2026 (EV-58; READY không có nghĩa mọi gate đã đạt)."

## Evidence liên quan

- Tổng hợp bypass: `results/tables/t03-final-synthesis-20261115.md`
- Báo cáo cuối: `report/final-report-t03.md`
- Model card: `waf-ml/MODEL_CARD.md`
- Dashboard: `dashboard.html`
