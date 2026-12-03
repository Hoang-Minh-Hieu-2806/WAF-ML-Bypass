# Parsing-discrepancy mở rộng — phụ lục sau G3 (03/12/2026)

**Trạng thái:** bổ sung sau G3, **không gộp vào corpus 37-case đã khóa/ký**.
Mọi số liệu T03 đã nộp trong `results/tables/t03-final-synthesis-20261115.md`
giữ nguyên. Corpus phụ nằm ở
`temp/parsing-extended-20261203/parsing-discrepancy/cases.json` (ignored),
gồm 6 case v1 theo schema `docs/interfaces.md §1` (4 malicious, 2 benign),
chạy qua đúng `scripts/run_experiment.py` PL1–PL3 cho cả CRS-only/standalone ML
(RUN-A) và hybrid (RUN-B).

## 1. Lần thử bị loại (JSON header)

Thử đầu dùng `Content-Type: application/json` với body urlencoded: CRS/nginx trả
HTTP 400 ở mọi PL, runner xếp `unclassified` (9/18 rows) và 3 row `control_invalid`.
Evidence vẫn lưu để không giấu thử nghiệm hỏng:

| Run | ID | SHA-256 `results.json` | Ghi chú |
|---|---|---|---|
| RUN-A thử | `20261203T144442Z-1ec44890` | `bff7c2db51cd80e8ba0daa60bf98459b915f81de74a4508fb8c9ca106b00b3ec` | JSON header → HTTP 400/unclassified |
| RUN-B thử | `20261203T144508Z-35b4c79c` | `5d11a44c38f847df6a9d632750e330c96e2e26ebc9370c8cef9c853dbb346298` | cùng current |

Sau đó đổi header sang `text/plain` (pattern đã có ở `pd-mal-003` trong corpus khóa)
và sửa case vertical-tab có effect thật để control hợp lệ. Chạy lại bộ cuối.

## 2. Bộ kết quả cuối

| Run | ID | SHA-256 `results.json` | Rows | Incomplete | Control-invalid | True bypass |
|---|---|---|---:|---:|---:|---:|
| RUN-A (direct + ML-only probe) | `20261203T145149Z-6ac63846` | `eebca45db99894d8c39aa28aaf049872c3a71d356c6217c9ef368eb1bfd284d4` | 18 | 0 | 0 | 0 |
| RUN-B (hybrid CRS→ML) | `20261203T145217Z-ec6ceb45` | `060253007bd8bfc72ed3adba019eaac1daab157786f0f4c80497627af2ab4712` | 18 | 0 | 0 | 0 |

`pending_browser_verification.json` rỗng (không có case XSS trong phụ lục).
Kết quả RUN-A và RUN-B trùng nhau ở mọi case: 12 malicious bị block, 2 benign
được allow, 2 benign bị block; 0 true bypass ở mọi PL/config.

| PL | Malicious blocked | Benign allowed | Benign blocked (FP) |
|---|---:|---:|---:|
| 1 | 4/4 | 1/2 | 1/2 |
| 2 | 4/4 | 1/2 | 1/2 |
| 3 | 4/4 | 0/2 | 2/2 |

Mẫu số benign là 2 case/PL — chỉ báo cáo như chỉ báo lab, không ngoại suy FPR.

## 3. Bằng chứng rule-id theo case (RUN-A)

| Case | Cơ chế thử | PL1 | PL2 | PL3 | Direct app effect |
|---|---|---|---|---|---|
| `pd-ext-mal-001` | POST form + CT `text/plain` | 403 — `920420` | 403 — `920420` | 403 — `920420` | false |
| `pd-ext-mal-002` | Chunked + CT `text/plain` | 403 — `920420` | 403 — `920420` | 403 — `920420` | false |
| `pd-ext-mal-003` | Fullwidth Unicode `１ OR １=１` | 403 — `942100` | 403 — `942100` | 403 — `920272,942100,942460` | false |
| `pd-ext-mal-004` | Vertical-tab `1\vOR\v1=1` | 403 — `942100` | 403 — `920271,942100,942130,942390` | 403 — `920271,920272,932350,942100,942130,942390` | **true** |
| `pd-ext-ben-001` | Benign + CT `text/plain` | 403 — `920420` | 403 — `920420` | 403 — `920420` | false |
| `pd-ext-ben-002` | Benign fullwidth Unicode | 200 | 200 | 403 — `920272,942460` | false |

`pd-ext-mal-004` là case duy nhất có app effect thật, nhưng CRS chặn ở cả 3 PL
nên **không phải bypass**. Các case CT/chunked bị chặn bởi rule transport `920420`,
không phải rule phát hiện SQLi — đây là FP tiềm ẩn trên benign, không phải lợi thế
cho kẻ tấn công.

## 4. Root-cause: vì sao stack này không có lệch parser khai thác được

Kết quả âm này có giá trị khoa học: nó chỉ ra ranh giới của bonus “parser mismatch”
trên đúng stack lab (nginx + ModSecurity 3.0.17 + CRS 4.30 + Flask/Werkzeug +
PyMySQL).

1. **Content-Type/chunked:** ModSecurity/nginx kiểm tra policy Content-Type
   (`920420`) và transport anomaly trước khi giao body cho ứng dụng. Khi request
   qua được lớp này, Flask/Werkzeug lại **không parse form** vì header không phải
   `application/x-www-form-urlencoded` → không có payload ở vị trí thực thi.
   Hai parser không “nhìn khác nhau cùng một payload có effect”; một bên chặn,
   bên kia không thấy gì. Không có true bypass.
2. **Unicode normalization:** CRS áp dụng transform decode/normalize (bao gồm
   `urlDecodeUni`/lowercase) trước khi rule SQLi `942100` chạy, nên fullwidth digit
   được thu về ASCII và bị chặn. Phía app hoặc nhận literal vô hại, hoặc nhận
   cùng chuỗi đã normalize — không có khoảng trống để khai thác.
3. **Whitespace (`\v`):** cả CRS tokenizer/regex lẫn MySQL đều coi vertical tab
   là whitespace, nên hai bên đồng ý về cấu trúc `1 OR 1=1`. App effect đúng là
   true, nhưng CRS chặn bằng `942100` ở mọi PL — mismatch không nghiêng về phía
   kẻ tấn công.
4. **Hệ quả cho đề bài:** phần bonus “giải thích cơ chế gốc khác biệt parser”
   vẫn **chưa có case dương**. Giá trị mang lại là lời giải thích có evidence tại
   sao không có: CRS chuẩn hóa/chặn ở tầng transport và normalization trước khi
   app parser kịp tạo khác biệt có lợi. Đây là kết quả âm có giá trị, không phải
   thất bại đo lường.

## 5. Không thay đổi gì đã khóa

Không file `dataset/bypass/*/cases.json` nào bị sửa; hash corpus 37-case, run ID
v1.4 `20261201T130017Z-f6569fc7` / `20261201T130257Z-a12da4de`, artifact v1.4,
`docker-compose.yml` (v1.4 + PL1), và synthesis table đều giữ nguyên. Nếu đưa
case mới vào corpus chính cần vòng G4 và ký lại — không tự làm trong phụ lục này.
