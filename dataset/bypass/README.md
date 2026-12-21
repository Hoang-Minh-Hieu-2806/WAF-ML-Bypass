# Corpus SQLi và XSS cho bốn nhóm kỹ thuật

Phần Bypass Research của Lê Đình Long cung cấp test case, đối chứng và phân
tích parser. Tài liệu đối chiếu source tại `feee45d` với corpus hiện hành và
evidence có sẵn. Không thêm payload, sửa corpus đã khóa hoặc chạy lại lab.

## Inventory hiện hành

Có **37 ID duy nhất: 27 SQLi v1 + 10 XSS v2**, gồm **15 benign + 22 malicious**.
Nhãn input không phải kết luận đã khai thác thành công.

| Technique | SQLi v1 | XSS v2 | Benign | Malicious | Tổng | Tài liệu kỹ thuật |
|---|---:|---:|---:|---:|---:|---|
| hpp | 7 | 2 | 4 | 5 | 9 | [HPP](../../experiments/hpp/README.md) |
| double-encoding | 6 | 2 | 3 | 5 | 8 | [DE](../../experiments/double-encoding/README.md) |
| case-comment | 8 | 3 | 3 | 8 | 11 | [CC](../../experiments/case-comment/README.md) |
| parsing-discrepancy | 6 | 3 | 5 | 4 | 9 | [PD](../../experiments/parsing-discrepancy/README.md) |
| Tổng | 27 | 10 | 15 | 22 | 37 | |

Bảng cũ ghi 26 SQLi/36 tổng hoặc HPP/DE/CC/PD = 11/8/9/9 không mô tả corpus
hiện tại. Audit và run lịch sử giữ nguyên như snapshot, không sửa để giống run mới.

## Schema và cách runner đọc dữ liệu

[docs/interfaces.md](../../docs/interfaces.md) là hợp đồng tích hợp của nhóm.
Repo hỗ trợ hai dạng, nhận diện bằng field `request`, không bằng version
bắt buộc trong JSON. Runner thêm schema_version sau khi nạp.

| Nội dung | SQLi v1 | XSS v2 |
|---|---|---|
| Request | method/path/params/form/headers/transport ở cấp case | Các field HTTP nằm trong request |
| Phân loại | label, technique; thiếu family gốc đầy đủ | label, technique, vuln=xss, family |
| Kỳ vọng | expected_app legacy và optional control | expected_waf_outcome tách expected_app_effect |
| Đối chứng | Direct app và SQL reference oracle | Direct /comment và /comment-escaped |

Params/form là danh sách cặp string có thứ tự. Không collapse thành dict.
Source value không phải raw wire: `build_wire()` trong
[runner](../../scripts/run_experiment.py) dùng urlencode một lần; percent text
trong source được encode thêm để vận chuyển. Không áp raw_query/raw_body của
bộ 36 case trước đây vào contract đang sử dụng.

### SQLi v1 và tên field legacy

`expected_app` nhận executed hoặc blocked, nhưng không phải WAF outcome đo
được. Adapter hiện ánh xạ blocked thành expected_waf_outcome=blocked,
executed thành allowed. Đây là tương thích lịch sử, không chứng minh một
malicious case phải được WAF cho qua.

Adapter đặt expected_app_effect=none khi benign, khi legacy value là blocked
hoặc control="none"; malicious còn lại thành executed. Direct SQL control
hợp lệ cần không sql_error và semantic_effect bằng kỳ vọng đã chuẩn hóa.
Không suy effect chỉ từ label hoặc việc thiếu control.

| Field/policy | Ý nghĩa |
|---|---|
| control="none" ở v1 | Kỳ vọng không có effect trong SQL direct oracle; input vẫn có thể mang nhãn malicious |
| transport="chunked" | Đường qua WAF/ML dùng chunked; direct control của runner vẫn dùng standard transport |
| HTTP 200, không SQL error | Chưa đủ chứng minh effect; cần observed/reference row IDs |

Không đổi tên trường hoặc migration schema trong một lượt viết tài liệu.
Nếu cần mở rộng contract, thực hiện review tích hợp riêng.

### XSS v2 và oracle

XSS có **4 benign + 6 malicious**. Family hiện đếm được:

| Family | Số case |
|---|---:|
| xss.tag | 3 |
| xss.event | 1 |
| xss.encoding | 2 |
| xss.case-comment | 1 |
| benign.html | 1 |
| benign.lt | 2 |

Technique mô tả nhóm dựng request; family mô tả cơ chế/nội dung để phân nhóm.
Family do adapter suy ra cho SQLi legacy không phải family metadata độc lập.
Expected_waf_outcome là giả thuyết WAF, expected_app_effect là kỳ vọng direct
app: executed/not_executed/none. Benign luôn có effect none. WAF expectation
blocked có thể đi cùng direct app expectation executed.

Control object chỉ tới /comment-escaped, must_not gồm reflect và execute.
HTTP reflection khác browser execution; chưa có browser verification thì giữ
execution_unverified, không kết luận confirmed XSS bypass.

## Evidence và phạm vi số liệu

- [RUN-A v1.16](../../evidence/v1.16-37case-20261220/run-a/results.json):
  `20261220T134434Z-d9079f65`, CRS direct và standalone ML probe.
- [RUN-B v1.16](../../evidence/v1.16-37case-20261220/run-b/results.json):
  `20261220T134740Z-6987cfa9`, Hybrid CRS → ML.
- [Metadata A](../../evidence/v1.16-37case-20261220/run-a/metadata.json) và
  [metadata B](../../evidence/v1.16-37case-20261220/run-b/metadata.json)
  xác định model/config/corpus; base commit của run là e4ccc20.
- [Review copy](../../results/tables/v1.16-37case-review-20261220.md) vẫn là
  REVIEW REQUIRED; bảng theo technique chỉ đếm lại recorded rows, không tạo
  run mới, thay owner approval hoặc sửa các [locked v1.4 runs](../../results/raw/locked/).

Mỗi run có 111 rows, 37 case × PL1–3. Mỗi PL có 22 malicious và 15 benign.
Dùng mẫu số từng technique trong inventory; không dùng số request tới ML trong
Hybrid làm mẫu số full-corpus ML-only.

Giữ riêng detected, blocked, true_bypass và pass_without_effect. True bypass
SQLi theo runner cần malicious allowed, không SQLi detection và có app effect.
Allowed_detected vẫn phải đọc cùng effect. Không đổi pass_without_effect thành
blocked hoặc bỏ khỏi mẫu số. Không coi SQLi row-ID oracle là oracle mọi loại SQLi.

## Đính chính ghi chú và giới hạn

- hpp-mal-004 thuộc nhóm HPP theo cách dựng request; manual control lịch sử
  báo cáo duplication không phải nguyên nhân quyết định. Xem tài liệu HPP,
  không gán cơ chế từ tên technique hoặc dùng score v1.1 mô tả v1.16.
- DE: đếm lớp mã hóa từ source → runner wire → app parse. Note gọi source là
  wire hoặc khẳng định số lượt CRS transform chưa thay được audit/rule evidence.
  Fixture percent text không tự chứng minh Flask nhận byte UTF-8 lỗi.
- PD: header tên tùy ý không phải thử hoán đổi thứ tự header hay kiểm chứng
  quản lý bộ nhớ. Chunked alone chưa chứng minh parser mismatch khai thác được.
- Benign đo false positive, không bảo đảm WAF không chặn. Nhãn malicious không
  bảo đảm effect trên mọi backend. Các note JSON là ý định case, không phải
  quan sát mới; giữ nguyên bytes đã hash và diễn giải bằng đính chính này.
- Thông tin train v1.1 và overlap v1.4 là lịch sử. Xem
  [MODEL_CARD](../../waf-ml/MODEL_CARD.md) và validity bounds của review copy
  cho v1.16; không suy độc lập train/test từ ID case.

## Kiểm tra offline và bàn giao

```powershell
python dataset/bypass/validate_corpus.py
```

Validator stdlib kiểm những ràng buộc code hiện thực: 27 v1, 10 v2,
4 benign/6 malicious XSS, ID, technique, ordered pairs và enums. Nó không chạy
Flask/MySQL/CRS, không xác nhận SQL/JavaScript execution hoặc mọi giả thuyết WAF.
Tài liệu Long phân tích và dẫn evidence; rule/model/automation và quyết định
chạy lại thuộc các phần việc tương ứng. Không tự sửa kết quả, artifact hoặc
kết luận audit lịch sử trong phạm vi sửa tài liệu này.
