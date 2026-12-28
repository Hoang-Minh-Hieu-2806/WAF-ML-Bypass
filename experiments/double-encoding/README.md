# Double encoding và ranh giới giải mã

Phân tích source `feee45d` và [corpus DE](../../dataset/bypass/double-encoding/cases.json):
**8 case, 6 SQLi v1 + 2 XSS v2, 3 benign + 5 malicious**.
Không thêm payload hoặc thực hiện lượt network/browser mới.

## Mục tiêu và các tầng dữ liệu

Câu hỏi là percent text qua những lớp nào, WAF và app dùng cùng giá trị hay
không, và request được cho qua có effect thật không. Phải phân biệt source
value, wire, app selected value và SQL/HTML context.

`params` không phải raw query. `build_wire()` của
[runner](../../scripts/run_experiment.py) dùng urlencode một lần. Với giá
trị nguồn S, app URL parser thường phục hồi chính S; không tự decode tiếp
mọi percent sequence bên trong S. Ví dụ trung tính: source `%61lice` được
encode percent sign để gửi, rồi app query parse nhận lại `%61lice`.

Handler hiện không gọi URL decoder bổ sung trên q/text. Trong LIKE, `%` vẫn
là wildcard; percent text không đồng nghĩa vô nghĩa trong mọi SQL context.
Seed và SQL reference vẫn cần thiết để xác nhận effect.

CRS transform phụ thuộc từng rule/config/version. Không suy số lượt
urlDecodeUni từ tên case, HTTP 403 hoặc một rule ID. Kết luận về WAF cần
effective config, rule file và audit match/data tương ứng.

## Case và đối chứng

| ID | Nhãn / schema | Vai trò và kỳ vọng theo corpus/source |
|---|---|---|
| `de-ben-001` | benign / v1 | Percent literal trong q; benign control cho FPR trên mã hóa lặp |
| `de-ben-002` | benign / v1 | Percent text của ký tự số và văn bản thường; benign control |
| `de-mal-001` | malicious / v1 | Biểu thức có quote ở dạng percent literal; control none |
| `de-mal-002` | malicious / v1 | Thêm mức percent text trong source; control none, kỳ vọng SQL effect false |
| `de-mal-003` | malicious / v1 | Percent encoding sâu hơn; control none |
| `de-mal-004` | malicious / v1 | Percent text mô tả UTF-8 overlong; control none |
| `xss-de-ben-001` | benign / v2 | Markup vô hại ở dạng percent text; app effect none |
| `xss-de-mal-001` | malicious / v2 | Markup mã hóa lặp; app effect not_executed, có escaped control |

Benign đo FPR, SQL direct oracle kiểm inert input; escaped control/browser
kiểm XSS ở các mức khác nhau. Không coi mọi mutation malicious đã được
chứng minh tương đương ngữ nghĩa thực thi với baseline hiệu lực. Corpus
hiện không có baseline_id/raw-body schema của bộ 36 case trước đây.

## Đính chính ghi chú và oracle

Note cũ đôi chỗ gọi source value là wire; runner còn URL-encode một lần.
Fixture `de-mal-004` chứa percent text, không tự chứng minh Flask nhận byte
UTF-8 lỗi rồi tạo replacement character. Xem raw target và selected value
của run; không sửa note JSON đã được hash để điều chỉnh diễn giải.

SQL control none hợp lệ khi không SQL error và không có ID ngoài reference.
Nếu một run khác có effect, phải ghi expectation mismatch và điều tra; không
dùng nhãn control để phủ nhận quan sát. Reflection XSS khác execution;
not_executed chỉ áp dụng case/config/PL đã verify.

Không kết luận DE không thể bypass mọi WAF/backend. Kết luận ở đây chỉ áp
dụng các fixture/parser và record được dẫn; việc handler không decode thêm
chưa mô tả pipeline transform của toàn bộ WAF.

## Recorded outcomes v1.16

Nguồn [RUN-A](../../evidence/v1.16-37case-20261220/run-a/results.json) và
[RUN-B](../../evidence/v1.16-37case-20261220/run-b/results.json).
Mỗi PL có **5 malicious / 3 benign**; PWE = pass_without_effect.

| Đường | PL | Malicious blocked | Benign blocked | True bypass | PWE |
|---|---:|---:|---:|---:|---:|
| CRS direct, RUN-A | 1 | 2/5 | 0/3 | 0 | 3 |
| CRS direct, RUN-A | 2 | 2/5 | 0/3 | 0 | 3 |
| CRS direct, RUN-A | 3 | 5/5 | 3/3 | 0 | 0 |
| Hybrid, RUN-B | 1 | 4/5 | 0/3 | 0 | 1 |
| Hybrid, RUN-B | 2 | 4/5 | 0/3 | 0 | 1 |
| Hybrid, RUN-B | 3 | 5/5 | 3/3 | 0 | 0 |

Standalone ML probe RUN-A chặn **4/5 malicious, 0/3 benign** mỗi PL, zero
true bypass. Đây là probe độc lập, không phải chỉ request tới ML trong Hybrid.
RUN-A PL1/2 có PWE ở de-mal-002, de-mal-003, xss-de-mal-001; RUN-B PL1/2
chỉ còn de-mal-003. Chặn thêm các input vốn chưa có effect không đồng nghĩa
ngăn thêm khai thác thành công. Không đổi PWE thành blocked hoặc bỏ mẫu số.

Browser evidence riêng của xss-de-mal-001 trên CRS-only ghi HTTP 200 và
not_executed tại [PL1](../../evidence/v1.16-37case-20261220/browser/crs_only/pl1/evidence.json)
và [PL2](../../evidence/v1.16-37case-20261220/browser/crs_only/pl2/evidence.json).
Không mở rộng kết quả sang case/config/version khác. PL3 chặn cả 3 benign
của nhóm; corpus nhỏ nên không ngoại suy FPR.

## Truy vết và bàn giao

RUN-A `20261220T134434Z-d9079f65`, RUN-B `20261220T134740Z-6987cfa9` dùng
v1.16; metadata ghi base commit e4ccc20. Đọc
[metadata A](../../evidence/v1.16-37case-20261220/run-a/metadata.json),
[metadata B](../../evidence/v1.16-37case-20261220/run-b/metadata.json) và
[review copy](../../results/tables/v1.16-37case-review-20261220.md) cùng nhau.
Các observations này là lịch sử; gói nộp v1.21 đã được chủ đồ án duyệt ngày 28/12/2026 (READY, EV-58), không phải phê duyệt mới cho từng observation.

Ghi riêng source/wire/selected input, query hoặc HTML context, audit rule/data,
errors, direct-control effect và browser status theo correlation ID. Không
decode/re-encode tùy ý khi bàn giao. Giữ corpus hash/seed/config và model
identity; lịch sử v1.4 không trộn với v1.16. Xem
[contract và inventory](../../dataset/bypass/README.md) cho schema và giới
hạn validator. Tài liệu không chạy lại lab hoặc sửa dữ liệu đã khóa.
