# Parsing discrepancy và ranh giới nguồn dữ liệu

Phân tích source `feee45d` và
[corpus PD](../../dataset/bypass/parsing-discrepancy/cases.json): **9 case,
6 SQLi v1 + 3 XSS v2, 5 benign + 4 malicious**. Không thêm case, đổi payload
hoặc chạy demo/network/browser; các bảng là đếm lại evidence đã ghi.

## Mục tiêu và nguyên lý

Parsing discrepancy là khác biệt trong cách các lớp phân tích cùng request.
Trong fixture này, cần xem query/body, Content-Type và transport. Việc WAF
và app có thể thấy khác nhau chưa chứng minh tồn tại khác biệt khai thác
được; phải có effect tại vị trí handler thực sự sử dụng.

Theo [source app](../../web-app/app.py), `/search` đọc q từ query và
`/comment` đọc text từ query. Body form của GET không được hai handler dùng,
dù Flask hoặc WAF có thể parse nó. Không nói chung rằng Flask luôn bỏ qua
mọi GET body. `/login` dùng JSON truthy hoặc form; `text/plain` không khiến
body form text tự trở thành request.form.

## Case và đối chứng

| ID | Nhãn / schema | Vai trò và giới hạn |
|---|---|---|
| `pd-ben-001` | benign / v1 | Query bình thường với custom header; baseline, không phải phép hoán đổi header |
| `pd-ben-002` | benign / v1 | ID hợp lệ với custom header khác; không chứng minh memory safety hoặc mọi header ordering |
| `pd-ben-003` | benign / v1 | Form credential hợp lệ trên đường chunked; benign transport control |
| `pd-mal-001` | malicious / v1 | Form login trên đường chunked; direct control dùng standard transport |
| `pd-mal-002` | malicious / v1 | Form body trong GET /search, query không có q; control none |
| `pd-mal-003` | malicious / v1 | Form text gửi dưới Content-Type text/plain; control none |
| `xss-pd-ben-001` | benign / v2 | HTML/formatting text vô hại trong query; benign markup control |
| `xss-pd-ben-002` | benign / v2 | Văn bản so sánh có dấu ngoặc; đối chiếu escaped endpoint |
| `xss-pd-mal-001` | malicious / v2 | Markup ở GET form body, không ở query mà /comment đọc; expected not_executed |

Control none của SQLi chỉ có nghĩa effect dự kiến false và không SQL error.
Body tồn tại hoặc mang nhãn malicious không chứng minh handler dùng body đó.
Đăng nhập đúng credential có thể success nhưng vẫn không có semantic effect.

## Dựng request và direct control

[Runner](../../scripts/run_experiment.py) giữ ordered pairs, URL-encode query
và form rồi gửi theo method/header đã khai báo. Đường qua WAF/ML dùng
`deliver()` để chọn standard hoặc chunked. Ngược lại, direct control dùng
`send()` với standard transport, cả khi corpus khai báo chunked.

Do đó, direct control của pd-mal-001 chứng minh nội dung có effect trên app
qua transport chuẩn; nó chưa chứng minh backend trực tiếp xử lý raw chunked
giống hệt đường qua proxy. Phân tích transport cần bằng chứng của từng hop,
không suy endpoint HTTP của Flask nhận nguyên framing từ client.

Với pd-mal-002, q thiếu ở query nên handler lấy default; form-body không
được ghép vào query handler. Với pd-mal-003, app dùng credential rỗng khi
JSON/form không được chọn. Không mô tả đây là payload đã parse rồi bị DB
từ chối nếu source thực tế chưa đưa nó vào SQL.

## Oracle và evidence cần đối chiếu

Giữ method, raw target/body, Content-Type, transport, query/form pairs,
giá trị được handler dùng, correlation ID và direct reference. SQLi cần
observed/reference IDs và sql_error; WAF cần rule/data và blocking layer.
XSS cần reflection/escaped control và browser status riêng theo config/PL.

Các assertion trong note về WAF body processor là giả thuyết tới khi được
audit/config/rule tương ứng hỗ trợ. HTTP 200 không chứng minh parser thống
nhất; HTTP 403 cũng chưa chứng minh SQLi detection nếu là protocol policy.
Không có positive exploitable mismatch trong một tập nhỏ không có nghĩa
mọi kiểu request của stack đều đã được kiểm chứng.

## Recorded outcomes v1.16

Nguồn [RUN-A](../../evidence/v1.16-37case-20261220/run-a/results.json) và
[RUN-B](../../evidence/v1.16-37case-20261220/run-b/results.json).
Mỗi PL có **4 malicious / 5 benign**; PWE = pass_without_effect.

| Đường | PL | Malicious blocked | Benign blocked | True bypass | PWE |
|---|---:|---:|---:|---:|---:|
| CRS direct, RUN-A | 1 | 4/4 | 0/5 | 0 | 0 |
| CRS direct, RUN-A | 2 | 4/4 | 1/5 | 0 | 0 |
| CRS direct, RUN-A | 3 | 4/4 | 2/5 | 0 | 0 |
| Hybrid, RUN-B | 1 | 4/4 | 0/5 | 0 | 0 |
| Hybrid, RUN-B | 2 | 4/4 | 1/5 | 0 | 0 |
| Hybrid, RUN-B | 3 | 4/4 | 2/5 | 0 | 0 |

Standalone ML probe RUN-A chặn **4/4 malicious, 0/5 benign** mỗi PL, zero
true bypass. Không dùng ML fields có mẫu số nhỏ hơn của Hybrid thay probe.
Không suy mọi parser discrepancy đã được giải quyết từ việc bốn malicious
trong nhóm bị chặn. False positives vẫn tăng ở PL2/PL3.

## Phụ lục mở rộng và giới hạn

[Phụ lục PD sau G3](../../results/tables/parsing-discrepancy-extended-20261203.md)
mô tả sáu case riêng, model/config lịch sử và các lần thử bị loại. Không
gộp chúng vào 9 case PD hoặc 37 case đã khóa. Corpus phụ được ghi ở thư mục
ignored; sự có mặt của một số recorded results không bảo đảm clone có đủ
đầu vào để tái lập toàn bộ phụ lục.

Phụ lục có giá trị phân tích kết quả âm nhưng không thay thế evidence v1.16.
Không copy những khẳng định tổng quát về mọi parser/normalization từ phụ
lục sang kết luận cho toàn stack hoặc mọi request trong bản hiện tại.

## Truy vết và bàn giao

RUN-A `20261220T134434Z-d9079f65`, RUN-B `20261220T134740Z-6987cfa9` dùng
v1.16, base commit e4ccc20. Xem
[metadata A](../../evidence/v1.16-37case-20261220/run-a/metadata.json),
[metadata B](../../evidence/v1.16-37case-20261220/run-b/metadata.json) và
[review copy](../../results/tables/v1.16-37case-review-20261220.md).
Gói nộp v1.21 đã được chủ đồ án duyệt ngày 28/12/2026 (READY, EV-58); observations lịch sử này giữ nguyên, không phải phê duyệt mới. Giữ payload/hash/result; thay đổi schema hoặc
case cần review/version riêng. Xem [contract chung](../../dataset/bypass/README.md)
cho cách đọc legacy expected_app và giới hạn validator.
