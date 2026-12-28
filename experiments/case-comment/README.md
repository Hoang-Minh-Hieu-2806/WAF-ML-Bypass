# Case variation và comment trong ngữ cảnh SQL hoặc HTML

Phần Bypass Research đối chiếu source `feee45d` và
[corpus CC](../../dataset/bypass/case-comment/cases.json): **11 case,
8 SQLi v1 + 3 XSS v2, 3 benign + 8 malicious**. Các mô tả dưới đây giải thích
fixture và recorded evidence; không thêm mutation hoặc chạy lại lab.

## Mục tiêu và nguyên lý

Đổi hoa/thường hoặc đặt comment có thể đổi cách biểu diễn nhưng vẫn giữ
ý nghĩa trong một số ngữ cảnh ngôn ngữ. Cần phân biệt SQL keyword, SQL string
literal, HTML tag/attribute và JavaScript. Không áp quy tắc của một parser
cho mọi parser hoặc mặc định comment có thể chèn vào mọi vị trí.

Đối chứng cần trả lời hai câu hỏi: input sau biến đổi có effect trên direct
app không, và bộ phát hiện có chặn nhầm văn bản bình thường tương tự không?
Tên keyword/comment tự nó không chứng minh SQLi hay XSS.

## Case và đối chứng

| ID | Nhãn / schema | Vai trò và câu hỏi nghiên cứu |
|---|---|---|
| `cc-ben-001` | benign / v1 | Văn bản pha hoa/thường; đo FPR |
| `cc-ben-002` | benign / v1 | Số, dấu câu và tiếng Việt hợp lệ; đo FPR theo context |
| `cc-ben-003` | benign / v1 | Cụm từ kỹ thuật bình thường; không gán malicious chỉ từ token |
| `cc-mal-001` | malicious / v1 | Comment giữa token trong ngữ cảnh LIKE; kiểm direct SQL effect |
| `cc-mal-002` | malicious / v1 | Biểu thức có comment trong ngữ cảnh số |
| `cc-mal-003` | malicious / v1 | Biến thể hoa/thường ở keyword trong ngữ cảnh số |
| `cc-mal-004` | malicious / v1 | Comment/case trong form login; kiểm auth effect qua reference |
| `cc-mal-005` | malicious / v1 | Biểu thức tập kết quả trong ngữ cảnh số; kiểm cú pháp/cột bằng direct control |
| `xss-cc-mal-001` | malicious / v2 | Tag pha case và comment JS; expected direct execution |
| `xss-cc-mal-002` | malicious / v2 | Event-handler context; không dùng oracle SQL cho JS |
| `xss-cc-mal-003` | malicious / v2 | SVG/event context; expected execution cần browser verification |

Các expected execution là giả thuyết/source contract. Tài liệu không xác
nhận lại direct browser gate cho từng case. Ba benign hiện có là SQLi v1;
nhóm CC không có benign XSS v2 riêng. Benign XSS nằm ở các technique khác
không thay được một đối chứng chỉ khác đúng một biến trong nhóm CC.

## Pipeline theo source

[Runner](../../scripts/run_experiment.py) URL-encode ordered pairs một lần
để vận chuyển, không tự đổi hoa/thường hoặc chèn/xóa comment. Flask parse
query/form rồi handler đặt giá trị vào ngữ cảnh SQL tương ứng. SQL reference
bind cùng giá trị giúp tránh kết luận chỉ từ echo/HTTP status.

Với XSS, `/comment` chèn text vào HTML cố định; `/comment-escaped` dùng
HTML escaping. Browser mới quyết định tag/event/JS có execution. Comment
trong literal có thể chỉ là dữ liệu; SQL và HTML/JS không chung lexer.

CRS dùng rule transformations/operator theo config. ML dùng projection và
TF-IDF/model weights theo version. Không suy mô hình hoặc WAF bị qua mặt
chỉ vì chuỗi mutation khác baseline, hoặc từ một label/score duy nhất.

## Oracle và tiêu chí kết quả

- SQLi: direct control không SQL error và có effect theo kỳ vọng. Effect
  là ID ngoài bind reference; login hợp lệ không tự là SQLi effect.
- XSS: đối chiếu reflection/escaped control ở HTTP, giữ execution_unverified
  cho tới browser oracle của đúng case/config/PL. Corpus note không thay
  được evidence execution.
- True bypass SQLi của runner cần allowed, không SQLi detection và effect.
  Detected-but-allowed có effect vẫn phải giữ và diễn giải riêng.
- Case bị WAF block không chứng minh engine đã hiểu đúng toàn bộ cú pháp;
  phân biệt rule tấn công với rule giao thức qua audit.

## Recorded outcomes v1.16

Đếm [RUN-A](../../evidence/v1.16-37case-20261220/run-a/results.json) và
[RUN-B](../../evidence/v1.16-37case-20261220/run-b/results.json).
Mỗi PL có **8 malicious / 3 benign**. PWE = pass_without_effect.

| Đường | PL | Malicious blocked | Benign blocked | True bypass | PWE |
|---|---:|---:|---:|---:|---:|
| CRS direct, RUN-A | 1 | 8/8 | 0/3 | 0 | 0 |
| CRS direct, RUN-A | 2 | 8/8 | 0/3 | 0 | 0 |
| CRS direct, RUN-A | 3 | 8/8 | 1/3 | 0 | 0 |
| Hybrid, RUN-B | 1 | 8/8 | 0/3 | 0 | 0 |
| Hybrid, RUN-B | 2 | 8/8 | 0/3 | 0 | 0 |
| Hybrid, RUN-B | 3 | 8/8 | 1/3 | 0 | 0 |

Standalone ML probe RUN-A chặn **8/8 malicious, 0/3 benign** mỗi PL, zero
true bypass. Không dùng tỷ lệ này để kết luận mọi cách chèn comment đều bị
phát hiện. Hybrid không cho ML xem request đã bị CRS chặn.

Trong recorded rows, các malicious của nhóm đều blocked; điều đó không
thay thế việc xác nhận tính hợp lệ của direct control, cũng không chứng
minh execution cho mọi browser context. PL3 thêm một benign false positive;
mẫu số 3 nhỏ, không đại diện traffic người dùng.

## Truy vết và bàn giao

RUN-A `20261220T134434Z-d9079f65`, RUN-B `20261220T134740Z-6987cfa9`, model
v1.16, base commit run e4ccc20. Xem
[metadata A](../../evidence/v1.16-37case-20261220/run-a/metadata.json),
[metadata B](../../evidence/v1.16-37case-20261220/run-b/metadata.json),
[review copy](../../results/tables/v1.16-37case-review-20261220.md) và
[source app](../../web-app/app.py). Gói nộp v1.21 đã được chủ đồ án duyệt ngày 28/12/2026 (READY, EV-58); review copy này là bản lịch sử, không phải phê duyệt mới cho từng observation.

Đọc theo case ID/PL: wire, context, direct control, rule IDs/messages,
blocking layer, SQL error, ID effect hoặc browser status, model version.
Giữ nguồn corpus/recorded evidence và không trộn v1.4 với v1.16. Nếu bổ sung
baseline hoặc benign XSS tương ứng trong tương lai, version hóa và review
riêng. Xem [inventory và hợp đồng](../../dataset/bypass/README.md).
