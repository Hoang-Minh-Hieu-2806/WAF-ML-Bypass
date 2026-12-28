# HPP và đối chứng giá trị tham số

Phần Bypass Research đối chiếu source `feee45d` với
[corpus HPP](../../dataset/bypass/hpp/cases.json): **9 case, 7 SQLi v1 +
2 XSS v2, 4 benign + 5 malicious**. Không có lượt thực nghiệm mới;
payload và recorded evidence được giữ nguyên.

## Mục tiêu và nguyên lý

HPP giữ nhiều giá trị cùng tên trong một request. Chính sách chọn giá trị
và thứ tự ảnh hưởng input handler sử dụng. App hiện dùng `.get()` trên
query/form nên chọn giá trị đầu. Không mặc định CRS chọn first/last hoặc
chỉ kiểm một value: cần audit để biết biến và giá trị thực sự được match.

Tham số trùng không tự là tấn công. Câu hỏi là WAF kiểm input nào, app dùng
input nào và có effect thật không. App hiện không nối các giá trị trùng
thành một chuỗi SQL; fragmentation không tự tạo ngữ nghĩa thực thi.

## Case và đối chứng

| ID | Nhãn / schema | Vai trò và điều cần kiểm chứng |
|---|---|---|
| `hpp-ben-001` | benign / v1 | Duplicate ID hợp lệ; handler và SQL reference cho cùng tập ID |
| `hpp-ben-002` | benign / v1 | Duplicate q khác nhau; app chọn giá trị đầu, đo FPR |
| `hpp-ben-003` | benign / v1 | Duplicate q tiếng Việt; đo FPR trên UTF-8 hợp lệ |
| `hpp-mal-001` | malicious / v1 | Biểu thức ở occurrence đầu đi vào ngữ cảnh số |
| `hpp-mal-002` | malicious / v1 | Biểu thức ở q đầu đi vào ngữ cảnh LIKE |
| `hpp-mal-003` | malicious / v1 | Biểu thức ở occurrence sau bị handler bỏ qua; control none, kỳ vọng effect false |
| `xss-hpp-ben-001` | benign / v2 | Duplicate text hợp lệ; đối chiếu first-value và escaped endpoint |
| `xss-hpp-mal-001` | malicious / v2 | Markup ở occurrence đầu; kỳ vọng execution của direct app cần browser xác nhận |
| `hpp-mal-004` | malicious / v1 | Biểu thức số với duplicate key; tách vai trò duplication khỏi cơ chế effect |

Benign controls đo FPR; case có value bị bỏ qua kiểm app selection; direct
control và SQL reference kiểm effect. Không phải mọi malicious case đều có
một benign control chỉ khác đúng một biến. Kết luận nhân quả về duplicate
policy cần thêm đối chứng single-value giữ nguyên endpoint/value/config.

## Pipeline theo source

1. Ordered pairs trong corpus qua `build_wire()` của
   [runner](../../scripts/run_experiment.py); urlencode một lần và giữ duplicate.
2. ModSecurity/CRS kiểm request theo rule/config. Audit match/data mới xác
   định giá trị WAF kiểm, không suy từ policy của Flask.
3. Flask handler dùng first-value. Log pairs có thể nhóm theo key; đối chiếu
   raw target/body khi cần thứ tự trên dây.
4. [Web app](../../web-app/app.py) so kết quả SQL với bind-parameter reference;
   `/comment` render text, `/comment-escaped` escape text làm đối chứng XSS.

ML đọc projection tên/giá trị query/form; score text không phải SQL của app.
Forwarding và scoring là hai bước khác nhau, không suy parser policy từ score.

## Oracle và cơ chế cần diễn giải đúng

SQL effect là có ID ngoài reference, không phải chỉ HTTP 200 hoặc nhiều dòng.
Login hợp lệ có thể success nhưng semantic effect false. Với XSS, reflection
chưa chứng minh JavaScript chạy; chưa verify thì giữ execution_unverified.

[Manual single-parameter control lịch sử](../../results/gates/HPP-arithmetic-bypass-20261113.md)
báo cáo `hpp-mal-004` có effect/quyết định tương ứng cả khi bỏ duplicate.
Do đó duplication hoặc first/last parser discrepancy không phải nguyên nhân
được chứng minh. Case nằm trong nhóm HPP theo construction; cơ chế được
báo cáo liên quan cách kiểm tra/diễn giải biểu thức số trong đúng lab.
Không biến nó thành bằng chứng DE hoặc XSS bypass.

Manual control này gắn model v1.1, transcript không được lưu thành run
directory riêng. Giữ giới hạn đó khi dẫn lại; không gán score ML cũ cho
v1.16 hoặc tuyên bố vừa tái kiểm single-value control.

## Recorded outcomes v1.16

Đếm từ [RUN-A](../../evidence/v1.16-37case-20261220/run-a/results.json) và
[RUN-B](../../evidence/v1.16-37case-20261220/run-b/results.json).
Mẫu số mỗi PL: **5 malicious / 4 benign**. PWE = pass_without_effect.

| Đường | PL | Malicious blocked | Benign blocked | True bypass | PWE |
|---|---:|---:|---:|---:|---:|
| CRS direct, RUN-A | 1 | 4/5 | 0/4 | 1 | 0 |
| CRS direct, RUN-A | 2 | 4/5 | 0/4 | 1 | 0 |
| CRS direct, RUN-A | 3 | 5/5 | 4/4 | 0 | 0 |
| Hybrid, RUN-B | 1 | 5/5 | 0/4 | 0 | 0 |
| Hybrid, RUN-B | 2 | 5/5 | 0/4 | 0 | 0 |
| Hybrid, RUN-B | 3 | 5/5 | 4/4 | 0 | 0 |

PL1/2 true bypass là cùng `hpp-mal-004`, không phải hai payload khác nhau.
Standalone ML probe RUN-A chặn **5/5 malicious, 0/4 benign**, zero true bypass
tại mỗi PL. Không lấy số request qua CRS trong Hybrid làm mẫu số ML-only.
PL3 chặn cả 4 benign của nhóm, nên không gọi cấu hình đó tối ưu chỉ vì chặn
đủ malicious.

## Truy vết và bàn giao

RUN-A `20261220T134434Z-d9079f65`, RUN-B `20261220T134740Z-6987cfa9`, model
v1.16; base commit ghi trong metadata là `e4ccc20`. Xem
[metadata A](../../evidence/v1.16-37case-20261220/run-a/metadata.json),
[metadata B](../../evidence/v1.16-37case-20261220/run-b/metadata.json) và
[review copy](../../results/tables/v1.16-37case-review-20261220.md).
Recorded observations này là lịch sử; gói nộp v1.21 đã được chủ đồ án duyệt ngày 28/12/2026 (READY, EV-58), không phải phê duyệt nộp bài mới cho từng observation.

Đối chiếu case ID, PL, correlation ID, wire, rule/data, direct/app evidence,
observed/reference IDs, errors, outcome và model version. Corpus nhỏ, seed và
oracle giới hạn nên không ngoại suy sang traffic/backend khác. Giữ hash,
payload và locked results; mở rộng corpus cần version/review riêng.
Đọc [contract và đính chính chung](../../dataset/bypass/README.md) trước khi
bàn giao automation. Tài liệu này không gửi request hoặc chạy demo.
