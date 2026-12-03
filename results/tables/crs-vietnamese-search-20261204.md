# CRS chặn nhầm từ khóa tìm kiếm tiếng Việt ở PL nào?

Ngày 04/12/2026 (giờ Việt Nam), nhóm từ khóa có dấu bị chặn 0/10 ở PL1, 0/10 ở PL2 và 10/10 ở PL3 trong lab SQLite. Chín cặp chuyển từ cho qua sang chặn khi thêm dấu ở PL3. Cặp còn lại bị chặn ở cả hai dạng, với rule khớp khác nhau.

| PL | Bản không dấu bị chặn | Bản có dấu bị chặn | Thêm dấu chuyển từ cho qua sang chặn | Thêm dấu chuyển từ chặn sang cho qua |
|---|---:|---:|---:|---:|
| 1 | 0/10 | 0/10 | 0/10 | 0/10 |
| 2 | 1/10 | 0/10 | 0/10 | 1/10 |
| 3 | 1/10 | 10/10 | 9/10 | 0/10 |

## Ví dụ đọc khi bảo vệ

Ở PL3, `ban phim` nhận HTTP 200 và có bản ghi ở ứng dụng. Với `bàn phím`, audit ghi rule `920272` khớp `ARGS:q`, rồi `949110` ghi tổng điểm 10. Ngưỡng inbound là 5. WAF trả 403 và backend không ghi nhận mã request tương ứng. Hai lượt có hậu tố mã `pl3-2-plain` và `pl3-2-accented` trong [bảng 60 quan sát](crs-vietnamese-search-20261204.csv).

Riêng `man hinh` khớp `932236` trên `ARGS:q` ở PL2 và PL3, tổng điểm 5. Bản `màn hình` qua PL2 và bị chặn ở PL3 với `920272`, tổng điểm 10. Trong 10 bản có dấu ở PL3, audit của cả 10 đều ghi `920272`. Ba cụm `sạc dự phòng`, `đèn bàn` và `ổ cứng` còn khớp `942460`, tổng điểm ghi nhận là 13. Ô điểm trống trong CSV biểu thị audit không ghi tổng điểm.

## Cách đo và tái lập

- Nền repo `7a89729`. ModSecurity 3.0.17, connector nginx 1.0.4, OWASP CRS 4.30.0, Docker Compose 5.8.1. Mỗi lần chạy dùng Compose project riêng, hai cổng loopback và log riêng. Runner đọc PL blocking, PL detection và ngưỡng 5 trong cấu hình CRS đã render trước mỗi vòng.
- [Corpus](../../waf-crs/vietnamese-search.json) gồm 10 cặp cố định, không lấy mẫu ngẫu nhiên. Bản có dấu dùng Unicode NFC. Bản đối chứng bỏ dấu, gồm cả chuyển `đ` thành `d`. Cả hai dùng cùng endpoint `GET /search`, tham số `q` và cách URL-encode UTF-8. Mã request riêng cho phép ghép log theo từng lượt.
- Đối chứng trực tiếp đạt 20/20. Backend trả 200, đọc đúng nguyên văn từng giá trị, không có lỗi SQL và không ghi tác động SQL ngoài dự kiến. Qua WAF, cả 60/60 lượt có đủ bằng chứng để phân loại. Một lượt chặn cần HTTP 403, audit có quyết định `949110` và không có bản ghi ứng dụng cùng mã. Một lượt cho qua cần HTTP 200, trạng thái audit tương ứng và backend nhận đúng từ khóa.
- Từ thư mục gốc repo, khi Docker Desktop Linux Engine đang chạy, thực hiện `python waf-crs/run_vietnamese_search.py`. Runner tạo thư mục kết quả mới và dọn stack riêng sau khi chạy. Phép đo chỉ bao phủ mười cặp trên handler SQLite và cấu hình CRS trên.

## Dữ liệu lần chạy

Run ID `20261203T173218Z-6fea3bad` dùng giờ UTC. Thư mục cục bộ `results/raw/crs-vietnamese/20261203T173218Z-6fea3bad/` chứa `controls.json`, `rows.csv`, `summary.json`, `metadata.json`, ba bản cấu hình CRS, `waf/audit.log` và `backend/app.jsonl`. Git theo dõi bản CSV bên cạnh báo cáo. Thư mục raw tuân theo chính sách ignore hiện có của repo.

SHA-256 của CSV gốc là `4a51f2675b29d531bda6db21dd041209926e78f566c65c2e3c610608e7ca9caf`.
