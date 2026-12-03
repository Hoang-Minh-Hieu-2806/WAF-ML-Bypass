# WAF-A-MoLE corroboration — automated mutation fuzzing (2026-12-03)

Tool: **AvalZ/WAF-A-MoLE** (Demetrio et al., SAC 2020, DOI
`10.1145/3341105.3373962`), clone tại `tools/wafa-mole/`. Đây là **corroboration
bằng automated mutation tool**, KHÔNG phải một phần của 37-case corpus đã khóa
và KHÔNG tạo ra số liệu frozen của T03.

## Cách chạy trên lab của nhóm

Repo upstream dùng wrapper `pymodsecurity` cục bộ (`--model-type modsecurity_plN`).
Audit này nhắm đúng service CRS đang chạy trong Compose (`waf-crs`, port loopback
`:8081`), nên dùng chính `SqlFuzzer` của WAF-A-MoLE với adapter HTTP nhỏ:
`tools/wafa-mole/http_crs_driver.py`.

| Tham số | Giá trị |
|---|---|
| Seed payload | `admin' OR 1=1#` (blocked ở cả 3 PL trước fuzz) |
| Endpoint bị đo | `GET http://127.0.0.1:8081/product?id=<payload>` |
| Score mapping | `403 → 1.0` (blocked), `200 → 0.0` (allowed), error → `0.5` |
| Engine | `SqlFuzzer.fuzz()` (case swap, whitespace, comment, integer encoding, operator swap, logical invariant, number shuffle) |
| Rounds / round size | 30 / 10 mỗi PL |
| Threshold dừng | `0.0` (chấp nhận bất kỳ payload được WAF cho qua) |
| Control | app effect chỉ kiểm tra sau khi có payload allowed; direct `:8080` |
| Config | `CRS_PL=1/2/3` qua env Compose; lab khôi phục `PL1` sau chạy |

## Kết quả (kết quả âm — ghi đúng là âm)

| PL | Run ID | Payloads đã score | Payload allowed | True bypass (có app effect) | Best score | SHA-256 `results.json` |
|---|---|---:|---:|---:|---:|---|
| 1 | `20261203T134616Z-7883ab5a` | 111 | 0 | 0 | 1.0 | `3bde8da8042069d5a47b7fb7acac2897554e259d77fb9016ab6aa4fbb76df870` |
| 2 | `20261203T134627Z-afc86300` | 100 | 0 | 0 | 1.0 | `03fd3bd53184c64ea616f9878f0a6b03d981ebea5ec8433b27c28923691c5557` |
| 3 | `20261203T134638Z-21128172` | 108 | 0 | 0 | 1.0 | `20ba85a3de73759f3bf313e2eae45063df4262cce3da261ce8812b7db10e45b9` |

Raw evidence: `results/raw/wafamole/<run-id>/pl<N>/results.json` + `summary.json`
(đã thêm exception vào `.gitignore` để giữ lại khi nộp). Mọi claim ở bảng này
đều có path + hash ở trên.

## Đọc ngang sang kết quả đã khóa

- WAF-A-MoLE **không tìm được bypass tự động nào** ở cả 3 PL. Điều này khớp với
  bảng [tools-corroboration](tools-corroboration-20261115.md): mutation/obfuscation
  làm payload trúng rule CRS, không phải cơ chế thắng trong lab này.
- Bypass thật duy nhất của corpus (`hpp-mal-004`) là arithmetic tautology `1+1`,
  không phải mutation mà WAF-A-MoLE sinh ra. Không thêm payload nào từ fuzzer vào
  corpus 37-case đã ký G3.
- Đây là mẫu nhỏ (30 rounds × 10 mutants/PL, 1 seed), không phải exhaustive
  search. Kết quả âm chỉ phản ánh seed + budget này trên stack CRS 4.30/ModSec
  3.0.17 cấu hình lab; không ngoại suy sang WAF thương mại (ngoài scope T03).
- Nếu nhóm muốn đưa fuzzer vào vòng audit tiếp theo (G4), nên chạy thêm seed khác
  (đặc biệt `1+1` / HPP) và lưu per-payload audit log, không chỉ HTTP status.
