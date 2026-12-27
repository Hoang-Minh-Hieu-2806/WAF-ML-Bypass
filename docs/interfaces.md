# Interfaces — hợp đồng tích hợp (Hiếu chốt, cả team tuân thủ)

> Thay đổi 3 contract dưới đây phải qua review nhóm. Cấm sửa chồng lấp sai thư mục sở hữu.

## 1. Test-case JSON (Long sở hữu payload, Hoàng auto chạy)

`dataset/bypass/<technique>/*.json`, `experiments/<technique>/` đọc cùng schema:

```json
{
  "id": "hpp-001",
  "technique": "hpp | double-encoding | case-comment | parsing-discrepancy",
  "label": "benign | malicious",
  "method": "GET",
  "path": "/search",
  "params": [["q", "' OR 1=1--"], ["q", "second-value"]],
  "form": [["username", "alice"], ["password", "lab-only"]],
  "headers": {},
  "expected_app": "executed | blocked",
  "note": "WAF thấy gì vs App thực thi gì"
}
```

`params` và `form` là **danh sách cặp có thứ tự**, giữ nguyên duplicate key và thứ
tự xuất hiện — HPP và parsing discrepancy không biểu diễn được ở dạng JSON object
nên runner không được collapse thành dict. GET dùng `params`, POST dùng `form`;
trường không dùng để `[]`. `label` phục vụ tính metrics. Schema này khớp corpus CRS
(`waf-crs/*.json`) — khác duy nhất là corpus CRS bọc trong `request`.

`scripts/run_experiment.py` (Hoàng) phải dựng raw query/body đúng thứ tự cặp,
gửi y nguyên `method/path/params/form/headers`,
ghi `results/raw/*.csv|json` gồm: `waf decision, http status, app behavior, rule id, ml {label,score}`.

## 2. Log format (so audit.log vs app log)

* `web-app`: giữ stdout `TIMESTAMP [web-app] METHOD /path ...` và `SQL: ...`;
  thêm JSONL tại `logs/application/integrated/app.jsonl` với `case_id`,
  raw target/body, parsed pairs, SQL, observed/reference row IDs, `sql_error`,
  `semantic_effect`, HTTP status. Client truyền `X-Lab-Case-ID`; direct control
  có hậu tố `-direct`. `/healthz` kiểm tra DB, không ghi vào corpus log.
* `waf-crs` (Huy): JSON audit tại `logs/waf/integrated/audit.log`;
  blocking cần HTTP 403 + rule `949110` + không có app record tương ứng.
  SQLi detection dùng `942xxx`; rule match khác với quyết định chặn.
* Mỗi experiment phải đối chiếu được: `request -> CRS decision -> ML decision -> app behavior`.

## 3. ML scoring + enforcement API (Hoàng ML implement, Hiếu deploy)

```text
POST http://waf-ml:5001/score        (nội bộ)
POST http://localhost:8082/score    (từ host)
Content-Type: application/json
{"text": "<raw query/payload>"}
->
{"label": "benign|malicious", "score": 0.0-1.0, "model_version": "lr-tfidf-3cls-1.21"}
GET /health -> {"status":"ok","model_version":"..."}
```

Model triển khai lần đầu 25/10/2026 (lịch sử) là `lr-tfidf-1.0` (`TF-IDF char n-gram + LogisticRegression`, đã bỏ `stub-0.1`); model đang serve hiện tại là `lr-tfidf-3cls-1.21` (owner override 27/12/2026; Gate 5 fail của eval 480 case được công bố — `results/v121/AUDIT-v121.md`); `lr-tfidf-3cls-1.19` là phiên bản gate-passing gần nhất (25/12/2026, lịch sử). Fallback regex chỉ dùng khi artifact không nạp được. JSON keys của `/score` được giữ nguyên.

Các route ứng dụng (`/search`, `/product`, `/login`) trên port ML là enforcement
proxy (merge 26/10/2026, từ `feature/ml-enforcement-report-audit`). Proxy chấm
cùng model — `score >= ML_THRESHOLD` trả 403, request còn lại
được forward nguyên raw query/body tới `ML_BACKEND`. Response có
`X-ML-Decision`, `X-ML-Score`, `X-ML-Model-Version`; evidence JSONL nằm tại
`logs/waf-ml/integrated/ml.jsonl`. Duplicate parameters không bị dựng lại.

## 4. Ranh giới thư mục

* Hiếu: `docker-compose.yml`, `docker/*/Dockerfile`, `docker/db/init/`, `.env.example`, `docs/*`.
* Huy: `waf-crs/` (rule, `crs-setup.conf`, PL1-3).
* Hoàng ML: `waf-ml/app.py`, `waf-ml/requirements.txt`, `dataset/raw|processed/`.
* Long: `dataset/bypass/`, `experiments/`.
* Hoàng auto: `scripts/run_experiment.py`, `results/`.
* Tool tấn công (`WAF-A-MoLE`, `sqlmap`) chỉ ở `scripts/requirements-attack.txt`, không vào compose.

## 5. CRS baseline và smoke corpus

Runner CRS dùng `request.method/path/params/form`; `params` và `form` là danh
sách cặp theo thứ tự, bảo toàn duplicate keys. Từ 19/10 mục 1 dùng cùng dạng cặp
nên runner nhóm chỉ cần adapter bóc lớp `request` khi đọc corpus CRS, không ép
danh sách cặp thành JSON object khi thử HPP. Runner hiện đo CRS và ML enforcement
end-to-end trên cùng direct-control oracle.

`semantic_effect` trên MySQL là có user ID ngoài kết quả query bind-parameter
tham chiếu trên cùng connection. SQL error/echo/HTTP 200 không đủ chứng minh
bypass. True bypass của CRS dùng tiêu chí được cho qua + không có SQLi detection
+ semantic effect. Lưu riêng detected/blocked/reached/effect để có thể báo thêm
tiêu chí blocking-based nếu định nghĩa rõ.

## 6. Dataset expansion sources/licenses (04/12/2026)

| Nguồn | License | Family metadata | Dùng trong v1.8 |
|---|---|---|---|
| `T03-self-generated-v18` (`waf-ml/dataset_expansion.py`) | Tạo nội bộ cho nghiên cứu học thuật phi thương mại | Có, do generator định nghĩa rõ (`self.sqli.*`, `self.xss.*`, `self.benign.*`) | Có |
| `SecLists@master`, `Fuzzing/Databases/SQLi/Generic-SQLi.txt`, `Fuzzing/Databases/SQLi/sqli.auth.bypass.txt`, `Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt` | MIT, `https://github.com/danielmiessler/SecLists/blob/master/LICENSE` | Có theo category/file của nguồn (`seclists.sqli.generic`, `seclists.sqli.auth_bypass`, `seclists.xss.jhaddix`) | Có, giữ attribution + hash file gốc |
| HTTP CSIC 2010 | Research/fair-use, không rõ điều khoản phân phối | Không có family thật, chỉ normal/anomalous | Không; loại vì không đủ điều kiện family-disjoint |

Mọi dòng append trong v1.8 có `source` + `family`; dữ liệu v1.4 giữ nguyên.

v1.13 (09/12/2026) bổ sung 8 file SecLists khác (cùng MIT) dưới
`dataset/raw/candidate-sources-20261204/seclists/`, mỗi file một family
`seclists.*`; hash từng file nằm trong `metrics.json.source_sha256` của
`waf-ml/artifacts/v1.13/`. v1.14 (12/12/2026) mở rộng lên 21 file SecLists
(cap 300 dòng/family để cân bằng lớp), hash trong `waf-ml/artifacts/v1.14/`.
v1.16 (13/12/2026) thêm 5 file SQLi sqlmap + 2 family benign tự sinh và cân
bằng đúng 736 dòng/lớp; hash trong `waf-ml/artifacts/v1.16/`.
v1.17–v1.19 bổ sung JSON-escape SQLi, XSS evasion và benign counterexamples; artifact/hash
trong `waf-ml/artifacts/v1.17/`–`v1.19/`. v1.19 được owner promote làm phiên bản chính/đang serve
ngày 25/12/2026 (lịch sử) sau v1.19b (320 case mixed SQLi+XSS, 160 malicious/160 benign) đạt 5 gate
preregistered; đây là phiên bản gate-passing gần nhất và là lịch sử sau owner override v1.21
(`results/v119b/AUDIT-v119b.md`). v1.20 (400 case) fail Gate 3, không promote.
v1.21 (480 case mixed, 240 malicious/240 benign) pass gate 1–4 và 6 nhưng **fail Gate 5** (15 row
invalid/incomplete do timeout hạ tầng/log hỏng, không phải lỗi hành vi model); owner override
27/12/2026 chốt v1.21 làm phiên bản chính/đang serve với Gate 5 fail được công bố; xem
`results/v121/AUDIT-v121.md` và `results/v121/PROMOTION-20261227.md`.

## 7. Hash evidence trong report

Lỗi lặp lại: file JSON ghi ở chế độ text trên Windows dùng CRLF, còn blob Git
chuẩn hoá về LF; `Get-FileHash` trên working tree vì vậy cho hash khác blob đã
commit, còn `.joblib` nhị phân thì trùng. Hash trong report phải là hash của
bytes cuối cùng được commit, không phải object Python đang có trong RAM.

Quy trình: sau khi mọi file evidence đã ghi xong (ghi JSON với `newline="\n"` để
disk và blob cùng LF), `git add` chúng, rồi gọi
`waf-ml/report_hashes.py::verify_and_write_hashes(file_paths, ref=":") -> dict`
(CLI: `python waf-ml/report_hashes.py <path...> [--ref HEAD]`). Hàm băm file đã
đóng trên đĩa, đối chiếu với blob Git; nếu disk khác blob thì raise, phải sửa
line endings rồi stage lại. Paste dict trả về vào bảng/report, commit report sau
cùng. Không gõ hash tay từ biến hay working tree chưa đối chiếu.
