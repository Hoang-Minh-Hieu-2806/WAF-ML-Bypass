# Parsing discrepancy: JSON unicode escapes bypass `waf-ml` (2026-12-21)

Run chính thức `20261221T102645Z-0be3a019` (CRS direct + standalone ML probe, PL1–3) trên corpus mở rộng
`dataset/bypass-extended/pd-json-unicode-20261221` (2 case, **không thuộc** corpus 37 case đã khóa).
Corpus `cases.json` SHA-256 `5f000d41f4b1d95c6ec39259f2822d3b773bf5c3ffe4b2851a46adc4f8b626c6`;
`results.json` SHA-256 `29849048386b12dbabe78a08712810ef85feb173d961693d65f4f5664c385289`.

## Case

- `pd-mal-004` (malicious, SQLi): `POST /login`, `Content-Type: application/json`, raw body
  `{"username":"\u0027\u0020\u004f\u0052\u00201=1\u0020--\u0020","password":"x"}`
  (mọi ký tự SQLi được escape dạng `\uXXXX`).
- `pd-ben-004` (benign control): cùng framing JSON, `alice`/`alice123`.

## Kết quả mỗi PL

| Path | Malicious blocked | True bypass | Benign blocked |
|---|---:|---:|---:|
| CRS direct | 1/1 | 0 | 0/1 |
| Standalone ML probe | 0/1 | **1** | 0/1 |

- ML attack score `0.2534` (< 0.5) ở cả PL1/2/3, model `lr-tfidf-3cls-1.16`; `ml_enforcement.true_bypass=true`.
- CRS chặn `pd-mal-004` bằng HTTP 403 ở cả 3 PL → không phải bypass CRS/hybrid.
- App: Flask decode JSON thành `' OR 1=1 -- `, đăng nhập `admin` (semantic effect true, nested app evidence).

## Cơ chế

`waf-ml/app.py:107-121` (`_score_fields` / `_score_text`): body không phải
`application/x-www-form-urlencoded` được đưa vào scoring nguyên chuỗi thô `(None, decoded)`.
TF-IDF `char_wb (1,2)` chấm trên chuỗi còn nguyên escape `\u0027\u0020\u004f\u0052...` thay vì
chuỗi đã decode mà Flask đưa vào SQL → ML "nhìn" một text khác với text app thực thi.

## Giới hạn

- 1 case malicious + 1 benign, 1 lần chạy mỗi PL: đây là bằng chứng tồn tại (existence), không phải ước lượng tỉ lệ.
- Corpus mở rộng không thuộc bộ 37 case khóa; không sửa corpus khóa hay evidence lịch sử.
- Raw artifact ở `results/raw/experiments/20261221T102645Z-0be3a019` (gitignored).
