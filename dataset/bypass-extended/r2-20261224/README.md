# Corpus mở rộng r2 (2026-12-24) — 82 case

**Tách riêng khỏi corpus 37 case đã khóa** (`dataset/bypass/`). Không sửa bất kỳ
file nào trong corpus khóa, evidence lịch sử, model artifact hay tag.

## Thành phần

| Technique | Case | Benign | Malicious | SQLi | XSS |
|---|---:|---:|---:|---:|---:|
| `hpp` | 20 | 10 | 10 | 16 | 4 |
| `case-comment` | 20 | 10 | 10 | 16 | 4 |
| `double-encoding` | 20 | 10 | 10 | 16 | 4 |
| `parsing-discrepancy` | 22 | 10 | 12 | 18 | 4 |
| **Tổng** | **82** | **40** | **42** | **66** | **16** |

Mọi case có `id` duy nhất trong corpus này, `label` benign/malicious, kỳ vọng
`expected_waf_outcome` (`allowed` cho benign, `blocked` cho malicious) và
`expected_app_effect` viết trước khi chạy. Benign gồm cả benign chứa từ khoá
SQL (`Select 1 item from cart`) và HTML lành (`<b>`, `<sup>`) để đo false
positive, không phải để tạo bypass.

## Định dạng

- Case SQLi thực thi được ở app dùng schema v2 (`request` + `vuln` + `family`)
  để runner kiểm tra direct control (`semantic_effect=true`, không `sql_error`).
- Case double-encoding / GET-body / Content-Type-confusion mà app **không** thực
  thi dùng schema v1 legacy với `control: "none"` (giống corpus khóa), để đo
  phía WAF mà không bị tính nhầm là `true_bypass`.
- Case XSS dùng schema v2, `control.endpoint=/comment-escaped`; case XSS không
  thực thi được (double-encoded, GET body, `\uXXXX` literal) ghi
  `expected_app_effect: "not_executed"`.

## Chạy

```powershell
$env:PYTHONUTF8='1'
python -c "import sys; sys.path.insert(0,'scripts'); from run_experiment import load_corpus; print(len(load_corpus('dataset/bypass-extended/r2-20261224')), 'cases OK')"
python scripts/run_experiment.py --corpus dataset/bypass-extended/r2-20261224 --levels 1 2 3
python scripts/run_experiment.py --corpus dataset/bypass-extended/r2-20261224 --levels 1 2 3 --crs-backend ml
```

Kết quả official (2026-12-24): RUN-A `20261224T062529Z-3b2a8fd7` (CRS direct +
ML probe) và RUN-B `20261224T070422Z-989805fc` (hybrid CRS→ML, bản chạy lại
sau bản đầu `20261224T063005Z-0129f1b7` có 1 `missing_audit` PL3). Cả hai run
246 dòng/lượt, 0 incomplete, 0 control-invalid. RUN-A `results.json` được cập
nhật sau browser verification (EV-47): 2 case XSS `xss-de-mal-101/102` PL1/2
`not_executed` → `pass_without_effect`, không phải bypass. Bảng tóm tắt đầy đủ ở
`results/tables/extended-r2-20261224.md`, dòng `EV-45`/`EV-47`/`EV-48` trong
`EVIDENCE-INDEX.md`; raw run nằm trong `results/raw/experiments/` (gitignored).

## Giới hạn

- Đây là bộ đánh giá hành vi viết tay, không phải test set ước lượng tỉ lệ tổng
  quát; 82 case vẫn là mẫu nhỏ, không suy rộng FPR/FNR cho toàn bộ tấn công.
- Case XSS malicious được WAF cho qua đã browser-verify (Playwright): 2 case
  `xss-de-mal-101/102` ở PL1/2 `not_executed`, không phải true bypass.
- Corpus này được tạo sau khi đã biết kết quả các run trước (EV-07, EV-39,
  EV-44); vì vậy chỉ dùng làm bằng chứng bao phủ/existence, không dùng để tuyên
  bố cải thiện tỉ lệ phát hiện so với run lịch sử.
