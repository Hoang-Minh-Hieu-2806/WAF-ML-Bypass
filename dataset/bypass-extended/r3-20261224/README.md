# Corpus mở rộng r3 (2026-12-24) — 120 case

**Tách riêng khỏi corpus 37 case đã khóa và khỏi batch r2/EV-45.** Không sửa
`dataset/bypass/`, `dataset/bypass-extended/r2-20261224/`, evidence lịch sử,
model artifact hay tag.

## Thành phần

| Technique | Case | Benign | Malicious | SQLi | XSS | SHA-256 `cases.json` |
|---|---:|---:|---:|---:|---:|---|
| `hpp` | 30 | 15 | 15 | 24 | 6 | `7aab9e0f30182bfaee68fc84df069bb4aae3f529b77d82dadf03fbc07243a01d` |
| `case-comment` | 30 | 15 | 15 | 24 | 6 | `a8d8eee8e817ab8e5f39be31b01141b5aa6302472f282ac59fe3521c15cfc90f` |
| `double-encoding` | 30 | 15 | 15 | 24 | 6 | `8663d74d5902282bdef132397699ba895dcaad7131e323cb53d72aa025cdf0ea` |
| `parsing-discrepancy` | 30 | 15 | 15 | 24 | 6 | `5fc1df6928ff05ca54a9ca42d74654d389f6096907bdd12249174c92de531751` |
| **Tổng** | **120** | **60** | **60** | **96** | **24** | |

- Case SQLi thực thi được ở app dùng schema v2 (`request` + `vuln` + `family`);
  case double-encoding / GET-body / Content-Type-confusion mà app không thực thi
  dùng schema v1 legacy với `control: "none"`.
- Case XSS dùng schema v2, control `/comment-escaped`; case XSS không thực thi
  được (multi-encoded, GET body, `\uXXXX` literal, sai case tên param) ghi
  `expected_app_effect: "not_executed"`.
- Direct-control probe trước khi chạy official: **120/120 case hợp lệ**
  (0 `control_invalid`).
- Benign gồm query tiếng Việt/tiếng Anh, số, dấu câu, HTML lành, từ khoá SQL
  trong ngữ cảnh bình thường (`From`, `Order by`, `Where`, `select * from cart`)
  để đo false positive; không phải để tạo bypass.

## Chạy

```powershell
$env:PYTHONUTF8='1'
python -c "import sys; sys.path.insert(0,'scripts'); from run_experiment import load_corpus; print(len(load_corpus('dataset/bypass-extended/r3-20261224')), 'cases OK')"
python scripts/run_experiment.py --corpus dataset/bypass-extended/r3-20261224 --levels 1 2 3
python scripts/run_experiment.py --corpus dataset/bypass-extended/r3-20261224 --levels 1 2 3 --crs-backend ml
```

## Kết quả official (2026-12-24)

- RUN-A `20261224T064025Z-4907b797` (CRS direct + ML probe): 360 dòng, 0
  incomplete, 0 control-invalid; CRS true bypass 9 PL1, 4 PL2, 0 PL3; ML-only
  probe true bypass 7 case ở cả 3 PL.
- RUN-B `20261224T064657Z-25bd62c3` (hybrid CRS→ML): 360 dòng, 0 incomplete, 0
  control-invalid; hybrid true bypass 6 PL1, 3 PL2, 0 PL3.
- Bảng đầy đủ: `results/tables/extended-r3-20261224.md`; dòng `EV-46` trong
  `EVIDENCE-INDEX.md`.

## Giới hạn

- Bộ đánh giá hành vi viết tay, mẫu nhỏ; không dùng để ước lượng tỉ lệ tổng
  quát FPR/FNR.
- Tạo sau khi đã biết kết quả các run trước (EV-07, EV-39, EV-44, EV-45); chỉ
  dùng làm bằng chứng bao phủ/existence, không tuyên bố cải thiện so với lịch sử.
- XSS browser-verify (Playwright) cho 3 case CRS cho qua ở PL1/2: tất cả
  `not_executed`, không phải true bypass.
