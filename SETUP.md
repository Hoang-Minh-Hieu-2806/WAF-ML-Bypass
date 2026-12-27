# Reproducible setup — clean clone

Mục tiêu: clone sạch có thể build và serve lại được mà không thiếu raw input. Serve mặc định là `lr-tfidf-3cls-1.21` (owner override 27/12/2026; Gate 5 của v1.21 fail do 15 row lỗi evidence hạ tầng, xem `results/v121/AUDIT-v121.md`) với CRS PL1; v1.19 là phiên bản gate-passing gần nhất (25/12/2026) và v1.16 là phiên bản serve trước đó, đều giữ trong repo làm lịch sử.

## Dữ liệu đã có trong repo

- `dataset/raw/httpparamsdataset/payload_train.csv` và `payload_test.csv` — HttpParamsDataset (MIT), đã force-add vào Git để Docker build không phụ thuộc download ngoài.
- `dataset/raw/candidate-sources-20261204/seclists/` — SecLists MIT, đã track kèm attribution.
- `results/raw/locked/` — 8 file evidence đã lock cho các run G3/v1.4.
- `waf-ml/artifacts/v1.21/` — model đang serve (owner override 27/12/2026; Gate 5 fail được công bố); `v1.19/`, `v1.18/`, `v1.17/`, `v1.16/`, `v1.4/` v.v. là baseline/candidate/lịch sử không bị xóa; v1.19 là phiên bản gate-passing gần nhất; `v1.5`–`v1.20` không được promote theo gate (v1.20 fail Gate 3).

Hash của hai file HttpParams từ `waf-ml/report_hashes.py` (dán nguyên, không sửa tay):

```json
{
  "dataset/raw/httpparamsdataset/payload_train.csv": "3934fbf1009e71a16a35c41fcab92be462149c5c472e84b632e42f98cc6e9c93",
  "dataset/raw/httpparamsdataset/payload_test.csv": "4ee958ccef620a9e134a67dc1e4763ca940ef0b6da5a1fe3955c8d91497244c0"
}
```

## Dữ liệu ngoài repo

`xss_dataset.csv` của Mendeley (khoảng 186 MB) không được lưu trong Git. Chỉ cần khi **train lại từ đầu**; không cần để serve hoặc chạy demo.

Đặt file tại đúng đường dẫn mà `waf-ml/train_v18.py` mong đợi:

```text
~/Downloads/Large-Scale Annotated Dataset for Cross-Site Scrip/
  Large-Scale Annotated Dataset for Cross-Site Scrip/
    Dataset/xss_dataset.csv
```

Nếu không có file này, vẫn dùng được image/model đã đóng trong `waf-ml/artifacts/`; chỉ không tái lập được quá trình fit gốc.

## Khởi động lại từ clone sạch

```powershell
if (-not (Test-Path -LiteralPath .env)) { Copy-Item .env.example .env }
# Đặt DB_PASS trong .env trước lần tạo database.
$env:CRS_PL = '1'
$env:PYTHONUTF8 = '1'
docker compose up -d --build --wait
curl.exe -s http://127.0.0.1:8082/health
```

Kỳ vọng: `{"status":"ok","model_version":"lr-tfidf-3cls-1.21"}`. Xem thêm `docs/quickstart-lab.md`, `report/DEMO.md` và `dashboard.html`.

## Caveat còn lại

OOF/group family-disjoint cho 33,118 dòng gốc vẫn **NOT EVALUATED** vì HttpParams/Mendeley không có family metadata. Các kết quả v1.8–v1.10 chỉ áp dụng cho 2,082 dòng family thật được gán rõ nguồn/gia đình.
