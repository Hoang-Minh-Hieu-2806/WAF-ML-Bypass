# CRS module — Châu Gia Huy

- Lab riêng Python/SQLite: `python waf-crs/run_baseline.py` (PL1–PL3).
- Đo chặn nhầm với 10 cặp từ khóa tiếng Việt trên SQLite bằng
  `python waf-crs/run_vietnamese_search.py`. [Kết quả theo cặp và ví dụ audit](../results/tables/crs-vietnamese-search-20261204.md).
- Lab nhóm Flask/MySQL: dựng root Compose rồi chạy
  `python waf-crs/run_integrated_smoke.py` (mặc định PL1).
- Cùng image CRS ghim digest, blocking `On`, JSON audit; log/output tách biệt.
- Hướng dẫn: [CRS](../docs/waf-crs.md), [lab tích hợp](../docs/quickstart-lab.md).
- [Báo cáo baseline SQLite](../report/waf-crs-baseline.md) không được dùng như
  kết quả thực nghiệm MySQL; ML API của nhóm hiện vẫn là stub.
