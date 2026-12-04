# Dataset expansion T03 — 04/12/2026

**Quyết định của agent: đề xuất KHÔNG promote.** Serve vẫn `lr-tfidf-3cls-1.4`,
`docker-compose.yml` không đổi. Candidate là `waf-ml/artifacts/v1.8/`; quyết định
cuối thuộc chủ đồ án.

## 1. Nguồn đã khảo sát

| Nguồn | Số dòng | Family thật | License | Kết luận |
|---|---:|---|---|---|
| T03 tự sinh (`waf-ml/dataset_expansion.py`) | ~740 sau dedupe | Có, generator định nghĩa rõ `self.sqli.*`, `self.xss.*`, `self.benign.*` | Nội bộ, học thuật phi thương mại | **Dùng** |
| SecLists `Generic-SQLi`, `sqli.auth.bypass`, `XSS-Jhaddix` | 268 + 96 + 110 | Có theo category/file của nguồn | MIT (`LICENSE` trên GitHub) | **Dùng**, giữ attribution + hash |
| HTTP CSIC 2010 | ~61k | Không, chỉ normal/anomalous | Research/fair-use, điều khoản không rõ | **Loại**: không có family thật, license không đủ rõ |

Không bịa family: family của dữ liệu tự sinh đến từ generator, family của SecLists
đến từ tên file/category trong chính nguồn. CSIC không được gán family suy luận.

## 2. Cách tích hợp

- Đọc `build_dataset.py`, `train.py` (`train_combined_external_dataset`,
  `family_counts`, `validate_splits`), bảng promote v1.4 và bảng pseudo-family v1.7
  trước khi sửa.
- Giữ nguyên 33,118 dòng v1.4; chỉ append 1,082 dòng mới sau dedupe theo
  `deduplicate()` (`strip + lower`) của `train.py`.
- Mỗi dòng mới có `source` + `family`; 29 family mới (benign 8 / sqli 10 / xss 11).
- Tổng fit v1.8: **34,200 dòng**.
- License/ghi nguồn đã thêm vào `docs/interfaces.md` mục 6.

## 3. Kết quả v1.8 so với v1.4

Hai loại số liệu được **giữ riêng**, không gộp:

| Loại đánh giá | v1.4 | v1.8 | Ghi chú |
|---|---:|---:|---|
| Family-disjoint OOF, chỉ phần có family thật | không đo được | **0.7994** | `StratifiedGroupKFold(4)`, `family_disjoint=true`, 1,082 dòng mới |
| Full dataset holdout (HttpParams test, không group-disjoint) | 0.9960 | **0.9970** | 10,228 dòng, payload-level |

Per-class family-OOF: benign F1 **0.6729**, sqli **0.8460**, xss **0.8794**.
A1 (macro ≥0.80) **FAIL** (0.7994); A2 **FAIL** ở benign (0.6729 < 0.85).
Ba lần thử: 0.5971 → 0.7119 → 0.7994. Không tinh chỉnh thêm để vượt ngưỡng
bằng 0.0006 — đó sẽ là làm đẹp số liệu.

Artifact/model hashes và chi tiết nguồn nằm trong
`results/tables/v1.8-dataset-expansion-20261204.md` và
`waf-ml/artifacts/v1.8/metrics.json` (model `285b5aba…`, metrics/raw `8df67dc4…`).

## 4. Có giải quyết được "A1–A5 NOT EVALUATED" không?

- **Có một phần**: lần đầu tiên có phép đo family-disjoint OOF thật (không phải
  pseudo-family) trên phần dữ liệu mới có family từ nguồn.
- **Chưa toàn phần**: 33,118 dòng gốc từ HttpParams/Mendeley vẫn không có family
  metadata, nên A1–A5 cho toàn bộ training set vẫn **NOT EVALUATED**.
- Kết quả đo được cũng chưa đạt ngưỡng A1/A2, nên không thể dùng làm bằng chứng
  promote.

## 5. Khuyến nghị

**Không promote v1.8.** Lý do: family-OOF 0.7994 < 0.80 và benign F1 0.6729;
external tăng 0.0010 nhưng không group-disjoint. Nếu muốn tiếp tục, cần thêm
nhiều family benign/XSS có metadata thật và lặp protocol family-disjoint trước
khi xin chủ đồ án quyết định.

## 6. `git diff --stat` thật

```text
 .gitignore                                         |   5 +
 .../seclists/generic-sqli.txt                      | 268 ++++++++++++++++
 .../seclists/sqli-auth-bypass.txt                  |  96 ++++++
 .../seclists/xss-jhaddix.txt                       | 110 +++++++
 docs/interfaces.md                                 |  10 +
 report/dataset-expansion-20261204.md               |  81 +++++
 results/raw/v1.8/metrics.json                      | 336 +++++++++++++++++++++
 results/tables/v1.8-dataset-expansion-20261204.md  |  70 +++++
 waf-ml/artifacts/v1.8/metrics.json                 | 336 +++++++++++++++++++++
 waf-ml/artifacts/v1.8/model.joblib                 | Bin 0 -> 110713 bytes
 waf-ml/dataset_expansion.py                        | 124 ++++++++
 waf-ml/train_v18.py                                | 198 ++++++++++++
 12 files changed, 1634 insertions(+)
```

Không push; diff để chủ đồ án review.
