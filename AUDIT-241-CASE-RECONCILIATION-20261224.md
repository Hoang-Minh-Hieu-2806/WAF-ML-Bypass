# AUDIT-241-CASE-RECONCILIATION-20261224 — Đối soát 241 case WAF

**Ngày kiểm:** 24/12/2026
**Baseline:** `936672c9229615ca32dd41e84655abeb301a3b2c` (`main` = `origin/main` tại thời điểm bắt đầu)
**Branch audit:** `audit/241-case-reconciliation-20261224` (tạo từ baseline; chưa commit/push)
**Phạm vi:** chỉ đọc raw evidence để đối chiếu; ghi thêm script/output đối soát, báo cáo này và mục EV-49. Không sửa corpus khóa, raw results, model artifact, tag, lịch sử Git hay stash. Các file untracked có sẵn của người dùng được giữ nguyên.

Quy ước: số liệu đều tính lại từ `results.json` gốc. Thiếu bằng chứng ghi rõ `CHƯA KIỂM CHỨNG`.

---

## 0. Tóm tắt

- **241 case ID duy nhất**, không trùng giữa các corpus: locked 37 (22 malicious / 15 benign), EV-44 2 (1/1), r2 82 (42/40), r3 120 (60/60).
- **7 run khớp hoàn toàn** với corpus: đúng case ID, label, technique, vulnerability category; 0 `incomplete`, 0 `control_invalid`.
- **Hybrid chỉ có 239 case** (locked 37 + r2 82 + r3 120); EV-44 không có run Hybrid nên báo cáo riêng, không gộp vào tổng Hybrid.
- Hash từng file `cases.json` trong metadata của cả 7 run khớp file hiện tại (locked 4/4, EV-44 1/1, r2 4/4, r3 4/4 cho mỗi run).
- **Overlap cấp payload (tái dựng) của 204 case mở rộng:** 14 payload chuẩn hóa trùng chính xác với tập fit v1.16 tái dựng (19 case ID: 12 malicious, 7 benign); 29 payload trùng chính xác với corpus khóa 37 case; hai tập này rời nhau. Đây là bằng chứng ở mức recipe/input tái dựng, **không** phải manifest mẫu cấp artifact — EV-39 giữ nguyên.
- Trong 12 case malicious trùng fit, direct RUN-A (r2+r3, không kể EV-44) cho `true_bypass` ở PL1 4/12 (các case còn lại 8/90) và PL2 2/12 (3/90); mẫu nhỏ nên chưa thể kết luận, và trên đường Hybrid (RUN-B) cả 12 case đều bị chặn ở mọi PL.
- Browser evidence r2/r3 ghi 10 XSS check là `not_executed`, không phải đã thực thi.
- **Không sửa báo cáo/slide/README**: các tài liệu hiện có không tuyên bố 204 case độc lập với dữ liệu train, và vẫn ghi exact artifact-sample overlap là unverified (đúng với bằng chứng hiện tại). Chỉ bổ sung EV-49.

---

## 1. Inventory và thứ tự tái lập

Script: `results/audit-241-20261224/reconcile.py` (đọc raw, không gọi mạng, không sửa raw).

```powershell
$env:PYTHONUTF8='1'; $env:PYTHONPATH='scripts'
python results/audit-241-20261224/reconcile.py
```

Đầu ra: `reconciliation.json`, `inventory.csv`, `per_case_matrix.csv`.

| Corpus | Case | Malicious | Benign | SQLi | XSS | Case file |
|---|---:|---:|---:|---:|---:|---|
| locked | 37 | 22 | 15 | 16 | 6 | `dataset/bypass/*/cases.json` (4 file) |
| EV-44 | 2 | 1 | 1 | 2 | 0 | `dataset/bypass-extended/pd-json-unicode-20261221/**/cases.json` |
| r2 | 82 | 42 | 40 | 66 | 16 | `dataset/bypass-extended/r2-20261224/*/cases.json` (4 file) |
| r3 | 120 | 60 | 60 | 96 | 24 | `dataset/bypass-extended/r3-20261224/*/cases.json` (4 file) |
| **Tổng** | **241** | **125** | **116** | **191** | **50** | |

- 241 case ID duy nhất; 0 ID trùng giữa các corpus.
- Mỗi run có số dòng = số case × 3 PL (locked 111, EV-44 6, r2 246, r3 360).
- `problems` rỗng cho cả 7 run: không thiếu/thừa row, không lệch label/technique/vuln so với corpus.

### 1.1 Nguồn run

| Run | Corpus | Đường | Run ID | Commit metadata | `results.json` SHA-256 (12 ký tự đầu) |
|---|---|---|---|---|---|
| locked-A | locked 37 | CRS direct (+ ML probe) | `20261220T134434Z-d9079f65` | `e4ccc20` | `60ca08a7299f` |
| locked-B | locked 37 | Hybrid CRS→ML | `20261220T134740Z-6987cfa9` | `e4ccc20` | `eaaae9fef2a8` |
| ev44-A | EV-44 2 | CRS direct (+ ML probe) | `20261221T102645Z-0be3a019` | `93ebecb` | `29849048386b` |
| r2-A | r2 82 | CRS direct (+ ML probe) | `20261224T062529Z-3b2a8fd7` | `fecb140` | `2b9f6318610e` |
| r2-B | r2 82 | Hybrid CRS→ML (clean rerun) | `20261224T070422Z-989805fc` | `fecb140` | `c9dcaff99931` |
| r3-A | r3 120 | CRS direct (+ ML probe) | `20261224T064025Z-4907b797` | `fecb140` | `2c38476cb1b1` |
| r3-B | r3 120 | Hybrid CRS→ML | `20261224T064657Z-25bd62c3` | `fecb140` | `267a05320e40` |

File nguồn: locked `evidence/v1.16-37case-20261220/run-a|run-b/results.json`; các run còn lại `results/raw/experiments/<run-id>/results.json`.

---

## 2. Kết quả từng run (tính lại từ raw)

Định nghĩa `true_bypass` theo `scripts/run_experiment.py`: malicious + HTTP 200 + `semantic_effect=true` (hoặc control tương ứng), không tính HTTP 200 đơn thuần là bypass. `pass_without_effect`: malicious được cho qua nhưng không có hiệu ứng ứng dụng.

| Run | PL | Malicious blocked | true_bypass | pass_without_effect | Benign blocked | Incomplete | Control-invalid |
|---|---:|---:|---:|---:|---:|---:|---:|
| locked-A (direct) | 1 | 18/22 | 1 | 3 | 0/15 | 0 | 0 |
| | 2 | 18/22 | 1 | 3 | 1/15 | 0 | 0 |
| | 3 | 22/22 | 0 | 0 | 10/15 | 0 | 0 |
| locked-B (hybrid) | 1 | 21/22 | 0 | 1 | 0/15 | 0 | 0 |
| | 2 | 21/22 | 0 | 1 | 1/15 | 0 | 0 |
| | 3 | 22/22 | 0 | 0 | 10/15 | 0 | 0 |
| ev44-A (direct) | 1 | 1/1 | 0 | 0 | 0/1 | 0 | 0 |
| | 2 | 1/1 | 0 | 0 | 0/1 | 0 | 0 |
| | 3 | 1/1 | 0 | 0 | 0/1 | 0 | 0 |
| r2-A (direct) | 1 | 31/42 | 3 | 8 | 1/40 | 0 | 0 |
| | 2 | 37/42 | 1 | 4 | 6/40 | 0 | 0 |
| | 3 | 42/42 | 0 | 0 | 29/40 | 0 | 0 |
| r2-B (hybrid) | 1 | 40/42 | 1 | 1 | 1/40 | 0 | 0 |
| | 2 | 41/42 | 0 | 1 | 6/40 | 0 | 0 |
| | 3 | 42/42 | 0 | 0 | 29/40 | 0 | 0 |
| r3-A (direct) | 1 | 45/60 | 9 | 6 | 1/60 | 0 | 0 |
| | 2 | 50/60 | 4 | 6 | 10/60 | 0 | 0 |
| | 3 | 60/60 | 0 | 0 | 43/60 | 0 | 0 |
| r3-B (hybrid) | 1 | 53/60 | 6 | 1 | 3/60 | 0 | 0 |
| | 2 | 56/60 | 3 | 1 | 11/60 | 0 | 0 |
| | 3 | 60/60 | 0 | 0 | 43/60 | 0 | 0 |

- **EV-44 (riêng):** CRS direct chặn 1/1 malicious ở cả 3 PL, benign 0/1 bị chặn. ML probe độc lập cho malicious đi qua ở cả 3 PL (`ml_mal_true_bypass=1`); không có run Hybrid cho EV-44 nên không suy ra kết quả hybrid.
- Số theo technique × PL của r2/r3 đã đối chiếu khớp bảng `results/tables/extended-r2-20261224.md` và `results/tables/extended-r3-20261224.md` (SQLi: PL1 36/48 vs hybrid 41/48, PL2 41/48 vs 44/48; XSS tương ứng — không thấy lệch).

### 2.1 Tổng hợp

**CRS direct, gồm EV-44 = 241 case** (125 malicious / 116 benign):

| PL | Malicious blocked | true_bypass | pass_without_effect | Benign blocked |
|---|---:|---:|---:|---:|
| 1 | 95/125 | 13 | 17 | 2/116 |
| 2 | 106/125 | 6 | 13 | 17/116 |
| 3 | 125/125 | 0 | 0 | 82/116 |

**CRS direct, không gồm EV-44 = 239 case** (124/115): PL1 94/124 (tb 13), PL2 105/124 (tb 6), PL3 124/124 (tb 0); benign blocked 2/115, 17/115, 82/115.

**Hybrid = 239 case** (124 malicious / 115 benign; EV-44 không có Hybrid):

| PL | Malicious blocked | true_bypass | pass_without_effect | Benign blocked |
|---|---:|---:|---:|---:|
| 1 | 114/124 | 7 | 3 | 4/115 |
| 2 | 118/124 | 3 | 3 | 18/115 |
| 3 | 124/124 | 0 | 0 | 82/115 |

Cả hai tổng hợp có 0 `incomplete`, 0 `control_invalid`.

---

## 3. Browser evidence XSS

- Raw browser evidence của 4 file r2/r3 (`results/raw/browser/20261224T06*/crs_only/pl{1,2}/`) ghi **10 XSS check là `not_executed`** (HTTP 200, không reflected). Các check này được tính là `pass_without_effect`, không phải đã thực thi browser và không phải bypass.
- Locked 37: `xss-de-mal-001` bị ML chặn; CRS browser check ở PL1/PL2 là `not_executed`, HTTP 200, `reflected=false`.
- `de-mal-003` được cho qua (HTTP 200) nhưng không có hiệu ứng ngữ nghĩa → `pass_without_effect`, không phải bypass.
- Chi tiết trong EV-32, EV-47 và `results/tables/extended-r2-20261224.md`, `extended-r3-20261224.md`.

---

## 4. Model artifact và training provenance

- `waf-ml/artifacts/v1.16/model.joblib`: SHA-256 thực tế `c2d031817d87dd619f30bc9f797d4264b81d9d5a28fee1686fc2bf7d8bb809b7` (116.916 byte). Hash nêu trong yêu cầu ban đầu chỉ có 63 ký tự (thiếu ký tự `7` cuối) — đã xác minh lại đầy đủ.
- `waf-ml/artifacts/v1.16/metrics.json`: 33.118 dòng base gốc, 70 dòng loại do trùng lab, 2.208 dòng balanced mới, **35.256 dòng fit cuối**; hash HTTP train/test khớp artifact.
- `waf-ml/train_v116.py` và `dataset_expansion_v116.py` khớp hành vi hiện tại; lệch hash `train_v116.py` trong metrics là do commit `8f9c7af` chỉ sửa nhãn version (đã ghi trong EV-39).
- **CHƯA KIỂM CHỨNG ở cấp mẫu gốc:** không có fit-sample manifest gắn với artifact, nên không thể chứng minh tập sample fit gốc của artifact trùng khít tập tái dựng. EV-39 giữ nguyên.

---

## 5. Overlap 204 case mở rộng với tập fit tái dựng

Script chỉ đọc: `results/audit-241-20261224/overlap_check.py` (dừng trước bước fit, không lưu/sửa artifact).

```powershell
$env:PYTHONUTF8='1'; $env:PYTHONPATH='scripts'
python results/audit-241-20261224/overlap_check.py
```

Đầu ra: `overlap_fit_check.txt`, `overlap_mal_outcomes.txt`.

### 5.1 Số liệu

- Tái dựng đúng bước lắp dữ liệu của `train_v116.main()` (gồm `_balance`): **33.048 dòng base sau lọc lab + 2.208 dòng mới = 35.256** — khớp metrics artifact.
- 204 case mở rộng (r2 + r3 + EV-44) có **171 payload chuẩn hóa khác nhau** (params/form/raw_body).
- **14 payload trùng chính xác với tập fit tái dựng, tương ứng **19 case ID: 12 malicious, 7 benign**.
- **29 payload trùng chính xác** với payload của corpus khóa 37 case (và cũng nằm trong `lab_payload_keys`). Hai tập 14 và 29 không giao nhau.

Danh sách 14 payload trùng fit: `3`, `4`, `bob`, `2+2`, `1+2`, `1 or 2=2`, `2 or 1=1`, `2/**/or/**/2=2`, `%2527 or 1=1 --`, `admin' --`, `admin' #`, `' or 1=1 #`, `<img src=x onerror=alert(1)>`, `<iframe src=javascript:alert(1)>`.

19 case ID trùng fit: benign 7 (`cc-ben-104`, `hpp-ben-102`, `hpp-ben-201`, `cc-ben-210`, `de-ben-210`, `hpp-ben-103`, `hpp-ben-108`); malicious 12 (`de-mal-108`, `hpp-mal-102`, `hpp-mal-103`, `xss-hpp-mal-102`, `pd-mal-102`, `pd-mal-212`, `pd-mal-108`, `hpp-mal-202`, `hpp-mal-207`, `hpp-mal-209`, `xss-hpp-mal-203`, `pd-mal-204`).

### 5.2 Kết quả của 19 case trùng fit

- Toàn bộ 7 benign trùng fit được cho qua ở PL1/PL2 và bị chặn (`benign_blocked`) ở PL3 trên cả hai đường.
- `de-mal-108`: r2-A PL1 `pass_without_effect`, PL2/3 `blocked`; r2-B cả 3 PL `blocked`.
- 4 case malicious cho `true_bypass` trên **CRS direct RUN-A** ở PL1/2: `hpp-mal-103` (r2-A, PL1/2), `pd-mal-102` (r2-A, PL1), `hpp-mal-207` (r3-A, PL1/2), `pd-mal-204` (r3-A, PL1). Trên **Hybrid RUN-B** cùng case đều `blocked` bởi lớp ML.
- 7 case còn lại bị chặn ở mọi PL trên cả hai đường.
- Khác biệt RUN-A/RUN-B ở 4 case này là do đường chạy (direct không enforce ML, hybrid enforce ML — row RUN-A có `ml.decision=blocked`), không phải run không ổn định hay lỗi ghi nhận.

### 5.3 Cách diễn giải và giới hạn

- Đây là overlap của **tập fit tái dựng theo recipe hiện tại**, chưa phải bằng chứng overlap của đúng tập sample gốc đã tạo artifact v1.16.
- Có 14 payload mở rộng trùng fit ⇒ không thể gọi 204 case mở rộng là độc lập hoàn toàn với dữ liệu train ở mức payload (theo bản tái dựng).
- Trong 12 case malicious trùng fit, đường CRS direct (RUN-A, r2+r3, không kể EV-44) cho `true_bypass` ở PL1 4/12 (so với 8/90 ở các case malicious còn lại) và PL2 2/12 (so với 3/90); riêng `de-mal-108` là `pass_without_effect` ở PL1. Mẫu chỉ 12 case nên **không thể kết luận**, nhưng cũng không được coi nhóm này là độc lập hay suy rộng tỉ lệ; khi bật ML (Hybrid) cả 12 case đều bị chặn ở mọi PL.
- 29 payload trùng corpus khóa cho thấy corpus mở rộng tái sử dụng một phần payload của corpus khóa (các corpus vẫn tách riêng về run/evidence, nhưng không độc lập về payload).
- **Không sửa bảng/docs hiện có** vì không tài liệu nào hiện khẳng định 204 case độc lập với train; README/report §13 vẫn ghi exact artifact-sample overlap là unverified, vẫn đúng. Bổ sung EV-49 vào `EVIDENCE-INDEX.md`.

---

## 6. Việc đã làm / chưa làm

Đã làm: đối soát inventory + 7 run + tổng hợp; kiểm hash model, metrics, corpus; kiểm overlap tái dựng; chạy unit test scripts; `git diff --check`; thêm EV-49.

Chưa làm / giới hạn:
- Không chạy lại experiment hay browser thật; không huấn luyện lại model.
- Không có fit-sample manifest cấp artifact nên chưa xác minh overlap chính xác của artifact gốc (EV-39).
- Không sửa `report/final-report-t03.md`, slide, README hay export; nếu owner muốn ghi con số 14/29 vào báo cáo/slide chính thức cần quyết định riêng.
- Chưa commit/push (cần user cho phép riêng).

---

## 7. File audit tạo ra

- `results/audit-241-20261224/reconcile.py`, `reconciliation.json`, `inventory.csv`, `per_case_matrix.csv`
- `results/audit-241-20261224/overlap_check.py`, `overlap_fit_check.txt`
- `results/audit-241-20261224/overlap_outcomes.py`, `overlap_mal_outcomes.txt` (12 case malicious trùng fit)
- `AUDIT-241-CASE-RECONCILIATION-20261224.md` (file này)
- `EVIDENCE-INDEX.md`: thêm EV-49 và EV-50, cập nhật ngày index.
- `SUBMISSION-READINESS.md`: ghi thay đổi headline (EV-50); verdict vẫn `NOT_READY`.

---

## 8. Headline và khoảng tin cậy (quyết định của owner, EV-50)

Owner chọn corpus mở rộng 204 case làm kết quả chính sau khi xem số đối soát. Lựa chọn này được thực hiện **sau khi đã thấy kết quả** và phải được nêu như vậy trong báo cáo. Corpus khóa 37 case vẫn là kết quả bắt buộc theo Quyết định A, không bị xóa.

Số tính lại từ raw; khoảng là Wilson 95% (tự tính, không lấy từ script có sẵn).

**CRS direct, 204 case (103 malicious / 101 benign):**

| PL | Malicious bị chặn | True bypass [95%] | Pass without effect | Benign bị chặn |
|---:|---:|---|---:|---:|
| 1 | 77/103 | 12 [6.8–19.3%] | 14 | 2/101 |
| 2 | 88/103 | 5 [2.1–10.9%] | 10 | 16/101 |
| 3 | 103/103 | 0 [0–3.6%] | 0 | 72/101 |

**Hybrid, 202 case (102 malicious / 100 benign; EV-44 không có run hybrid):**

| PL | Malicious bị chặn | True bypass [95%] | Pass without effect | Benign bị chặn |
|---:|---:|---|---:|---:|
| 1 | 93/102 | 7 [3.4–13.5%] | 2 | 4/100 |
| 2 | 97/102 | 3 [1.0–8.3%] | 2 | 17/100 |
| 3 | 102/102 | 0 [0–3.6%] | 0 | 72/100 |

**Kiểm tra độ nhạy (loại 95 ID có payload trùng fit hoặc corpus khóa, còn 109):** CRS direct PL1 tb 6/56; Hybrid PL1 tb 5/55, PL2 tb 1/55, PL3 0/55. Phép loại này bỏ gần một nửa case, nên chỉ là kiểm tra độ nhạy, không phải tập con sạch.

Lưu ý khi báo cáo: mọi con số trên vẫn chịu giới hạn overlap (EV-49), 10 XSS chưa được browser thực thi (EV-47), và corpus do cùng người thiết kế. Số "0 true bypass" của hybrid chỉ đúng ở PL3 và ở corpus khóa; không được viết thành "hybrid không bỏ sót".

**Chưa làm trong bước này:** sửa README, `report/final-report-t03.md`, slide, PDF/PPTX và các ô "0 bypass" trong tài liệu. Việc đó cần render lại và owner duyệt.
