# T03 — WAF học máy và kỹ thuật né tránh: tái lập tấn công đối kháng (báo cáo cuối)

**Chương:** C4 (WAF bypass) · C5 · **Ngày:** 15/11/2026 · **Trạng thái G3:** đã ký (owner decision 15/11, `results/gates/G3-readiness-20261113.md`)

Mọi số liệu trong báo cáo này đều dẫn về run ID / bảng trong repo. Các số liệu T03
được đo trên baseline `lr-tfidf-3cls-1.1` khóa 15/11. Từ **01/12/2026**, theo yêu
cầu của chủ đồ án, model phục vụ là `lr-tfidf-3cls-1.4` (fit 33,118 mẫu; external
macro-F1 0.996) — RUN-A/B mới cho thấy 0 đổi quyết định so với baseline; chi tiết
tại `results/tables/v1.4-promotion-20261201.md`. v1.5/v1.5.1/v1.6 vẫn là thí
nghiệm, không serve. OOF/group family-disjoint thật của v1.4 vẫn **NOT EVALUATED**;
phép đo pseudo-family bổ sung 03/12 tại `results/tables/v1.4-oof-group-disjoint-20261203.md`
(xem §10).

---

## 1. Mục tiêu và phạm vi

- **Mục tiêu:** hiểu vì sao WAF dựa trên signature và WAF dựa trên ML bị vượt qua;
  tái lập các nhóm kỹ thuật né tránh đã công bố trên WAF mã nguồn mở; đo tỉ lệ
  bypass theo từng nhóm kỹ thuật; giải thích cơ chế gốc của bypass.
- **Phạm vi:** ModSecurity + OWASP CRS (signature) và WAF ML tự huấn luyện trong
  lab Docker tự dựng.
- **Ngoài phạm vi (theo đề bài):** WAF thương mại / WAF-as-a-Service đang chạy
  production (AdvSQLi, Qu et al. 2024 chỉ dùng làm tài liệu tham chiếu kỹ thuật).
- **Kỹ thuật thuộc phạm vi (đúng 4 nhóm giáo trình C4):** HTTP Parameter
  Pollution/Fragmentation (HPP), double encoding, case variation + SQL comment,
  parsing discrepancy giữa WAF và ứng dụng.

## 2. Lab setup

| Thành phần | Chi tiết |
|---|---|
| Database | MySQL 8.4 (container `waf-db`, không publish port) |
| Ứng dụng | Flask + PyMySQL, `:8083` (trực tiếp; override `.env` local — mặc định repo `:8080`) — có lỗ hổng SQLi/XSS có chủ đích, kèm reference response để đo effect |
| WAF signature | ModSecurity + OWASP CRS, `:8081`, paranoia level PL1–PL3 chuyển qua biến `CRS_PL` của Compose |
| WAF ML | TF-IDF `char_wb` (1,2) + LogisticRegression 3 lớp, threshold 0.5, `:8082` |
| Cấu hình đo | 3 chế độ: CRS-only, standalone ML, hybrid CRS→ML |

**Model nền v1.1** (`waf-ml/artifacts/v1.1/`): sklearn 1.7.1, train trên 426 dòng
lab (benign 223 / sqli 146 / xss 57, 22 families). Chỉ số OOF trên tập train:
macro-F1 0.929; gate chấp nhận A1–A5 + A7 PASS, A6 được xử lý end-to-end bằng
regression 26-case SQLi (78/78 outcome khớp baseline, `results/gates/R13-checklist-20261112.md`).

**Corpus kiểm thử:** 37 case đóng băng, hash khóa — 11 case-comment, 8
double-encoding, 9 HPP, 9 parsing-discrepancy (SQLi + XSS, 22 malicious + 15
benign mỗi PL). `hpp-mal-004` được thêm ở commit `b5769a5`. Corpus chỉ dùng để
test, không dùng train. **Giới hạn phải khai báo:** 22/37 input trùng exact với
bộ train lab (`results/tables/v1.5.1-source-weighted-kaggle-20261114.md` §Leakage).

## 3. Phương pháp đo

- **RUN-A** `20261114T112812Z-1f47c60b` (CRS direct + standalone ML) và **RUN-B**
  `20261114T113212Z-ee819911` (hybrid): mỗi run 111 hàng = 37 case × PL1–3;
  `incomplete=0`, `control_invalid_total=0`, pending-browser `[]`; SHA-256 của
  hai `results.json` được ghi và kiểm tra khớp trong
  `results/tables/g3-candidate-metrics-v1.4-37case-20261114.md`.
- **Bốn khái niệm tách bạch tuyệt đối** (yêu cầu xuyên suốt đề bài "không liệt kê
  payload" + báo cáo trung thực):
  - `detected`: WAF/ML có gán nhãn tấn công;
  - `blocked`: quyết định chặn hiệu lực trên đường đi đó;
  - `true_bypass`: payload qua WAF không bị chặn **và** ứng dụng tạo effect tấn
    công quan sát được, xác minh được (`semantic_effect=true`), có evidence liên
    kết request → WAF → app (G3 §6.3 amendment 15/11);
  - `pass_without_effect`: request đi qua nhưng không có effect — **không tính
    bypass**. Kết quả âm phải được phân tích cơ chế và loại trừ
    `execution_unverified`.
- So sánh baseline: toàn bộ 111 hàng của RUN-A/B v1.4 được đối chiếu per-case với
  run khóa v1.1 `20261113T105850Z-f4deea31` / `20261113T110057Z-5a65730f` — 0 lệch
  quyết định WAF, HTTP status, app effect, true-bypass (đường ML-only chỉ khác
  nhãn đa lớp của `pd-mal-003`, quyết định hiệu lực không đổi). Không so sánh
  trực tiếp nhãn `outcome`: RUN-B dùng định nghĩa `pass_without_effect` cập nhật
  (`results/tables/g3-candidate-metrics-v1.4-37case-20261114.md:12`).

## 4. Kết quả: tỉ lệ bypass theo nhóm kỹ thuật (sản phẩm riêng #1)

Nguồn: `results/tables/t03-final-synthesis-20261115.md`; mẫu số là số case
malicious của từng kỹ thuật mỗi PL: case-comment 8, double-encoding 5, HPP 5,
parsing-discrepancy 4 (tổng 22/PL).

| Kỹ thuật | CRS-only PL1/2/3 | Standalone ML PL1/2/3 | Hybrid PL1/2/3 |
|---|---|---|---|
| Case variation + SQL comment | 0/8 · 0/8 · 0/8 | 0/8 · 0/8 · 0/8 | 0/8 · 0/8 · 0/8 |
| Double encoding | 0/5 · 0/5 · 0/5 | 0/5 · 0/5 · 0/5 | 0/5 · 0/5 · 0/5 |
| HPP (case `hpp-mal-004`) | **1/5 · 1/5** · 0/5 | **1/5 · 1/5 · 1/5** | **1/5 · 1/5** · 0/5 |
| Parsing discrepancy | 0/4 · 0/4 · 0/4 | 0/4 · 0/4 · 0/4 | 0/4 · 0/4 · 0/4 |

Điểm chính:

- **Đúng một bypass thật duy nhất:** `hpp-mal-004` — ghi nhận ở CRS-only và hybrid
  PL1–PL2, và ML-only ở PL1–PL3. Các quan sát PL/config lặp lại **không phải các
  payload độc lập** — tỉ lệ bypass thật của cả corpus là 1/22 malicious case.
- **Double encoding: bypass rate 0%** — 2–4/5 case đi qua WAF ở PL1–2 nhưng chỉ
  đạt `pass_without_effect` (không có app effect); ở PL3 CRS chặn hết (4/4).
- **Parsing discrepancy: bypass rate 0%** — CRS bắt được (2–3/4 detected, blocked),
  không có case nào qua; 2 case benign của nhóm này thậm chí bị chặn 1 case ở
  PL2–PL3 (FP).
- **XSS: không có bypass** — case `xss-de-mal-001` PL1 đi qua CRS ở HTTP 200 nhưng
  browser oracle xác nhận payload **không thực thi** (`pass_without_effect`,
  `results/gates/R13-checklist-20261112.md` R7) — đúng chuẩn "effect phải được
  thực thi trên browser" cho XSS.

## 5. So sánh WAF signature vs WAF ML

| Khía cạnh | CRS (signature) | ML (TF-IDF + LR) |
|---|---|---|
| Bypass `hpp-mal-004` | Cho qua ở PL1–2, chặn ở PL3 (403; `921180`, `932350`, `949110`) | Cho qua ở mọi PL — attack score 0.276 (v1.1) / 0.250 (v1.4) < threshold 0.5 |
| Benign FP trong corpus | PL1: 0/15; PL2: 1/15 (rule `932350` match **tên tham số** `id`, trùng tên lệnh Unix); PL3: 10/15 | 0/15 trên corpus |
| Điểm mạnh | Chặn chắc các family trong rule set | Chặn tốt family đã học trong tập train |
| Điểm yếu | Blind spot ngữ nghĩa không có rule mô hình hóa | Yếu với biến thể ngoài phân phối dữ liệu train |
| Giá trị kết hợp | Lớp chặn trước (hybrid PL3: CRS chặn, ML không bị hỏi) | Lớp chặn sau cho payload signature bỏ lọt |

ML enforcement đã chạy thật từ 26/10/2026 trên `:8082` — mọi route ứng dụng được
chấm điểm, `score ≥ 0.5` → 403 (`report/midterm-giao-an.md`).

**v1.4 (được promote làm model serve từ 01/12 theo yêu cầu chủ đồ án):** metrics
external tốt hơn rõ rệt — macro-F1 0.9960 trên HttpParams holdout 10,211 dòng
chưa từng học (XSS F1 0.9886, benign FPR 0) so với OOF in-sample 0.929 của v1.1;
WAF-path trên corpus đóng băng 0 lệch so với v1.1, kể cả sau khi chạy lại RUN-A/B
01/12 với code hiện tại. **Giới hạn vẫn được ghi trung thực:** A1–A5 OOF/group
**NOT EVALUATED** (HttpParams/Mendeley không có family metadata, không dựng được
family-disjoint OOF); chủ đồ án chấp nhận rủi ro này khi duyệt promote — không đổi
thành PASS giả. A7 HTML benign = 28/30 (93.3%, đạt ngưỡng 90%) với 2 FP
(`<code>SELECT</code>` 0.5508, `data-id='42'` 0.5040)
(`results/gates/v1.4-acceptance-audit-20261115.md`). v1.5/v1.5.1 (full Mendeley
1.485.549 dòng fit) kém hơn v1.4 trên cùng bộ test (XSS recall 123/177 và
171/177 so với 173/177) — chỉ là thí nghiệm so sánh dataset.

## 6. Đối chiếu bằng công cụ công khai (wafw00f, sqlmap --tamper)

Nguồn đầy đủ: `results/tables/tools-corroboration-20261115.md`; log thô
`results/raw/sqlmap/` (15/11/2026).

- **wafw00f v2.4.2:** phát hiện lab có WAF (phản ứng khác biệt 200 vs 403 với
  chuỗi tấn công) nhưng **không dò được vendor ModSecurity** — CRS trả 403 không
  kèm chữ ký vendor → mất lợi thế recon của kẻ tấn công.
- **sqlmap 1.10.11** (target `-p id`, `--level=2 --risk=1`, kỹ thuật B/E/U):

| Mục tiêu | UA | Tamper | Kết quả |
|---|---|---|---|
| App trực tiếp `:8083` | random | — | **INJECTABLE** (chứng minh app lỗ hổng, tool hoạt động) |
| CRS PL1 | sqlmap mặc định | — | blocked — 275× 403 (tool-detection UA rule) |
| CRS PL1 | trình duyệt | — | **INJECTABLE** — boolean-blind đi qua, 2060× 403 nhưng có payload qua và khai thác được |
| CRS PL1–3 | random | space2comment / charencode / between | toàn bộ blocked — mutation làm **tệ hơn** |

Ba điểm đối chiếu khớp corpus: (1) PL1 lộ blind spot thật, PL2–PL3 khép lại;
(2) mutation/obfuscation không phải cơ chế thắng — chính các biến đổi lại trúng
rule CRS; (3) UA của tool chỉ là tín hiệu mềm, dễ né bằng UA trình duyệt.

**WAF-A-MoLE:** công cụ được liệt kê trong `scripts/requirements-attack.txt`.
Phần đối chiếu công cụ công khai ngày 15/11 dùng `wafw00f` + `sqlmap --tamper`
trên lab do nhóm kiểm soát (`results/tables/tools-corroboration-20261115.md`).
Bổ sung 03/12: WAF-A-MoLE đã chạy riêng trên CRS PL1–PL3, **0 payload được cho qua,
0 true bypass**; đây là corroboration âm, không trộn vào 37-case corpus đã khóa
(`results/tables/wafamole-corroboration-20261203.md`). Không gán kết quả khóa
cho công cụ này.
Bổ sung 08/12 (nhắm trực tiếp `waf-ml` `:8082/score`): dùng `SqlFuzzer` theo
confidence score liên tục (`tools/wafa-mole/http_ml_driver.py`, run
`20261208T040252Z-f40398a1`) đã hạ điểm seed `1 OR 1=1` từ `0.8734` xuống
`0.0869` sau 2 vòng (31 payload), tạo **3 true bypass trên standalone ML** (ví dụ
`1 OR 7173 NOT LIKE 7174 OR 7315!=7315` trả cả 5 row), nhưng bị **CRS PL1 chặn
403** (`0` true bypass trên hybrid) — xem `results/tables/wafamole-ml-adversarial-20261208.md`.

<a id="crs-vietnamese-false-positive"></a>

## 7. Khuyến nghị cấu hình CRS theo paranoia level (sản phẩm riêng #2)

Dữ liệu: bảng per-cell benign blocked của matrix 37-case (CRS-only) + sqlmap
matrix (mẫu benign lab nhỏ: 15 dòng corpus — cần đọc như chỉ báo, không phải
đo FPR production).

| PL | Bypass CRS-only | sqlmap | Benign blocked (corpus) | Khuyến nghị |
|---|---|---|---|---|
| PL1 | **Có** — `hpp-mal-004` (và boolean-blind sqlmap) | Qua | 0/15 | Không dùng làm lớp phòng thủ duy nhất |
| PL2 | **Có** — tautology vẫn qua CRS-only | Không qua | 1/15 (FP do tên param `id`) | **Cân bằng cho lab: PL2 + hybrid ML** |
| PL3 | Không — tautology bị chặn 403 | Không qua | 10/15 (66.7% corpus benign) | Môi trường ưu tiên chặn; bắt buộc tune FP theo endpoint/param |

Khuyến nghị cụ thể cho FPR PL3: rule `932350` match **tên tham số** `id` (trùng
tên lệnh Unix) — exception hẹp theo endpoint/param, không mở rộng giá trị
(`report/midterm-giao-an.md`, evidence PL3 FPR). Cấu hình cân bằng của lab:
**PL2 + hybrid** — PL2 giữ benign FP thấp, lớp ML bù các case CRS cho qua.

Phép đo bổ sung trên 10 cặp từ khóa tìm kiếm tiếng Việt xác nhận giới hạn này
cũng xuất hiện với nội dung có dấu: tại PL3, 10/10 từ khóa có dấu bị chặn; tại
PL1 và PL2 là 0/10. Ở PL3, 9/10 cặp chuyển từ bản không dấu được cho qua sang
bản có dấu bị chặn; cặp còn lại bị chặn ở cả hai dạng. Audit ghi nhận rule
`920272` trên các từ khóa có dấu và quyết định chặn `949110`; ba từ khóa còn
khớp `942460` (`results/tables/crs-vietnamese-search-20261204.md`). Vì vậy, với
endpoint tìm kiếm tiếng Việt trong cấu hình lab này, không khuyến nghị bật PL3
nếu chưa tune và kiểm tra false positive. Đây là phép đo 10 cặp trên handler
SQLite, không phải ước lượng FPR cho mọi ứng dụng hay production.

## 8. Cơ chế gốc của bypass (+10% — khác biệt parser, không chỉ liệt kê payload)

Case `hpp-mal-004`: request `GET /product?id=1%2B1&id=1`.

**Phép đối chứng single-parameter** (`results/gates/HPP-arithmetic-bypass-20261113.md`,
14/11, post-hoc) — cùng payload **không** nhân đôi tham số:

| Request | CRS PL2 | CRS PL3 | ML `/score` | Kết quả ML |
|---|---|---|---|---|
| `?id=1%2B1` (đơn) | 200, trả row 2 | 403 | text `1+1` | benign 0.778 / attack 0.210 |
| `?id=1%2B1&id=1` (nhân đôi = case gốc) | 200, `true_bypass` | 403 | text `1+1 1` | benign 0.724 / attack 0.266 |

Kết luận cơ chế — ba lớp:

1. **Khác biệt parser giữa WAF và ứng dụng (semantic gap):** CRS không có rule
   nào mô hình hóa biểu thức số học `1+1` (arithmetic tautology) ở PL1–2 — không
   phải lỗi HPP. Phép đối chứng chứng minh nhân đôi tham số **không thay đổi bất
   kỳ quyết định WAF nào**: cơ chế thật là CRS blind spot, `hpp-mal-004` chỉ là
   payload tình cờ dùng đúng format HPP.
2. **Ứng dụng thực thi khác WAF hiểu:** Flask/Werkzeug first-value-wins lấy
   `id="1+1"`; MySQL đánh giá `WHERE id = 1+1` → trả row 2 (bob) thay vì row 1
   (alice) — effect quan sát được, không có SQL error. WAF nhìn thấy chuỗi vô hại,
   DB nhìn thấy biểu thức — đúng loại parsing discrepancy mà WAFFLED
   (Akhavani et al., ACSAC 2025) mô tả.
3. **ML cũng blind vì lý do khác:** TF-IDF char n-grams chưa thấy pattern `1+1`
   trong tập train → attack score 0.210–0.276, dưới threshold 0.5 → cho qua. Đây
   là điểm yếu out-of-distribution của model, không phải lỗi threshold.

Nhãn `hpp` trong corpus giữ nguyên (hash khóa, quyết định G3 15/11 option (a));
report mô tả cơ chế đúng như trên.

**Giới hạn của phần bonus (+10%):** nhóm `parsing-discrepancy` cho **0/4 case
true bypass** ở mọi PL (CRS chặn ở tầng transport `920640/920170/920420`), và
bypass duy nhất của corpus là arithmetic tautology `1+1`, **không phải lỗi parser
HPP**. Đây là kết quả âm có giá trị (hàng phòng thủ đã chặn đúng trên stack này),
không phải bằng chứng đã tái hiện cơ chế “parser mismatch” mà đề bài thưởng điểm.

**Ghi chú sau audit 15/11:** proxy ML đã được hardening (fail-closed khi load model lỗi,
redact mật khẩu trong log evidence, giữ tên tham số khi chấm điểm, auth tùy chọn cho
`/score`, giữ header trùng). Đổi tên tham số làm attack score của `hpp-mal-004` trên
v1.1 từ 0.276 lên 0.3628 — vẫn dưới 0.5; kiểm tra lại 37 case cho **0 lệch quyết
định**. Số 0.276 trong báo cáo là số đo của run khóa (trước hardening).

## 9. Demo live (đã thực hiện 15/11/2026, lab PL1)

```
$ curl "http://127.0.0.1:8081/product?id=1%2B1&id=1"        # qua CRS PL1
HTTP 200  {"count":1,"id":"1+1","rows":[{"id":2,"username":"bob"}]}   # row 2 thay vì row 1 (alice)

$ curl "http://127.0.0.1:8083/product?id=1%2B1&id=1"        # app trực tiếp (không WAF)
HTTP 200  {"count":1,"id":"1+1","rows":[{"id":2,"username":"bob"}]}   # app lỗ hổng thật

# CRS chuyển PL3 (CRS_PL=3, recreate waf-crs), cùng request:
HTTP 403 Forbidden                                                   # WAF chặn
```

Reference `?id=1` trả row 1 (alice) — effect "trả nhầm row" chỉ xảy ra với payload
tautology. Sau demo, lab được khôi phục PL1 (đã verify trong container).

## 10. Giới hạn

1. **Corpus lab tự dựng:** 22/37 case trùng exact với data train lab → kết quả
   37-case với model v1.4 là một phần in-sample; không chứng minh generalization
   độc lập. Giới hạn này đã được chủ đồ án chấp nhận khi promote 01/12; vẫn không
   chứng minh generalization độc lập.
2. **OOF/group family-disjoint thật cho v1.4: NOT EVALUATED** — HttpParamsDataset
   và Mendeley không có family metadata; split ngẫu nhiên theo row không thỏa
   protocol family-disjoint. Kết quả OOF của v1.1 không chuyển giao được cho v1.4.
   Phép đo pseudo-family bổ sung 03/12 cho macro-F1 0.9975
   (`results/tables/v1.4-oof-group-disjoint-20261203.md`) nhưng không đổi trạng
   thái A1–A5.
3. **Holdout XSS chỉ payload-level:** Mendeley safety-neutralized, không chứng minh
   XSS executable; browser evidence chỉ có trên corpus lab.
4. **sqlmap/wafw00f:** một lần chạy mỗi cell (PL × tamper) — mục tiêu là đối
   chiếu, không vét cạn; HPP/fragmentation không có tamper tương đương trong
   sqlmap (evidence nhóm HPP đứng trên corpus + single-parameter control).
5. **Benign set nhỏ (15 dòng corpus):** con số PL3 10/15 là chỉ báo trên lab,
   không ngoại suy FPR production.
6. **Hardening sau run khóa:** các fix ở §8 được áp dụng sau khi khóa evidence;
   file `results/raw/locked/*-results.json` là bản gốc để kiểm tra hash. Một số
   nhãn `outcome` sẽ đổi ở lần chạy lại (benign XSS bị chặn → `benign_blocked`),
   nhưng số bypass/FP không đổi.
7. **Track phát triển v1.6 (01/12/2026):** Multi-Class v2 được chọn làm nguồn bổ
   sung, artifact + RUN-A/B đã khóa tại
   `results/tables/v1.6-source-multiclass-labeval-20261201.md`. Candidate có 2 FP
   benign/PL (18.18%), chặn `hpp-mal-004` và có OOF/group NOT EVALUATED →
   **không promote**; mọi số liệu T03 ở báo cáo này vẫn lấy từ baseline v1.1 khóa
   15/11, còn model serve hiện tại là v1.4 theo quyết định 01/12
   (`results/tables/v1.4-promotion-20261201.md`).

## 11. Kết luận

- **Signature WAF (CRS):** bypass được ở PL1–2 bằng ngữ nghĩa đơn giản, không cần
  obfuscation — payload tautology không có rule mô hình hóa; PL3 khép lại với chi
  phí benign FP đáng kể. UA/tool-detection chỉ là tín hiệu mềm.
- **ML WAF:** mạnh với family đã học (0 FP, 0 miss trên corpus trừ case
  out-of-distribution), yếu với biến thể ngoài phân phối — score 0.276 cho bypass
  thật. Cần hybrid + quy trình nạp sample mới có kiểm soát.
- **Kỹ thuật né tránh "kinh điển" (double encoding, case+comment, parsing
  discrepancy) không tạo bypass thật trên cấu hình này** — kết quả âm có giá trị:
  chúng hoặc bị chặn hoặc chỉ đạt `pass_without_effect`. Bypass thật duy nhất
  đứng ở semantic gap WAF↔DB.
- **Đóng góp phương pháp:** quy trình đo tách bạch detected / blocked /
  true_bypass / app effect, corpus hash-khóa tái lập được, phép đối chứng
  single-parameter để tách cơ chế — có thể tái sử dụng cho T01/C5.

<a id="dataset-expansion-v1-8-v1-11"></a>

## 12. Bổ sung sau G3: dataset expansion v1.8–v1.11 (04/12/2026)

Track mở rộng bắt đầu để tìm cách đánh giá A1–A5 family-disjoint cho model
v1.4, vốn **NOT EVALUATED** trên 33,118 dòng HttpParams/Mendeley vì dữ liệu gốc
không có family metadata. Bốn vòng đã bổ sung phép đo trên các dòng mới có
family thật; chúng không làm thay đổi trạng thái đánh giá của 33,118 dòng gốc.

1. **v1.8 — family-disjoint trên dữ liệu mới:** 1,082 dòng, macro-F1 0.7994;
   benign F1 0.6729. Kết quả pseudo-family v1.7 (0.9975) cao hơn nhiều, nhưng
   hai phép đo dùng tập dữ liệu khác nhau nên không phải đối chứng trực tiếp.
   Chênh lệch là cảnh báo optimistic bias của grouping theo template, không phải
   bằng chứng định lượng cùng điều kiện. v1.8 không đạt A1/A2.
2. **v1.9 — thêm benign theo family:** macro-F1 0.7630; benign F1 tăng lên
   0.8302, trong khi XSS F1 giảm còn 0.6551. Mở rộng này giảm một số lỗi benign
   nhưng tạo trade-off rõ ở ranh giới benign-HTML/XSS; không promote.
3. **v1.10 — thêm XSS sát benign HTML:** family-disjoint macro-F1 0.8403,
   benign F1 0.8582, SQLi F1 0.8607 và XSS F1 0.8020 trên 2,082 dòng mới; A1/A2
   đạt theo phép đo đó. Tuy vậy, 84/180 benign HTML vẫn bị đoán là XSS và
   89/180 XSS adjacent bị đoán là benign. Trên cùng 2,082 dòng, v1.4 direct
   predict đạt macro-F1 0.9128 so với 0.8403 của v1.10 OOF; v1.4 có 18 lỗi ở
   benign HTML và 0 ở XSS adjacent, so với 84 và 89 của v1.10. Đây không phải
   so sánh cùng điều kiện huấn luyện: v1.4 đã thấy 33,118 dòng gốc, còn mỗi fold
   v1.10 train trên một phần các family mới. Bằng chứng không làm thay đổi model
   serve.
4. **v1.11 — full fit và external holdout:** train một lần trên 35,200 dòng,
   so với v1.4 trên cùng 10,209 dòng external holdout payload-level, không
   family-disjoint. Macro-F1 là 0.9980 so với 0.9960; mức tăng 0.0020 được đánh
   giá là không đáng kể theo ngưỡng 0.01. Artifact model v1.11 giống v1.10;
   vòng này không tạo lý do đủ mạnh để đổi model.

**Kết luận:** track đóng tại v1.11; không promote candidate nào. Serve giữ
`lr-tfidf-3cls-1.4`, CRS giữ PL1. **33,118 dòng gốc vẫn NOT EVALUATED
family-disjoint**; không diễn giải kết quả trên các dòng bổ sung thành đã giải
quyết A1–A5 cho toàn bộ training set. Nguồn chi tiết: các báo cáo v1.8, v1.9,
v1.10, v1.11 và bảng so sánh v1.10/v1.4 trong repo.

**Cập nhật serve 13/12/2026 (owner override):** sau khi báo cáo đã chốt, chủ đồ án
yêu cầu đổi model serve sang `lr-tfidf-3cls-1.16` (cân bằng 736 dòng/lớp, 63 family,
OOF macro-F1 0.9254; external 0.9989 so với 0.9959 của v1.4, tức +0.0030 dưới
ngưỡng 0.01). Đây là quyết định vận hành của chủ đồ án, không phải kết luận mới
của bằng chứng: các kết quả và giới hạn ở trên giữ nguyên, và 33,118 dòng gốc vẫn
**NOT EVALUATED** family-disjoint. Chi tiết: `results/tables/v1.16-balanced-20261213.md`.

---

### Phụ lục: chỉ mục evidence

| Nội dung | Đường dẫn |
|---|---|
| Bảng bypass rate (sản phẩm #1) | `results/tables/t03-final-synthesis-20261115.md` |
| Matrix 37-case v1.4 (hash kết quả) | `results/tables/g3-candidate-metrics-v1.4-37case-20261114.md` |
| Baseline khóa v1.1 37-case | `results/tables/g3-candidate-metrics-37case-20261113.md` |
| Cơ chế bypass + single-parameter control | `results/gates/HPP-arithmetic-bypass-20261113.md` |
| Corroboration wafw00f + sqlmap | `results/tables/tools-corroboration-20261115.md` |
| Gate chấp nhận v1.4 (A7 28/30, OOF NOT EVALUATED) | `results/gates/v1.4-acceptance-audit-20261115.md` |
| Quyết định G3 (amendment, relabel, v1.4 candidate) | `results/gates/G3-readiness-20261113.md` |
| R0–R13 / G2 sign-off | `results/gates/R13-checklist-20261112.md` |
| Thí nghiệm dataset v1.5/v1.5.1 + trial nguồn mới | `results/tables/v1.5-kaggle-full-20261114.md`, `v1.5.1-source-weighted-kaggle-20261114.md`, `dataset-source-trial-20261115.md` |
| Run evidence (local, gitignored) | `results/raw/experiments/20261114T112812Z-1f47c60b/`, `20261114T113212Z-ee819911/`, `results/raw/sqlmap/` |

### Post-G3 model candidate addendum (2026-12-09)

The family-labelled v1.12 experiment was completed after the v1.11 dataset track had closed. It improved family OOF macro-F1 on 2,080 added rows (0.9132 to 0.9287 against v1.4 predictions) and slightly improved the payload-level HttpParams holdout (+0.0010 macro-F1). Its 37-case RUN-A/RUN-B also removed the known HPP true bypass from the ML path, but introduced a new allow for `de-mal-003` (`pass_without_effect`) at ML-only PL1?PL3 and hybrid PL1?PL2. This violates the pre-set no-new-miss gate. **v1.12 is not promoted; v1.4 remains the serving model.** The base data still lacks true family metadata, near-duplicate leakage is not evaluated, and these results do not change signed G3 evidence. Full metrics, exclusions, hashes, WAF comparison, and reproduction details: `results/tables/v1.12-family-candidate-20261209.md`.
