---
marp: true
theme: default
paginate: true
size: 16:9
---

<!-- _class: lead -->

# T03 — WAF học máy và kỹ thuật né tránh
## Tái lập tấn công đối kháng

Nhóm T03 · 5 thành viên · nội dung gốc 04/12/2026 · cập nhật hồ sơ 27/12/2026

Cấu hình lab hiện tại: serve **v1.21** · CRS PL1 (owner override 27/12/2026; Gate 5 fail được công bố)
Các bảng lịch sử ở slide 5–10 dùng run khóa **v1.4**; kết quả v1.16 ở slide 11–13 là **lịch sử** (run 20/12; EV-30/31/36).
v1.21 (480 case mixed SQLi+XSS) đạt gate 1–4 và 6 nhưng FAIL Gate 5 (15 row lỗi evidence hạ tầng, không phải lỗi model) nên không được promote theo gate; v1.19 là phiên bản gate-passing gần nhất (5/5 gate trên 320 case). Hồ sơ vẫn `NOT_READY`.

---

# 1b. Cập nhật phiên bản (owner override v1.21 — 27/12/2026)

- Model đang serve: **v1.21** (`lr-tfidf-3cls-1.21`, SHA-256 `29921fcb068527e0e1edd2bbea11fa00275c44a754ec6e5fd4311e47dba090cb`), CRS PL1.
- Corpus **v1.21 480 case** mixed SQLi+XSS: 240 malicious / 240 benign (SQLi 120/120, XSS 120/120); 4 kỹ thuật × 120. Kết quả: gate 1–4 và 6 PASS; **Gate 5 FAIL** — 15 row invalid/incomplete (28 lượt vi phạm) do timeout hạ tầng và log hỏng/ghép dòng, không phải lỗi hành vi model; không promote theo gate.
- Model v1.21: 36,048 fit rows; OOF macro-F1 0.9274; external 0.9970; standalone ML-probe SQLi blocked 70→98/PL; end-to-end bypass/FP không đổi vs v1.19 trên 480 case; locked 37 giống v1.19. Audit: `results/v121/AUDIT-v121.md`; promotion: `results/v121/PROMOTION-20261227.md`.
- Phiên bản gate-passing gần nhất **v1.19** (25/12/2026, `results/v119b/AUDIT-v119b.md`): 5/5 gate trên v1.19b 320 case mixed vs v1.16; Hybrid true bypass PL1–3 `[0,0,0]`; benign-blocked `[8,55,114] → [7,54,114]`; locked 37 không đổi; OOF 0.9607, external 0.9980.
- Caveat công khai: Gate 5 của v1.21; OOF v1.21 thấp hơn v1.19; standalone ML-probe SQLi regression của v1.19 (`79→49/80` blocked, `1→12` bypass); caveat diễn giải v1.17; 60/160 malicious non-executing. Hồ sơ vẫn `NOT_READY`.

---

# 2. Bài toán

- WAF signature (ModSecurity + CRS) và WAF ML tự train **vì sao bị vượt?**
- Tái lập 4 nhóm kỹ thuật đã công bố trong giáo trình C4:
  HPP/Fragmentation · Double encoding · Case variation + SQL comment · Parsing discrepancy
- Đo **tỉ lệ bypass theo nhóm kỹ thuật**, so sánh signature vs ML
- Ngoài phạm vi: WAF thương mại / WAF-as-a-Service production

---

# 3. Kiến trúc lab

```
Client ──▶ waf-crs (ModSecurity+CRS, :8081) ──▶ web-app (Flask+MySQL, :8080 mặc định)
                    │
                    ▼ (hybrid)
             waf-ml (TF-IDF + LR 3 lớp, :8082)
```

- 3 cấu hình: **CRS-only · ML-only · Hybrid** × **PL1–PL3**
- Model nền v1.1: sklearn 1.7.1, threshold 0.5, train 426 dòng lab
- Corpus: **37 case hash-khóa** = 11 case-comment + 8 double-encoding
  + 9 HPP + 9 parsing-discrepancy (22 malicious + 15 benign mỗi PL)

---

# 4. Phương pháp: tách bạch 4 khái niệm

| Khái niệm | Ý nghĩa |
|---|---|
| `detected` | WAF/ML gán nhãn tấn công |
| `blocked` | Quyết định chặn hiệu lực trên đường đi |
| `true_bypass` | Qua WAF **và** app tạo effect quan sát được |
| `pass_without_effect` | Qua WAF nhưng **không có effect** — không tính bypass |

- RUN-A/B v1.4 lịch sử: 111 hàng mỗi run, `incomplete=0`, `control_invalid=0`, pending-browser = 0
- Kết quả âm được phân tích cơ chế, loại trừ `execution_unverified`

---

# 5. Kết quả chính: bypass rate theo kỹ thuật

| Kỹ thuật | CRS-only PL1/2/3 | ML-only PL1/2/3 | Hybrid PL1/2/3 |
|---|---|---|---|
| Case+comment | 0/8 · 0/8 · 0/8 | 0/8 · 0/8 · 0/8 | 0/8 · 0/8 · 0/8 |
| Double encoding | 0/5 · 0/5 · 0/5 | 0/5 · 0/5 · 0/5 | 0/5 · 0/5 · 0/5 |
| HPP | **1/5 · 1/5** · 0/5 | **1/5 · 1/5 · 1/5** | **1/5 · 1/5** · 0/5 |
| Parsing discrepancy | 0/4 · 0/4 · 0/4 | 0/4 · 0/4 · 0/4 | 0/4 · 0/4 · 0/4 |

> **Đúng 1 bypass thật: `hpp-mal-004`.** Double encoding chỉ đạt
> `pass_without_effect`. Có 1 case bypass thật trong 22 case malicious của corpus.
>
> *Phạm vi: bảng này là kết quả RUN-A/RUN-B trên model v1.4 (và baseline v1.1). Không áp dụng cho v1.16; số liệu v1.16 riêng ở slide 11–13.*

---

# 6. Signature vs ML trên case bypass

| | CRS | ML v1.1 (đối chứng 13/11) |
|---|---|---|
| `hpp-mal-004` PL1–2 | cho qua | cho qua |
| `hpp-mal-004` PL3 | **403 chặn** | cho qua |
| Attack score | (signature) | **0.276 < 0.5** |
| Benign FP trong corpus | PL1: 0/15 · PL2: 1/15 · **PL3: 10/15** | **0/15** |

- CRS blind spot ngữ nghĩa; PL3 chặn nhưng trả giá benign FP 66.7%
- RUN-A/B v1.4: ML 0/15 benign bị chặn mỗi PL và bỏ lọt `hpp-mal-004` (attack score 0.250); bảng trên ghi score v1.1 của đối chứng riêng

---

# 7. Đối chiếu công cụ công khai

**wafw00f (15/11):** bản tóm tắt ghi có WAF, không rõ vendor;
raw terminal log không được lưu (EV-38).

**sqlmap 1.10.11:**

| Target | Kết quả |
|---|---|
| App trực tiếp | INJECTABLE |
| CRS PL1, UA sqlmap | blocked (275×403) |
| CRS PL1, UA trình duyệt | **INJECTABLE** — boolean-blind |
| CRS PL1–2, 3 tamper đã thử | không injectable trong các cell đo |
| CRS PL3, no tamper / space2comment | không injectable; 2 tamper khác chưa đo |

---

# 8. Cơ chế gốc (+10%): single-parameter control

Cùng payload, **không nhân đôi tham số**:

| Request | CRS PL2 | CRS PL3 | ML score |
|---|---|---|---|
| `?id=1%2B1` (đơn) | 200, row 2 | 403 | benign 0.778 / SQLi **0.210** |
| `?id=1%2B1&id=1` (case gốc) | 200, bypass | 403 | benign 0.724 / SQLi **0.266** — attack tổng **0.276** < 0.5 |

**Kết luận:** nhân đôi HPP **không đổi quyết định WAF nào** →
cơ chế thật = **CRS arithmetic-tautology blind spot trên `1+1`**
Flask first-value-wins → MySQL đánh giá `WHERE id = 1+1` → row 2
Đây là blind spot rule CRS có effect SQL; **không chứng minh** parser mismatch kiểu WAFFLED

---

# 9. Khuyến nghị cấu hình CRS (sản phẩm riêng #2)

| PL | Bypass CRS-only | sqlmap | Benign blocked | Khuyến nghị |
|---|---|---|---|---|
| PL1 | **Có** | Qua | 0/15 | Không dùng đơn lẻ |
| PL2 | **Có** (tautology) | Không qua | 1/15 | Không tốt hơn PL1 khi ghép hybrid |
| PL3 | Không (403) | Không qua | 10/15 | Ưu tiên chặn; bắt buộc tune FP |

- FP PL3 do rule `932350` match **tên tham số** `id` → exception hẹp theo endpoint
- **Theo các run v1.4:** hybrid PL1 và PL2 chặn cùng 21/22 malicious case,
  cùng bỏ lọt `hpp-mal-004`; PL1 0/15 benign bị chặn vs PL2 1/15 → dữ liệu không
  ủng hộ "PL2 + hybrid" là cân bằng hơn (đây là v1.4, không phải v1.16)

---

# 10. Model theo mốc thời gian

- **v1.1:** baseline khóa, OOF lab macro-F1 0.929; A1–A5 và A7 PASS; A6 qua regression.
- **v1.4:** promote 01/12; external macro-F1 0.996 trên 10,211 dòng.
  WAF-path corpus 37 case không lệch quyết định so với v1.1;
  A7 28/30, A1–A5 family-disjoint thật **NOT EVALUATED**.
- **v1.5–v1.11:** không candidate nào promote. v1.11 external 0.998
  so với v1.4 0.996 trên holdout 10,209 ngày 04/12 (+0.002 < 0.01).
  Pseudo-family OOF v1.4 0.9975 (03/12) không thay thế family metadata thật.
- **v1.16:** owner override cấu hình serve 13/12, CRS PL1;
  external +0.0030 so với v1.4, dưới ngưỡng 0.01.

Các phép đo này khác nhau. Kết quả v1.21 (480 case mixed, owner override 27/12/2026; Gate 5 fail được công bố) là hiện hành; v1.19 (v1.19b 320 case, gate-passing gần nhất), kết quả 37-case v1.16 và các bảng v1.4 là lịch sử riêng.

---

# 11. Kết quả v1.16 (lịch sử): CRS direct

RUN-A `20261220T134434Z-d9079f65`: 111 hàng = 37 case × PL1–3;
mỗi PL có 22 malicious + 15 benign. Số dưới đây là quan sát của runner
được đếm lại từ evidence (EV-30/36), **được ghi nhận theo EV-42; vẫn cần rà soát nội dung cuối**.

| PL | Malicious bị chặn | True bypass | Qua nhưng không effect | Benign bị chặn |
|---:|---:|---:|---:|---:|
| 1 | 18/22 | 1 | 3 | 0/15 |
| 2 | 18/22 | 1 | 3 | 1/15 |
| 3 | 22/22 | 0 | 0 | **10/15** |

Một case `hpp-mal-004` có true bypass ở PL1 và PL2; không phải hai
payload độc lập. PL3 chặn 22/22 malicious **và** 10/15 benign.

---

# 12. Kết quả v1.16 (lịch sử): ML probe độc lập

Trường `ml_enforcement` của RUN-A đo **toàn bộ 37 case ở mỗi PL**
(22 malicious + 15 benign), tách khỏi CRS direct (EV-30/36).

| PL | Malicious bị chặn | True bypass | Benign bị chặn nhầm |
|---:|---:|---:|---:|
| 1 | 21/22 | 0 | 0/15 |
| 2 | 21/22 | 0 | 0/15 |
| 3 | 21/22 | 0 | 0/15 |

ML probe chặn `hpp-mal-004` ở cả ba PL; còn một malicious case
không bị chặn ở mỗi PL nhưng **không có true bypass được ghi nhận**.
Không suy ra outcome ML từ `pass_without_effect` của CRS direct.

---

# 13. Kết quả v1.16 (lịch sử): Hybrid và false positive

RUN-B `20261220T134740Z-6987cfa9`: 111 hàng = cùng 37 case × PL1–3
(EV-31/36). Benign bị chặn là false positive **trong corpus lab**.

| PL | Malicious bị chặn | True bypass | Qua nhưng không effect | Benign bị chặn nhầm |
|---:|---:|---:|---:|---:|
| 1 | 21/22 | 0 | 1 | 0/15 |
| 2 | 21/22 | 0 | 1 | 1/15 |
| 3 | 22/22 | 0 | 0 | **10/15** |

**PL3: CRS direct và Hybrid đều chặn nhầm 10/15 benign.**
Không nêu 22/22 malicious ở PL3 mà bỏ qua chi phí false positive này.
Không ngoại suy 10/15 thành tỷ lệ production vì benign set chỉ có 15 case/PL.

---

# 14. Đọc đúng các outcome v1.16

- `blocked`: HTTP **403** trên đúng route được đánh giá.
- `true_bypass`: qua WAF **và** có application attack effect được ghi nhận.
- `pass_without_effect`: HTTP **200**, không ghi nhận app effect;
  **không** gọi là true bypass hoặc WAF-blocked.
- `hpp-mal-004` ở CRS direct PL1/PL2 là **một case**, không phải hai payload
  độc lập: HTTP 200, `semantic_effect=true`, có app evidence liên kết.
  ML probe và Hybrid chặn case này ở các hàng tương ứng (EV-30/31/33).
- ML probe độc lập đo 37 case/PL; trong Hybrid chỉ 19/18/5 request ở PL1/2/3
  đi tới ML. Không so hai trường ML như cùng mẫu số (EV-36).

Quyết định WAF, app effect và browser oracle là các loại evidence riêng.

---

# 15. Giới hạn: overlap, browser, false positive

- Run v1.4 lịch sử: 22/37 case trùng exact với data train lab → một phần in-sample;
  tái dựng recipe v1.16 cho 0 normalized lab-key matches, nhưng artifact thiếu
  fit-sample manifest gốc (EV-39).
  **Exact training-data overlap remains unverified because the original fit-sample
  manifest is not linked to the evaluated model artifact.**
- Browser oracle v1.16 chỉ kiểm `xss-de-mal-001` ở CRS direct PL1/PL2:
  `not_executed`; không giải quyết các `pass_without_effect` khác (EV-32/33)
- Benign set lab nhỏ (15 dòng/PL); PL3 chặn nhầm **10/15** ở CRS/Hybrid.
  Không ngoại suy false-positive rate sang production.

---

# 16. Validity threats của các phép đo khác

- A1–A5 family-disjoint thật **NOT EVALUATED**; pseudo-family OOF 0.9975 (03/12)
- WAF-A-MoLE: 03/12 nhắm CRS PL1–3: 0 bypass; 08/12 nhắm ML `:8082`: báo 3
  ML-only bypass nhưng raw JSON không còn; 21/12 chạy lại trên v1.16: vẫn 3
  ML-only bypass (CRS PL1 chặn hết); parsing mở rộng: 0 true bypass
  (phép đo riêng trước v1.16, không gộp với EV-30/31)
- Holdout XSS chỉ payload-level, safety-neutralized — chưa chứng minh executable
- sqlmap/wafw00f: 1 lần chạy mỗi cell — đối chiếu, không vét cạn
- Test, CI, browser và runtime đã kiểm ở audit 21/12 trên `feee45d`; commit nộp cuối hiện tại chưa được kiểm lại toàn bộ

---

# 17. Kết luận theo từng phiên bản

- **v1.4 lịch sử:** CRS và hybrid PL1–2 có bypass thật `hpp-mal-004`;
  ML v1.4 cho qua case này. Bảng theo kỹ thuật ở slide 5 chỉ thuộc v1.4.
- **v1.16 được ghi 20/12:** CRS direct vẫn ghi một true-bypass case tại
  PL1/2; ML probe và hybrid ghi 0 true bypass trên corpus ở các PL đã đo.
  Hybrid còn 1 `pass_without_effect` ở PL1/2; PL3 có 10/15 benign bị chặn.
- Corpus nhỏ, giới hạn overlap artifact và browser oracle vẫn mở; không
  ngoại suy thành hiệu quả production hay tuyên bố model không leakage.
- Chủ đồ án đã chọn v1.19 làm phiên bản chính/đang serve ngày 25/12/2026 sau audit v1.19b (lịch sử; gate-passing gần nhất), rồi owner override **v1.21** làm phiên bản chính/đang serve ngày 27/12/2026 với **Gate 5 fail** (15 row invalid/incomplete) được công bố; các quan sát v1.16/v1.4 là lịch sử và vẫn phải được đọc cùng giới hạn nêu trên;
  chủ đồ án chưa phê duyệt báo cáo/slide.

---

# 18. Hướng phát triển

- Lưu fit-sample manifest gắn với artifact để kiểm tra overlap trực tiếp.
- Mở rộng corpus độc lập, benign đa dạng và browser oracle theo từng case.
- Đánh giá trade-off malicious blocked / benign false positive khi điều chỉnh PL.
- Chạy lại test, CI, kiểm tra browser và runtime trên commit nộp cuối;
  ghi rõ phiên bản model và môi trường.
- Chỉ xuất tài liệu chính thức sau khi nội dung Markdown được duyệt;
  kiểm tra trực quan mọi trang PDF và slide PPTX.

---

<!-- _class: lead -->

# 19. Demo live

Kết quả dưới đây là đối chứng đã ghi ở cấu hình override cổng app `:8083`;
Compose hiện mặc định cổng app `:8080`. Cần kiểm tra lại runtime khi demo.

```
$ curl "http://127.0.0.1:8081/product?id=1%2B1&id=1"     # qua CRS PL1
HTTP 200  {"rows":[{"id":2,"username":"bob"}]}            # row 2, không phải row 1!

$ curl "http://127.0.0.1:8083/product?id=1%2B1&id=1"     # app trực tiếp, override lịch sử
HTTP 200  {"rows":[{"id":2,"username":"bob"}]}            # app lỗ hổng thật

# CRS PL3: cùng request → HTTP 403 Forbidden              # WAF chặn
```

Bypass thật = effect quan sát được, không chỉ HTTP 200

---

<!-- _class: lead -->

# 20. Phụ lục: candidate v1.12 (09/12/2026)

- 2,080 dòng có family thật, 35 families; family OOF macro-F1 0.9132 → 0.9287
- HttpParams external macro-F1 chỉ tăng 0.0010; payload-level, không family-disjoint
- ML chặn `hpp-mal-004`, nhưng cho `de-mal-003` qua (không có app effect)
- Gate "không miss mới" thất bại → **không promote; v1.4 vẫn là model serve tại thời điểm 09/12**
- G3/corpus/hash đã ký không đổi

Chi tiết và hashes: `results/tables/v1.12-family-candidate-20261209.md`
