# Remediation log — audit `demo-console/` ngày 15/12/2026

Tài liệu này ghi lại việc xử lý từng finding trong
[`AUDIT-20261215.md`](./AUDIT-20261215.md). Nguyên tắc: **chỉ đánh dấu Verified khi có
test hoặc bằng chứng runtime**, không đánh dấu Fixed chỉ vì đã sửa code.

## 0. Baseline và môi trường

- Nhánh: `feat/demo-console-polish`.
- HEAD lúc bắt đầu audit/remediation: `1e810256e42b7dc9ddbf25d59888b8b85a28ad34`
  (`revert: restore pre-polish demo UI and legacy /demo GUI`).
- HEAD chứa toàn bộ code/test remediation: `bfff287b86019ea2f9ca830bd7fa646f06e9529f`
  (`fix(demo): harden evidence and improve console UX`).
- HEAD hiện tại: `f396398d6638ec9c39c5a8693248a618be12b1aa`
  (`docs(demo): update compose run and test count`) — chỉ thêm chỉnh sửa README cuối.
  `REMEDIATION-LOG.md` và `FINAL-AUDIT-20261215.md` đang untracked; không rewrite history,
  không push.
- Docker lab: 6 service `healthy` (`waf-app`, `waf-crs`, `waf-crs-pl2`, `waf-crs-pl3`,
  `waf-db`, `waf-ml`); `docker compose -f docker-compose.yml -f docker-compose.demo.yml
  config --quiet` exit 0.
- Demo console: `http://127.0.0.1:8090`; ML `lr-tfidf-3cls-1.16`; CRS PL1.
- Playwright/Chromium: `158.0.8127.18` (browser smoke test chạy thật trên máy này).
- Audit gốc có **3 High, 9 Medium, 8 Low**. Người yêu cầu ban đầu nói “7 low”, nhưng
  audit thực tế có 8 Low là F-13…F-20; log này xử lý đủ 8.

Quy ước trạng thái:

| Trạng thái | Ý nghĩa |
|---|---|
| **Verified** | Đã sửa và có test/runtime chứng minh hành vi mới |
| **Accepted** | Không thể sửa trong ràng buộc hiện tại; đã ghi rõ lý do và residual risk |

## 1. Bảng tổng hợp

| ID | Mức | Trạng thái | Nội dung đã xử lý |
|---|---|---|---|
| F-01 | High | **Verified** | `conftest.py` tạo basetemp riêng cho mỗi lượt pytest; exit 0 |
| F-02 | High | **Verified** | Request-id correlation, state/evidence gating, không còn false `true_bypass` |
| F-03 | High | **Verified** | Xoá `/demo` + `DEMO_HTML`, live 404, docs không còn trỏ route cũ |
| F-04 | Medium | **Verified** | Redaction theo cấu trúc: header, JSON, form/query, nested, parsed pairs |
| F-05 | Medium | **Verified** | Tail đọc chunk từ cuối file, bounded 2 MB; 205 MB log ~9 ms/lần |
| F-06 | Medium | **Verified** | `LAB_PATHS` + `effect_without_bypass`/`unclassified`, không hardcode path |
| F-07 | Medium | **Verified** | `/api/explain` validate type/length; body limit 64 KB; không còn 500 |
| F-08 | Medium | **Verified** | X-ray chỉ dùng evidence đúng request-id; stale/blank duplicate trả `null` |
| F-09 | Medium | **Verified** | Presenter tự chạy bước 1 khi mở tab; label `Bước 1/6` |
| F-10 | Medium | **Verified** | README/DEMO.md đồng bộ 56 test, 15/12/2026, 6 service, bỏ `/demo` |
| F-11 | Medium | **Verified** | 56 test (52 server + 4 browser), phủ outage/stale/redaction/explain/tail |
| F-12 | Medium | **Verified** | Parse `Total Score: N` từ rule 949110; live hiện anomaly `5` |
| F-13 | Low | **Verified** | App effect khi bị chặn gắn nhãn “CHỈ LÀ GIẢ THUYẾT” |
| F-14 | Low | **Verified** | Replay filter auto-load; matrix fallback có nút; “Xem Replay” tự chạy |
| F-15 | Low | **Verified** | Meta description, ARIA tab/live, contrast, chart legend + dash pattern |
| F-16 | Low | **Verified** | Redirect loopback-only, body cap 2 MB, model SHA-256, no-store |
| F-17 | Low | **Verified** | Glossary `detected`; HPP là `protocol-anomaly`, không đổi ground truth |
| F-18 | Low | **Verified** | CI lint `demo-console`, `node --check`, compose config; ruff clean |
| F-19 | Low | **Accepted** | Commit message lịch sử; không rewrite history theo ràng buộc |
| F-20 | Low | **Verified** | Static asset trả `Cache-Control: no-store`; không phụ thuộc bump `?v=` |
| F-21 | Low (mới) | **Verified** | CRS probe thêm `Accept`/`Host`; matrix không còn false “unavailable” |

## 2. Chi tiết từng finding

### F-01 — pytest exit 1 do temp dir Windows

**Vị trí:** `demo-console/conftest.py` (mới).

**Thay đổi:** Nếu người dùng không truyền `--basetemp`, `pytest_configure` tạo một
`tempfile.mkdtemp(prefix="pytest-demo-")` riêng, gán làm basetemp và cleanup bằng
`shutil.rmtree(..., ignore_errors=True)`. Nếu có `--basetemp` explicit thì không can thiệp.

**Bằng chứng:**

```text
python -m pytest -q demo-console --basetemp <temp mới>  -> 56 passed, EXIT=0
python -m pytest -q demo-console (hai lần)               -> 56 passed, EXIT=0
```

Không còn traceback `WinError 5` khi pytest kết thúc.

**Trạng thái:** **Verified.**

---

### F-02 — upstream lỗi/mất evidence bị coi là allow, false `true_bypass`

**Vị trí:** `demo-console/server.py` — `fetch`, `upstream`, `last_evidence`,
`last_audit_entry`, `classify`, `journey`, `matrix`, `xray`, `status`.

**Thay đổi:**

- Mỗi journey/xray sinh `request_id`; gửi header `X-Lab-Request-Id` xuyên CRS → ML → App.
- App direct call dùng `request_id + "-app"`; log app do CRS/ML forward không thể thỏa
  evidence của direct call.
- Evidence có metadata `FRESH` / `STALE_EVIDENCE` / `NO_EVIDENCE` / `INVALID_EVIDENCE`,
  kèm `correlation` và `timestamp_valid`; lookup ưu tiên exact URI + request-id + `since`.
- Stage state tách `ALLOW` / `BLOCK` / `TIMEOUT` / `UPSTREAM_ERROR` / `NOT_RUN`.
- Verdict fail-closed: `true_bypass` chỉ khi WAF đã allow, CRS/ML/App evidence `FRESH` đúng
  `request_id`, và `semantic_effect` khớp HTTP status. WAF `BLOCK` không cần log evidence.
- `/api/status` trả `DEGRADED` khi thiếu upstream; `conditions` phơi bày
  `evidence_fresh`, `correlation_verified`, `semantic_effect_verified`.
- X-ray và matrix dùng cùng nguyên tắc; stale evidence không điền `query`, `parsed_pairs`,
  `row_ids`.

**Bằng chứng test:**

- `test_journey_fresh_verified_effect_is_true_bypass`
- `test_journey_ml_outage_is_inconclusive_not_bypass`
- `test_journey_app_outage_cannot_reuse_old_evidence`
- `test_journey_stale_ml_evidence_is_inconclusive`
- `test_last_evidence_never_falls_back_to_another_request_id`
- `test_last_evidence_requires_timestamp_for_request_id`
- `test_classify_keeps_stage_state_and_marks_stale_evidence`
- `test_result_state_maps_fetch_outcomes`

**Bằng chứng runtime (server phụ, code mới):**

```text
ML chết (8095):  mode=DEGRADED, verdict=inconclusive, true_bypass=False,
                 ml_state=UPSTREAM_ERROR, evidence_fresh=False, correlation_verified=False
App chết (8096): mode=DEGRADED, verdict=inconclusive, true_bypass=False,
                 evidence=STALE_EVIDENCE, row_ids=None, query=None
X-ray app chết:  db_comparable=False, duplication_changes_db_rows=null
```

**Correlation thật:** journey `hpp-mal-004` CRS-only có app evidence `FRESH`,
`correlation=request_id`; `logs/application/integrated/app.jsonl` chứa `request_id-app`;
CRS audit có header `X-Lab-Request-Id`; ML log có `request_id`; `correlation_verified=true`.

**Trạng thái:** **Verified.** Không còn false `true_bypass`/false allow trong các kịch bản
outage đã thử.

---

### F-03 — `/demo` và `DEMO_HTML` cũ

**Vị trí:** `waf-ml/app.py`, `waf-ml/test_app.py`, `report/DEMO.md`.

**Thay đổi:** Xoá `DEMO_HTML` và route `@app.get("/demo")`. Test cũ thay bằng
`test_legacy_demo_page_is_removed` (assert route không còn và module không còn `DEMO_HTML`).
`report/DEMO.md` bỏ hướng dẫn `/demo`, chỉ còn console.

**Bằng chứng:**

- `waf-ml` suite: 27 passed (gồm test absence).
- Live: `GET http://127.0.0.1:8082/demo` → **404**.
- `Select-String` trên docs không còn dòng hướng dẫn mở `/demo`.

**Trạng thái:** **Verified.**

---

### F-04 — redaction bỏ lọt secret

**Vị trí:** `demo-console/server.py` — `redact`, `redact_value`, `_redact_json`.

**Thay đổi:** Redact theo cấu trúc:

- Header `Authorization` / `Cookie` / `Set-Cookie` / `X-API-Key`;
- JSON object lồng nhau (kể cả nested);
- query/form pair, key URL-encoded (`pass%77ord`);
- key/value thường và bare password;
- `parsed_pairs` được redact đệ quy trước khi trả API;
- chuỗi quá dài bị cắt trước khi redact (`MAX_REDACT_CHARS`).

**Bằng chứng test:** `test_redaction_removes_secret_values`,
`test_redaction_covers_headers_json_encoded_and_nested`.

**Bằng chứng runtime:** query `q=test&password=hunter2&token=abc123&api_key=k9` →
response không chứa `hunter2`, `abc123`, `k9`; có `[REDACTED]`.

**Trạng thái:** **Verified.**

---

### F-05 — đọc toàn bộ audit log 215 MB

**Vị trí:** `demo-console/server.py` — `tail_json_lines`.

**Thay đổi:** Seek từ cuối file theo chunk 64 KB, dừng khi đủ `limit` dòng hoặc
`max_bytes` (mặc định 2 MB); bỏ dòng đầu bị cắt, bỏ dòng rỗng/quá `max_line_bytes`
(mặc định 1 MB). Không còn `read_bytes()` toàn file.

**Bằng chứng test:**

- `test_tail_reads_only_complete_trailing_records` — đúng 3 record cuối, `limit=0` → rỗng.
- `test_tail_never_reads_more_than_max_bytes` — file 5 MB + record cuối; stream đếm được
  tổng bytes đọc ≤ 1 MB, vẫn lấy đúng record cuối.

**Bằng chứng runtime:**

```text
logs/waf/integrated/audit.log = 205.6 MB
20 lần tail_json_lines: trung bình 9.43 ms/lần, 394 record
Journey blocked trước đây ~2.4 s; X-ray đo được ~204 ms
```

**Trạng thái:** **Verified.**

---

### F-06 — `classify()` hardcode path, label mâu thuẫn

**Vị trí:** `demo-console/server.py` — `LAB_PATHS`, `classify`.

**Thay đổi:** Tách `path_recognized` khỏi effect. Path ngoài 4 endpoint lab:

- có effect → `effect_without_bypass` (không phải `true_bypass`);
- không effect → `unclassified` (không phải `pass_without_effect`);
- `reasons` ghi “path không nằm trong 4 endpoint lab”.

Đồng thời tách `attack_category` (sqli/xss/protocol-anomaly/anomaly/app-attack/none) khỏi
quyết định WAF; `blocked` chỉ dựa trên state `BLOCK`.

**Bằng chứng test:** `test_classify_custom_path_effect_is_not_called_bypass`,
`test_classify_attack_category_and_detection`, `test_classify_requires_verified_app_effect`.

**Trạng thái:** **Verified.**

---

### F-07 — `/api/explain` không validate input

**Vị trí:** `demo-console/server.py` — `BodyLimitMiddleware`, `explain`.

**Thay đổi:**

- `text` phải là `str`, nếu không → 400;
- tối đa `MAX_EXPLAIN_CHARS` (4096) → 400;
- middleware chặn body > 64 KB → 413 trước khi parse.

**Bằng chứng test:** `test_explain_rejects_non_string_and_oversized_text`,
`test_request_body_limit_rejects_oversized_json`.

**Bằng chứng runtime:**

```text
{"text":["1 OR 1=1"]}   -> 400
{"text":"a"*5000}       -> 400
body ~70 KB             -> 413
{"text":"1 OR 1=1"}     -> 200, model=lr-tfidf-3cls-1.16
```

Không còn HTTP 500 với input validation.

**Trạng thái:** **Verified.**

---

### F-08 — X-ray dùng evidence cũ / `None == None`

**Vị trí:** `demo-console/server.py` — `xray`, `last_evidence`, `conclusion`.

**Thay đổi:**

- single/duplicate đều có `request_id` riêng; app direct call dùng `...-app`;
- chỉ điền `query`, `parsed_pairs`, `row_ids`, `reference_row_ids` khi evidence `FRESH` và
  đúng request-id; stale/no evidence → `null`;
- `duplicate_value=""` → `duplicate_run=false`, `waf_comparable=false`,
  `db_comparable=false`, các field `duplication_changes_* = null`; vẫn giữ block control
  để người xem thấy “chỉ chạy bản control”.

**Bằng chứng test:** `test_xray_stale_evidence_never_concludes`,
`test_xray_accepts_custom_param_and_value`.

**Bằng chứng runtime:**

```text
App chết: mysql_executes.query=None, row_ids=None, db_comparable=false,
          duplication_changes_db_rows=null
Duplicate bình thường: duplicate_run=true, db_comparable=true,
                       duplication_changes_waf=false, duplication_changes_db_rows=false
Duplicate rỗng: duplicate_run=false, waf_comparable=false, db_comparable=false
```

**Trạng thái:** **Verified.**

---

### F-09 — Presenter bỏ trống bước 1

**Vị trí:** `demo-console/static/app.js` — `showTab`, `goPresenter`; `index.html` label.

**Thay đổi:** Khi mở tab Presenter lần đầu, `showTab` gọi `goPresenter(0)` nếu
`#present-live` rỗng, nên bước 1 chạy live ngay. Label tĩnh `Bước 1/6`; JS vẫn cập nhật
theo `presenterSteps.length`.

**Bằng chứng test:** `test_presenter_first_step_runs_and_tabs_expose_aria`.

**Bằng chứng runtime:**

```text
PRESENTER_STEP    Bước 1/6
PRESENTER_TITLE   1. Benign đi qua
PRESENTER_VERDICT pass_without_effect
PRESENTER_LEN     2111 (không rỗng)
```

**Trạng thái:** **Verified.**

---

### F-10 — tài liệu lệch test/ngày/service, còn trỏ `/demo`

**Vị trí:** `demo-console/README.md`, `report/DEMO.md`.

**Thay đổi:**

- README: 56 passed (52 server + 4 browser); hướng dẫn compose kèm
  `docker-compose.demo.yml` (6 service); glossary `detected`; no-store; Presenter bước 1.
- `report/DEMO.md`: ngày 15/12/2026; 6 service; bỏ mục `/demo`; console là GUI chính thức;
  ghi chú working tree có thể còn thay đổi khi chỉnh sửa.
- Không còn “9 passed”, “06/12/2026”, “Bước 1/5” trong docs demo.

**Bằng chứng:** `Select-String` trên docs không còn các chuỗi cũ; README hiện
`56 passed`; report mở đầu bằng ngày 15/12/2026.

**Trạng thái:** **Verified.**

---

### F-11 — test coverage lệch hành vi thật

**Vị trí:** `demo-console/test_server.py`, `demo-console/test_browser.py`.

**Thay đổi:** 52 server test + 4 Playwright test. Bổ sung test cho:

- outage/stale evidence, correlation, `-app` id;
- redaction header/JSON/encoded/nested;
- explain type/length, body limit;
- bounded tail đếm bytes;
- matrix CRS headers/cells;
- CRS redirect loopback, body cap, model hash;
- classify path ngoài lab, attack category, anomaly score, stale lookup;
- browser: presenter bước 1/ARIA, hypothetical label, matrix fallback + replay filter,
  chart legend/dash.

**Bằng chứng:**

```text
python -m pytest -q demo-console                 -> 56 passed in 8.79s, EXIT=0
python -m pytest -q demo-console --basetemp ...  -> 56 passed in 9.10s, EXIT=0
python -m pytest -q demo-console/test_server.py --collect-only  -> 52 tests
python -m pytest -q demo-console/test_browser.py --collect-only -> 4 tests
```

Browser test tự skip nếu Playwright/Chromium không có (CI không cài Chromium), nhưng trên
máy gate có Chromium và cả 4 test chạy thật.

**Trạng thái:** **Verified.**

---

### F-12 — anomaly score luôn trống

**Vị trí:** `demo-console/server.py` — `_audit_record`.

**Thay đổi:** Nếu transaction/producer không có `anomaly_score`, parse
`Total Score: N` từ message 949110.

**Bằng chứng test:** `test_audit_record_extracts_anomaly_score_from_949110`.

**Bằng chứng runtime:** Journey blocked `hpp-mal-001` hiển thị
`Rule IDs 942100, 949110`, `Anomaly score 5`.

**Trạng thái:** **Verified.**

---

### F-13 — request bị chặn vẫn hiện app effect “có”

**Vị trí:** `demo-console/server.py` — `effect_hypothetical`; `static/app.js` — nhãn app.

**Thay đổi:** Khi WAF đã block, app direct call vẫn chạy để đo effect nhưng được đánh dấu
`effect_hypothetical=true`; UI hiện “có — CHỈ LÀ GIẢ THUYẾT: app được gọi trực tiếp,
WAF đã chặn request”; stage title có “hypothetical”.

**Bằng chứng test:** `test_journey_blocked_effect_is_hypothetical`,
`test_blocked_request_marks_direct_app_effect_hypothetical`.

**Bằng chứng runtime:** live presenter bước 2 (`hpp-mal-001`) có
`HYPOTHETICAL=True`.

**Trạng thái:** **Verified.**

---

### F-14 — Replay filter / Matrix fallback chưa thân thiện

**Vị trí:** `demo-console/static/app.js`.

**Thay đổi:**

- `#replay-tech` có `change` handler gọi `runReplay()` → lọc ngay;
- matrix unavailable render nút `Mở Replay`, bấm vào chuyển tab và chạy replay;
- “Xem Replay”/`mode-toggle` tự chạy `runReplay()`, không để tab trống.

**Bằng chứng test:** `test_matrix_fallback_and_technique_filter_auto_load`.

**Bằng chứng runtime:**

```text
Replay RUN-A: 111 rows -> chọn hpp: 27 rows (tự lọc, không bấm Nạp)
Matrix tab live: 3 rows (PL1/PL2/PL3), không lỗi JS
```

**Trạng thái:** **Verified.**

---

### F-15 — accessibility

**Vị trí:** `static/index.html`, `static/app.js`, `static/style.css`.

**Thay đổi:**

- meta description;
- nav `role=tablist`, button `role=tab`, `aria-selected`, `aria-controls`;
- panel `role=tabpanel`; vùng verdict/result `aria-live="polite"` (presenter có
  `aria-busy`);
- bỏ opacity thấp ở chip off; dùng màu đậm đạt contrast;
- chart có legend, shape (`●`/`▲`/`■`) và dash pattern, không chỉ màu;
- focus-visible outline.

**Bằng chứng test:** `test_presenter_first_step_runs_and_tabs_expose_aria`,
`test_adversarial_chart_has_legend_and_non_colour_encoding`.

**Bằng chứng runtime:** ARIA `true/tabpanel/polite`; chart 3 legend, dash
`["", "7 4", "2 3"]`; contrast đo được: muted 7.29:1, allow 7.39:1, block 7.87:1,
pwe 7.09:1, bypass 7.34:1; `#8b949e` chỉ dùng cho axis line (3.08:1, ngưỡng non-text 3:1).

**Trạng thái:** **Verified.**

---

### F-16 — defense-in-depth

**Vị trí:** `demo-console/server.py` — `LoopbackRedirectHandler`, `_read_capped`,
`_verify_model`, `model_bundle`; `demo-console/README.md`.

**Thay đổi:**

- redirect handler từ chối `Location` ngoài loopback;
- đọc response tối đa 2 MB (`MAX_RESPONSE_BYTES`), body quá lớn trả lỗi có kiểm soát;
- kiểm SHA-256 `model.joblib` trước `joblib.load`;
- static asset `no-store`;
- README nói rõ chỉ bind `127.0.0.1`, không auth/CORS, không đổi sang `0.0.0.0`.

**Bằng chứng test:** `test_redirect_handler_blocks_non_loopback`,
`test_response_reader_caps_body`, `test_model_artifact_is_hash_gated`.

**Residual risk (accepted):** console không có auth/CORS; đây là quyết định thiết kế cho
demo local, chỉ an toàn khi bind loopback. Không thêm auth vì ngoài phạm vi và làm thay đổi
luồng demo.

**Trạng thái:** **Verified**, residual risk đã ghi nhận.

---

### F-17 — HPP `921180` không được coi là `detected`

**Vị trí:** `demo-console/README.md`, `static/index.html`, `static/app.js`,
`server.py` — `attack_category`.

**Thay đổi:** Giữ nguyên định nghĩa report §3 (`detected` = rule SQLi/XSS 941/942 hoặc ML
label SQLi/XSS). Bổ sung glossary và UI hiển thị `detected (SQLi/XSS)`, `attack_category`,
`rule_categories`. HPP 921180 được phân loại `protocol-anomaly`, `detected=false` — đúng
chủ đích, không sửa ground truth/locked results.

**Bằng chứng test:** `test_classify_attack_category_and_detection` (921180 →
`protocol-anomaly`, `detected=False`).

**Trạng thái:** **Verified** (documented by design; không đổi semantics của report).

---

### F-18 — CI/lint chưa phủ `demo-console`

**Vị trí:** `.github/workflows/ci.yml`.

**Thay đổi:**

- bước “Lint and validate demo console”:
  `ruff check demo-console`, `node --check demo-console/static/app.js`,
  `docker compose -f docker-compose.yml -f docker-compose.demo.yml config --quiet`;
- bước report ruff có thêm `demo-console`;
- YAML parse thành công.

**Bằng chứng:**

```text
python -m ruff check demo-console   -> All checks passed!, EXIT=0
node --check demo-console/static/app.js -> EXIT=0
docker compose ... config --quiet  -> EXIT=0
python -c "yaml.safe_load(...)"    -> YAML_OK
```

**Trạng thái:** **Verified.**

---

### F-19 — lịch sử commit

**Vị trí:** lịch sử git (`2f92455`, `029553e`, `1e81025`).

**Đánh giá:** Đây là finding về kỷ luật commit/docs, không phải lỗi runtime. Sửa đúng cách
sẽ phải rewrite history (rebase/amend) và force-push — **bị cấm trong yêu cầu**. Không có
thay đổi lịch sử nào được thực hiện.

**Biện pháp thay thế:** Ghi nhận trong final audit; từ nay commit message phải khớp diff,
revert phải cập nhật docs/test count, và chỉ có một GUI demo chính thức (console).

**Trạng thái:** **Accepted** (Low, process-only). Đây là finding duy nhất không được sửa
trong code/history.

---

### F-20 — cache-busting static asset

**Vị trí:** `demo-console/server.py` — middleware static; `static/index.html`.

**Thay đổi:** Middleware trả `Cache-Control: no-store` cho `/`, file `.html`, `.js`, `.css`;
không cần bump `?v=` và không phụ thuộc hard refresh. `index.html` dùng `src="app.js"`,
`href="style.css"` không version.

**Bằng chứng test:** `test_static_assets_disable_browser_cache`.

**Bằng chứng runtime:**

```text
GET /          -> Cache-Control: no-store
GET /app.js    -> Cache-Control: no-store
GET /style.css -> Cache-Control: no-store
```

**Trạng thái:** **Verified.**

---

### F-21 — (mới, phát hiện ở gate cuối) CRS probe thiếu `Accept` làm PL3 báo sai

**Vị trí:** `demo-console/server.py` — `CRS_HEADERS`, `status`, `matrix`.

**Bằng chứng trước sửa:** `GET http://127.0.0.1:8085/` → 403; audit PL3 có
`920350` (Host là IP) + `920300` (thiếu Accept), không phải payload. Vì vậy
`/api/status` trả `matrix_ready=false` và `/api/matrix` trả `available=false`, dù container
PL3 healthy.

**Thay đổi:** `CRS_HEADERS = {"Host": "localhost", "Accept": "*/*"}`; status probe cho
`crs`/`crs_pl2`/`crs_pl3` và matrix preflight dùng headers này. Không thay đổi payload hay
rule CRS.

**Bằng chứng test:** `test_matrix_marks_pl3_block_with_crs_headers` (preflight có Accept;
PL1/PL2 allow, PL3 block).

**Bằng chứng runtime:** `/api/status` → `matrix_ready=true`; `/api/matrix`
`hpp-mal-004` → `available=true`, `crs_only` = `allow, allow, block`, `ml_only` = `block`
cả 3; browser matrix 3 rows, không lỗi JS. Đây là lỗi availability/correctness của tab
Ma trận, **không** tạo false `true_bypass`.

**Trạng thái:** **Verified.**

## 3. Gate cuối — bằng chứng tổng hợp

### 3.1 Test suites

| Suite | Kết quả | Ghi chú |
|---|---:|---|
| `demo-console` | **56 passed** | 52 server + 4 browser; exit 0; chạy 2 lần + explicit basetemp |
| `waf-crs` | **9 passed** (+13 subtests) | exit 0 |
| `scripts` | **35 passed** | exit 0 |
| `web-app` | **12 passed** (+5 subtests) | exit 0 |
| `waf-ml` | **27 passed** | cần `ci_backend` + uvicorn, đã chạy |
| **Tổng** | **139 passed, 0 failed** | không tính subtests |

### 3.2 Lint/validate

```text
python -m ruff check demo-console          -> All checks passed!
node --check demo-console/static/app.js    -> EXIT=0
docker compose ... config --quiet          -> EXIT=0
.github/workflows/ci.yml parse             -> YAML_OK
```

### 3.3 Docker/frontend

- `docker compose ... ps`: 6/6 service `healthy`.
- Browser live: presenter bước 1 `pass_without_effect`, bước 2 blocked + hypothetical,
  anomaly `5`, chart legend 3 + dash pattern, matrix 3 rows, replay 111→27, no-store,
  `PAGE_ERRORS=[]`.
- `test_browser.py`: 4/4 passed, chạy lặp 5 lần cho test matrix/filter.

### 3.4 Live security/evidence gate

`final_live_gate.py` — 25/25 assertion PASS, gồm:

- 4 preset × 2 mode: không có false bypass; `hpp-mal-004` CRS-only là `true_bypass`,
  hybrid bị ML chặn;
- correlation app/audit/ML đúng request-id, audit có header;
- X-ray duplicate/blank duplicate đúng;
- Replay 111 rows + filter 27;
- Matrix available, PL1/PL2 CRS allow, PL3 block, ML block;
- explain 400/400/413, valid 200;
- redaction không lộ secret;
- `/demo` 404;
- static no-store;
- audit 205.6 MB tail trung bình 9.43 ms, 394 record.

## 4. Kết luận remediation

- 19/20 finding audit gốc: **Verified**.
- 1/20 finding: **Accepted** (F-19, Low, process-only, không rewrite history).
- 1 finding mới phát hiện ở gate cuối: **F-21 Verified** (CRS probe headers).
- Không còn finding High/Medium chưa xử lý.
- Không có false `true_bypass`, không dùng stale evidence để kết luận, redaction và bounded
  tail đã được chứng minh bằng runtime.

Xem verdict cuối tại [`FINAL-AUDIT-20261215.md`](./FINAL-AUDIT-20261215.md).


## Independent verification addendum - 2026-12-19

This addendum updates the local working-tree verification. Earlier entries remain historical and unchanged.

- demo-console: 62 passed (58 server + 4 browser), exit 0, with pytest cache disabled.
- waf-crs: 9 passed + 13 subtests; scripts: 35 passed; web-app: 12 passed + 5 subtests.
- waf-ml: 27 passed + 4 InconsistentVersionWarning because host sklearn 1.9.1 loaded an artifact trained with 1.7.1. These warnings do not establish artifact compatibility. The Docker ML image had previously been verified as sklearn 1.7.1.
- Total: 145 passed plus 18 subtests, with no test failures. Ruff, Node syntax check, and Compose config passed.
- Isolated live Docker stack: 6/6 services healthy, loopback only. Benign journey was pass_without_effect; hpp-mal-001 was blocked; hpp-mal-004 was true_bypass in CRS-only with DB row 2 and fresh correlated evidence, and blocked in hybrid by ML. CRS/app records had matching request IDs, valid timestamps, and source metadata.
- Matrix available: CRS PL1/PL2 allow and PL3 block; ML blocked all three. X-ray single/duplicate both returned row [2] with no WAF or DB change. RUN-A replay had 111 rows and matching hash.
- Browser live check: Presenter step 1 rendered; X-ray ran; 390/768/1280 widths had no horizontal overflow; no page errors.
- App restart check: healthy, /healthz OK, and id=1+1 returned row 2.
- Bounded-tail audit on a 220,439,203-byte file: 24.84 ms average, 2,891,719-byte Python peak allocation, 393,216 bytes read per pass.
- Limitation: CI had not run on these changes at audit time. Local tests/runtime passed; CI status must be checked after push. No model, corpus, labels, threshold, locked evidence, or CRS policy changed.
- Isolated Docker services were stopped after checks; temporary audit data was preserved; no volumes were removed.
