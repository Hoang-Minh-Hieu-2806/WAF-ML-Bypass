# Final audit — `demo-console/` ngày 15/12/2026

**Verdict: READY FOR DEMO**

Phạm vi: 20 finding của [`AUDIT-20261215.md`](./AUDIT-20261215.md), cộng một lỗi
availability phát hiện trong lần chạy gate cuối (F-21). Baseline audit:
`1e81025` (nhánh `feat/demo-console-polish`). Code/test remediation nằm ở
`bfff287b86019ea2f9ca830bd7fa646f06e9529f`; README cuối ở
`f396398d6638ec9c39c5a8693248a618be12b1aa`. Hai file log/audit này đang untracked, chưa
commit/push; không rewrite history.

## 1. Kết luận điều hành

- **19/20 finding audit gốc đã Verified** bằng test hoặc runtime.
- **1/20 finding Accepted**: F-19 (Low, lịch sử commit). Không thể sửa nếu không rewrite
  history — bị cấm trong yêu cầu. Không ảnh hưởng runtime/demo.
- **Không còn finding High hoặc Medium chưa xử lý.**
- **Không còn false `true_bypass`** trong các kịch bản preset, outage ML/App, stale evidence.
- **F-21** (mới, Low) đã sửa: CRS readiness probe thiếu `Accept` từng làm PL3 báo sai và
  tab Ma trận unavailable; nay matrix chạy đúng.
- Test/lint/CI/Docker/frontend/security gate đều pass.
- Lưu ý số lượng: audit gốc có **8 Low** (F-13…F-20), không phải 7; cả 8 đã được
  xử lý/đánh giá (7 Verified + F-19 Accepted).

## 2. Gate checklist bắt buộc

| Gate | Kết quả | Bằng chứng |
|---|---|---|
| Liệt kê đủ 20 finding | **PASS** | Bảng §4 + `REMEDIATION-LOG.md` §1 |
| Không còn High chưa xử lý | **PASS** | F-01/F-02/F-03 Verified |
| Mỗi Medium/Low có verdict | **PASS** | 9 Medium Verified; 8 Low: 7 Verified + F-19 Accepted |
| Không false `true_bypass` | **PASS** | 4 preset × 2 mode; ML/App outage; test suite |
| Không dùng stale evidence | **PASS** | App outage → `STALE_EVIDENCE`, `query/row_ids=null`; X-ray `db_comparable=false` |
| Redaction được chứng minh | **PASS** | Live query secret không lộ; test header/JSON/encoded/nested |
| Tail đọc bounded | **PASS** | Audit 205.6 MB, 9.43 ms/lần, 394 record; test đếm bytes ≤ 1 MB |
| `/api/explain` không 500 khi validate | **PASS** | list → 400, 5000 ký tự → 400, 70 KB → 413, valid → 200 |
| Legacy `/demo` đã xoá/deprecated | **PASS** | Live `:8082/demo` → 404; test absence; docs đã bỏ |
| Presenter bước 1 có dữ liệu | **PASS** | Live `Bước 1/6`, `present-live` 2111 ký tự |
| README đúng số test | **PASS** | README ghi 56 passed; pytest thực tế 56 |
| `pytest` exit 0 | **PASS** | 56 passed, EXIT=0; explicit basetemp cũng 56 |
| Docker + frontend + security regression | **PASS** | 6 service healthy; 4 browser test; 52 server test; live gate 25/25 |

## 3. Bằng chứng gate cuối

### 3.1 Test suites

| Suite | Kết quả | Exit |
|---|---:|---:|
| `demo-console` | **56 passed** (52 server + 4 browser) | 0 |
| `waf-crs` | **9 passed** (+13 subtests) | 0 |
| `scripts` | **35 passed** | 0 |
| `web-app` | **12 passed** (+5 subtests) | 0 |
| `waf-ml` | **27 passed** (với ci_backend + uvicorn) | 0 |
| **Tổng** | **139 passed, 0 failed** | 0 |

Chạy riêng `demo-console` hai lần thường và một lần `--basetemp` explicit: cả ba đều
56 passed, EXIT=0, không còn traceback cleanup Windows.

### 3.2 Lint/validate/CI

```text
ruff check demo-console                  -> All checks passed!
node --check demo-console/static/app.js  -> EXIT=0
docker compose ... config --quiet        -> EXIT=0
yaml.safe_load(.github/workflows/ci.yml) -> YAML_OK
```

CI đã có bước lint `demo-console`, `node --check` và compose config; báo cáo ruff toàn repo
có thêm `demo-console`.

### 3.3 Docker/frontend

- `docker compose -f docker-compose.yml -f docker-compose.demo.yml ps`: 6/6 `healthy`
  (`waf-app`, `waf-crs`, `waf-crs-pl2`, `waf-crs-pl3`, `waf-db`, `waf-ml`).
- Browser live: presenter bước 1 chạy live; bước 2 blocked có nhãn “CHỈ LÀ GIẢ THUYẾT”;
  anomaly score 5; chart legend 3 + dash pattern; matrix 3 rows; replay 111→27; no-store;
  `PAGE_ERRORS=[]`.
- 4 browser smoke test pass, gồm test lặp 5 lần cho matrix/filter.

### 3.4 Live security/evidence gate (25/25 PASS)

Các kết quả chính:

```text
status:  LIVE, model=lr-tfidf-3cls-1.16, matrix_ready=true, 3 upstream ok
journey: hpp-ben-001 pass_without_effect; hpp-mal-001 blocked;
         hpp-mal-004 CRS=true_bypass; hpp-mal-004 hybrid=blocked;
         xss-hpp-mal-001 blocked; benign không bao giờ true_bypass
correlation: app/audit/ML đều có request-id; app direct dùng <rid>-app;
             audit header X-Lab-Request-Id đúng
xray: duplicate_run=true, changes_waf=false, changes_db=false;
      blank duplicate: duplicate_run=false, comparables=false, changes=null
replay: RUN-A 111 rows, hash_match=true; filter hpp 27 rows
matrix: available=true; PL1/PL2 CRS allow, PL3 CRS block; ML block cả 3
explain: 400/400/413 cho input xấu; valid 200
redaction: không lộ hunter2/abc123/k9; có [REDACTED]
legacy: :8082/demo = 404
static: /, /app.js, /style.css = Cache-Control: no-store
tail: audit 205.6 MB, trung bình 9.43 ms/lần, 394 record
```

Outage runtime (server phụ):

```text
ML chết:  mode=DEGRADED, verdict=inconclusive, true_bypass=false,
          ml_state=UPSTREAM_ERROR, evidence_fresh=false
App chết: mode=DEGRADED, verdict=inconclusive, true_bypass=false,
          evidence=STALE_EVIDENCE, query/row_ids=null
```

## 4. Verdict từng finding

| ID | Mức | Verdict | Bằng chứng chính |
|---|---|---|---|
| F-01 | High | **Verified** | 56 passed, exit 0, không traceback; explicit basetemp |
| F-02 | High | **Verified** | correlation id; outage → inconclusive; test stale/outage |
| F-03 | High | **Verified** | `/demo` 404; test absence; docs bỏ route |
| F-04 | Medium | **Verified** | redaction header/JSON/encoded/nested; live không lộ secret |
| F-05 | Medium | **Verified** | bounded tail 2 MB; 205.6 MB log 9.43 ms; test đếm bytes |
| F-06 | Medium | **Verified** | `effect_without_bypass`/`unclassified`; test path ngoài lab |
| F-07 | Medium | **Verified** | 400/400/413; test explain + body limit |
| F-08 | Medium | **Verified** | X-ray request-id; blank duplicate null; test stale |
| F-09 | Medium | **Verified** | Presenter bước 1 live; browser test |
| F-10 | Medium | **Verified** | README 56; DEMO 15/12; 6 service; bỏ `/demo` |
| F-11 | Medium | **Verified** | 56 test; browser smoke; ruff/node CI |
| F-12 | Medium | **Verified** | parse `Total Score`; live anomaly 5; unit test |
| F-13 | Low | **Verified** | `effect_hypothetical`; live/browser “CHỈ LÀ GIẢ THUYẾT” |
| F-14 | Low | **Verified** | filter auto-load; matrix fallback; browser test |
| F-15 | Low | **Verified** | ARIA, live region, contrast, legend/dash; browser test |
| F-16 | Low | **Verified** | redirect loopback, body cap, model SHA-256, no-store; test |
| F-17 | Low | **Verified** | glossary/UI; 921180 = protocol-anomaly, detected=false |
| F-18 | Low | **Verified** | CI lint/node/compose; ruff clean; YAML OK |
| F-19 | Low | **Accepted** | lịch sử commit; không rewrite history; process-only |
| F-20 | Low | **Verified** | no-store cho `/`, `.js`, `.css`; test + live |
| F-21 | Low (mới) | **Verified** | CRS probe Accept/Host; matrix available; test cells |

Chi tiết từng finding và lệnh chạy: [`REMEDIATION-LOG.md`](./REMEDIATION-LOG.md).

## 5. Residual risks / điều kiện demo

1. **F-19 (Accepted):** lịch sử commit cũ không được sửa. Không ảnh hưởng runtime. Từ nay
   commit message phải khớp diff, revert phải cập nhật docs/test count.
2. **Console local-only:** không auth/CORS, chỉ bind `127.0.0.1`. Không đổi sang `0.0.0.0`
   khi demo. Đây là thiết kế có chủ đích cho lab.
3. **Browser test trong CI:** CI không cài Chromium nên 4 browser test sẽ skip; 52 server
   test vẫn chạy và pass. Trên máy demo có Chromium, cả 4 test chạy thật.
4. **sklearn version:** artifact v1.16 train bằng sklearn 1.7.1, máy gate dùng 1.9.1 nên có
   `InconsistentVersionWarning`; model vẫn load qua hash pin và cho kết quả ổn định. Không
   retrain/đổi artifact.
5. **ML v1.16 khác bằng chứng v1.4 trong report:** hybrid chặn `hpp-mal-004` bằng ML
   (SQLi ~0.75). Đây là hành vi model đang serve, đã ghi trong README/report. Khi demo nên
   nói rõ đây là lớp phòng thủ thứ hai, không phải regression.
6. **Log tăng:** audit log hiện 205.6 MB, không rotate. Tail đã bounded nên không còn đọc
   toàn file, nhưng nên dọn/rotate trước demo dài ngày nếu ổ đĩa hạn chế.
7. **F-21:** readiness probe phụ thuộc CRS không chặn `Host: localhost` + `Accept: */*`.
   Nếu đổi CRS policy làm chặn chính probe này, matrix có thể báo unavailable; khi đó dùng
   Replay. Đã có fallback UI.

## 6. Ký kết

- Audit gốc: 3 High / 9 Medium / 8 Low.
- Kết quả: **19 Verified, 1 Accepted (Low), 1 additional finding fixed**.
- Không có unresolved High/Medium.
- Không có thay đổi model, threshold, corpus, hash, ground truth hay WAF policy.
- Không commit/push/merge, không rewrite history.

**READY FOR DEMO** — với điều kiện demo chạy local, bind `127.0.0.1`, dùng
`docker-compose.demo.yml` cho tab Ma trận, và ghi nhận F-19 là nợ quy trình đã được
chấp nhận.


## Independent addendum - 2026-12-19

The 2026-12-15 audit above remains historical and was not rewritten. Rechecking the working tree on 2026-12-19 produced 62 passing demo tests and 145 passing tests plus 18 subtests across demo/CRS/scripts/web-app/ML. Ruff, Node syntax check, Compose config, live journeys, matrix, X-ray, RUN-A replay, and responsive browser smoke checks passed. Details and limitations are recorded in [REMEDIATION-LOG.md](./REMEDIATION-LOG.md).

**Status:** READY FOR LOCAL DEMO; CI for this commit is pending. CI had not run on these edits at the time of this audit. Branch feat/demo-console-polish is already contained in main (ancestor; no merge remains). Audit edits were uncommitted when this addendum was written. No model, corpus, locked evidence, threshold, or CRS policy changed.
