# Implementation Status — audit thực địa lại (03/12/2026)

> File mới, không ghi đè `report/implementation-status.md` (snapshot 26/10/2026).
> Audit không tin dòng “✅ Hoàn thành” trong README/report: chạy test thật, so hash
> artifact/raw evidence, đọc code thật và kiểm tra runtime Docker. Mọi số liệu dưới
> đây có evidence path/hash đi kèm.

## Cách audit

```powershell
$env:PYTHONUTF8='1'
python -m unittest discover -s waf-crs -p "test_*.py" -v            # 9 tests OK
python -m unittest discover -s web-app -p "test_*.py" -v            # 12 tests OK
docker compose exec -T waf-ml python -m unittest test_train test_train_xss_augmented -v  # 9 tests OK
python dataset/bypass/validate_corpus.py                            # 37 unique cases OK
docker compose ps ; curl http://127.0.0.1:8082/health ; docker compose exec -T waf-crs printenv BLOCKING_PARANOIA
Get-FileHash -Algorithm SHA256 <artifact / locked results>
```

## Bảng tổng quan

| Component | Implemented | Test status | Missing work | Evidence |
|---|---|---|---|---|
| docker-compose 4 service (web-app, waf-crs, waf-ml, db) | ✅ 4 container `Up (healthy)`; ports 8080/8081/8082 bind `127.0.0.1`; DB không publish; CRS image ghim digest | `docker compose ps` 4/4 healthy; `/health` = `lr-tfidf-3cls-1.4`; `BLOCKING_PARANOIA=1` | Không đổi default PL/model trong audit này | runtime check 03/12/2026; `docker-compose.yml:131` |
| waf-crs (ModSec 3.0.17 + CRS 4.30, PL1–3, audit JSON) | ✅ `CRS_PL` điều khiển BLOCKING+DETECTION; audit Serial JSON; init container sửa quyền audit | `python -m unittest discover -s waf-crs -p "test_*.py" -v` → **Ran 9 tests, OK** (exit 0) | Rule/exception vẫn không sửa; khuyến nghị PL ghi ở synthesis | `waf-crs/test_baseline.py`, `test_backend.py`, `run_integrated_smoke.py`; `results/tables/t03-final-synthesis-20261115.md` |
| web-app (Flask/PyMySQL, SQLi+XSS sink có chủ đích, oracle effect) | ✅ `/search`, `/product`, `/login`, `/comment`, `/comment-escaped`; JSONL `X-Lab-Case-ID`; first-value-wins | `python -m unittest discover -s web-app -p "test_*.py" -v` → **Ran 12 tests, OK** (exit 0) | — | `web-app/app.py`, `web-app/test_app.py`, corpus v2 10 case XSS |
| Corpus bypass 37 case (4 nhóm C4, hash khóa) | ✅ 27 legacy SQLi + 10 XSS; by technique: case-comment 11, double-encoding 8, hpp 9, parsing-discrepancy 9 | `python dataset/bypass/validate_corpus.py` → **passed: 37 unique cases**, exit 0 | Không gộp case mới vào corpus đã ký G3 | `dataset/bypass/*/cases.json`; `dataset/bypass/validate_corpus.py` |
| ML-WAF dataset/train (v1.4 serve) | ✅ fit 33,118 dòng (benign 17,145 / sqli 7,372 / xss 8,601); TF-IDF char_wb + LR 3 lớp; artifact track | `docker compose exec -T waf-ml python -m unittest test_train test_train_xss_augmented -v` → **Ran 9 tests, OK** (exit 0) | `test_app.py` không chạy được trong image hiện tại: starlette.testclient thiếu `httpx2` — ghi là **NOT RUN**, không tính PASS/FAIL | `waf-ml/test_train.py`, `test_train_xss_augmented.py`; `waf-ml/artifacts/v1.4/` |
| Artifact hash integrity | ✅ v1.4 `model.joblib` SHA-256 `ba2b8d8ff1008db4e394c769a8710c10c131ca1027266a38517248fb7da2c54c` khớp bảng gốc | `Get-FileHash` 03/12/2026; v1.6 `bd7354d0…` / `2d8482ac…` khớp bảng; locked RUN-A `72d43c4d…`, RUN-B `936b863a…` khớp bảng promote | — | `results/tables/v1.4-xss-augmentation-20261114.md:21`, `v1.6-source-multiclass-labeval-20261201.md:12-13`, `v1.4-promotion-20261201.md:24-25`, `results/raw/locked/` |
| `scripts/run_experiment.py` + 37-case matrix | ✅ chạy RUN-A/RUN-B 111 rows/run; hash khớp; 0 lệch quyết định so với baseline v1.1 | Đã so hash raw locked ở mục trên; không chạy lại corpus 37-case trong audit này để tránh đổi evidence đã khóa | — (gap #1 WAF-A-MoLE đã xử lý ở dòng dưới) | `results/raw/locked/20261201T130017Z-f6569fc7-results.json`, `...a12da4de...`; `results/tables/g3-candidate-metrics-v1.4-37case-20261114.md` |
| Tool corroboration | ✅ wafw00f + sqlmap (15/11) và WAF-A-MoLE PL1–PL3 (03/12) | WAF-A-MoLE: 3 run, hashes `3bde8da8…`/`03fd3bd5…`/`20ba85a3…`, 0 allowed, 0 true bypass; wafw00f raw vẫn không retained như đã ghi | — | `results/tables/tools-corroboration-20261115.md`; `results/tables/wafamole-corroboration-20261203.md`; `results/raw/wafamole/` |
| OOF/group-disjoint cho model serve | ⚠️ A1–A5 dạng family id thật vẫn **NOT EVALUATED**; đã bổ sung OOF pseudo-family 0.9975 (external 0.9960) | Artifact `waf-ml/artifacts/v1.7-pseudo-family-oof/`: model `892aede1…`, metrics `eee86878…`; near-duplicate 0.90 gặp memory error nên dùng template signature, ghi rõ | — (muốn PASS A1–A5 cần dataset có family id thật) | `results/tables/v1.4-oof-group-disjoint-20261203.md`; `results/tables/v1.4-promotion-20261201.md:42-44` |
| Parsing-discrepancy bonus (+10%) | ⚠️ corpus gốc 0/4; đã thêm 6 case phụ, vẫn **0 true bypass** kèm root-cause 4 lớp | RUN-A2 `20261203T145149Z-6ac63846` sha `eebca45d…`, RUN-B2 `20261203T145217Z-ec6ceb45` sha `06025300…`; 18 rows/run, 0 incomplete | — (bonus dương cần lab parser-mismatch mới; không gộp corpus khóa) | `results/tables/parsing-discrepancy-extended-20261203.md`; `results/tables/t03-final-synthesis-20261115.md:12,14,34` |
| README/version sync | ✅ checklist tick đúng, model v1.4 nhất quán, đã thêm dòng trạng thái 03/12 | grep repo: `lr-tfidf-3cls-1.1` chỉ ở ngữ cảnh baseline lịch sử; hai bảng cũ chỉ chú thích thời điểm | — | `README.md:1028,1049-1055`, `docs/architecture.md:12-14`, `docs/quickstart-lab.md:49-51,87-89`, `report/audit-followup-20261203.md` |

## Inconsistency + hành động

1. `test_app.py` của `waf-ml` **không chạy được** vì image thiếu `httpx2` — đây là dependency test, không phải lỗi ứng dụng; ghi NOT RUN, không sửa image trong audit.
2. Run `run_experiment.py` để stack ở PL cuối của run (`docs/quickstart-lab.md`); trước demo/verify phải đưa về PL1 (`$env:CRS_PL='1'; docker compose up -d --wait`) — lab hiện đã ở PL1.
3. Không đổi `docker-compose.yml` (v1.4 default), không đổi corpus 37-case, không commit/push trong audit này.
4. Ba gap còn lại được xử lý ở các file bổ sung trong `report/audit-followup-20261203.md` (sau khi hoàn thành).

## Methodological constraints đã tuân thủ

- Chỉ lab Docker tự dựng; không target production hay WAF-as-a-Service.
- Không sửa hash artifact, không gộp case mới vào corpus đã ký G3, không đổi default PL/model.
- Kết quả âm được giữ nguyên là âm; không “làm đẹp” số liệu.
