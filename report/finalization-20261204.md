# T03 finalization — 04/12/2026

Scope: final report synchronization and submission/publication housekeeping.
The served model remains `lr-tfidf-3cls-1.4`, CRS remains PL1, and no candidate
was promoted. No file under `results/tables/`, `results/raw/`, or
`dataset/bypass/` was modified. No new hashes were introduced.

## Part A — Official report synchronized

- Added §12 to `report/final-report-t03.md`, summarizing the original A1–A5
  evaluation gap and all four v1.8–v1.11 rounds, including the pseudo-family
  optimistic-bias warning, the v1.9 benign/XSS trade-off, the v1.10 boundary
  results and non-matched comparison protocol, and the v1.11 small external
  gain that closed the track without promotion.
- The report explicitly retains: **33,118 dòng gốc vẫn NOT EVALUATED
  family-disjoint**.
- Added the paired Vietnamese search result to §7: accented terms blocked
  0/10 at PL1, 0/10 at PL2, and 10/10 at PL3; 9/10 pairs changed from allowed
  plain text to blocked accented text at PL3. The report records rule 920272,
  final blocking rule 949110, and 942460 matches on three terms, while limiting
  the recommendation to the measured SQLite search endpoint.
- Updated the README audit line to link to both report sections.

## Part B — Stale documentation

- Replaced the ML requirements' Phase 1 stub comments with the current pinned
  runtime description.
- Changed the README status badge to completed, removed the obsolete TBD matrix,
  updated completed/in-progress wording, and marked its roadmap as the original
  plan rather than current task status.
- Added archive notes to the dated execution plan, midterm report, and technical
  design so their historical week/status estimates are not mistaken for current
  status. The October implementation audit was already marked historical.
- Repository-wide stale-status search found no other active TBD/development
  status. The remaining expected/future wording is inside dated historical
  planning/audit records or describes a real limitation (for example, tests or
  family-disjoint evaluation that remain unevaluated); those statements were
  preserved.

## Part C — Reproducibility note added

The following text was added to `docs/quickstart-lab.md`:

> Trước lần build đầu, tải `Morzeux/HttpParamsDataset` từ Kaggle và đặt hai file
> `payload_train.csv` và `payload_test.csv` tại
> `dataset/raw/httpparamsdataset/` (tạo thư mục nếu chưa có). Đây là raw input
> không được lưu trong Git; `docker/waf-ml/Dockerfile` cần thư mục này khi build
> image ML. Thiếu một trong hai file sẽ làm bước Docker build thất bại.

No raw dataset was added to the repository.

## Part D — Optional CV-ready additions

- Added `waf-ml/MODEL_CARD.md` with the v1.4–v1.11 history, limitations, and
  non-promotion decisions, using existing evidence only.
- Added `.github/workflows/ci.yml` for the 11 existing test modules on pushes
  and pull requests to `main`; Ruff findings are reported without failing the
  build for style. A loopback backend stub lets the ML proxy contract tests run
  without Docker or the ignored raw dataset.
- Added a 7-bullet English TL;DR at the top of `README.md`.

CI and tests were not run locally in this finalization pass.

## Files changed

- `.github/scripts/ci_backend.py`
- `.github/workflows/ci.yml`
- `README.md`
- `docs/quickstart-lab.md`
- `report/execution-plan-v3.1-2-tuan.md`
- `report/final-report-t03.md`
- `report/finalization-20261204.md`
- `report/midterm-giao-an.md`
- `report/technical-design-v3-xss.md`
- `waf-ml/MODEL_CARD.md`
- `waf-ml/requirements.txt`

## `git diff --stat`

```text
 .github/scripts/ci_backend.py        | 19 ++++++++
 .github/workflows/ci.yml             | 59 +++++++++++++++++++++++
 README.md                            | 43 +++++++++--------
 docs/quickstart-lab.md               |  6 +++
 report/execution-plan-v3.1-2-tuan.md |  4 ++
 report/final-report-t03.md           | 50 +++++++++++++++++++
 report/finalization-20261204.md      | 93 +++++++++++++++++++++++++++++++++++
 report/midterm-giao-an.md            |  4 ++
 report/technical-design-v3-xss.md    |  2 +
 waf-ml/MODEL_CARD.md                 | 73 +++++++++++++++++++++++++++
 waf-ml/requirements.txt              |  4 +-
 11 files changed, 335 insertions(+), 22 deletions(-)
```
