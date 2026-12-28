# Optional — Model Card: T03 ML-WAF

## Intended use

The model is a research component in the local T03 WAF lab. It scores HTTP
request text as `benign`, `sqli`, or `xss`; the surrounding service applies the
configured enforcement policy. It is not evaluated as a production traffic
detector.

## Served model

The lab serves `lr-tfidf-3cls-1.21` by explicit owner override on 27/12/2026 with CRS at PL1. v1.21's frozen 480-case mixed SQLi+XSS held-out evaluation (240 malicious / 240 benign, 4 techniques × 120) passed gates 1–4 and 6 but **failed Gate 5** with 15 invalid/incomplete rows caused by runtime timeouts and log corruption (not model-verdict failures), so v1.21 was **not gate-promoted**; the owner override and Gate 5 failure are disclosed (`results/v121/AUDIT-v121.md`, `results/v121/PROMOTION-20261227.md`). v1.21 has 36,048 fit rows, family-disjoint OOF macro-F1 0.9274 (below v1.19's 0.9607), and external payload-level macro-F1 0.9970; its measurable gain is standalone ML-probe SQLi blocking 70→98 per PL, with no end-to-end bypass/FP change on the 480-case corpus and locked-37 outcomes identical to v1.19. The previous gate-passing serving version v1.19 was promoted on 25/12/2026 after the frozen v1.19b 320-case mixed SQLi+XSS held-out evaluation (160 malicious / 160 benign) passed all five preregistered gates against v1.16: Hybrid true bypass 0 at PL1–3, Hybrid benign-blocked `[8,55,114] → [7,54,114]`, locked 37 unchanged, 0 invalid rows, reproducible hashes. v1.19 has 40,287 fit rows (33,048 base + 4,239 benign counterexamples + 3,000 family rows), family-disjoint OOF macro-F1 0.9607, and external payload-level macro-F1 0.9980 vs 0.9960 for v1.4. Disclosed caveats: standalone ML-probe SQLi regression of v1.19 (`ML-blocked 79→49/80`, `ML true bypass 1→12`) and the earlier v1.17 JSON-escape augmentation interpretation require reviewer acceptance before over-claiming. The owner's version choice establishes project scope; it does not establish that v1.21 beats every earlier version on every metric. Previous serving versions v1.19 and v1.16 (selected 21/12/2026, EV-42) remain preserved as historical evidence.

## Training data and method

- Served v1.21 has 36,048 fit rows (v1.20 base assembly plus controlled HPP-merge variants derived only from pre-balance training rows; see `waf-ml/artifacts/v1.21/metrics.json` and `waf-ml/PREREG-v121.md`).
- v1.19 (previous gate-passing serving version) has 40,287 fit rows: 33,048 base rows (the v1.4 base after the lab-overlap filter), 4,239 benign encoded/escaped/case counterexamples (v1.19 base = 37,287), and 3,000 balanced family-annotated rows (1,000 per class, 63 families). The original v1.4 base combines the HttpParams training split, lab corpus rows, and a sampled Mendeley XSS source: 33,118 rows (17,145 benign, 7,372 SQLi, 8,601 XSS).
- The source datasets do not provide family labels for the original 33,118
  rows. Their family-disjoint evaluation is therefore **NOT EVALUATED**.
- The classifier uses character-level TF-IDF (`char_wb`, n-grams 1–2,
  `sublinear_tf=True`) with Logistic Regression (`C=2.0`). The served service
  uses the configured attack-score threshold of 0.5.
- v1.8–v1.10 add 2,082 rows with source-defined or generator-defined family
  labels for a separate family-disjoint evaluation. These results do not
  establish family-disjoint performance for the original 33,118 rows.

## Version history

| Version | Evaluation and decision |
|---|---|
| v1.4 | Served baseline until 13/12/2026. External payload-level macro-F1 0.9960; family-disjoint evaluation of the original training rows remains NOT EVALUATED. |
| v1.5 | Large Mendeley expansion reduced XSS recall to 123/177 and macro-F1 to 0.8375 on the same HttpParams test; not promoted. |
| v1.5.1 | Source-weighted candidate reached macro-F1 0.9940 and XSS recall 171/177 on that test; below v1.4, with a sklearn-version difference that prevents isolating the weighting effect; not promoted. |
| v1.6 | Multi-Class Web Attack source candidate. It introduced 2/11 benign false positives in the lab comparison and changed the sole corpus bypass decision; OOF/group was not evaluated; not promoted. |
| v1.7 pseudo-family | Validation-only pseudo-family OOF macro-F1 0.9975. Groups were inferred from templates, not supplied family metadata; this is not family-disjoint evidence for the original rows. |
| v1.8 | Family-disjoint OOF on 1,082 new labeled rows: macro-F1 0.7994, benign F1 0.6729. This raised an optimistic-bias warning for the earlier pseudo-family result; the datasets differ, so the scores are not a controlled comparison. Not promoted. |
| v1.9 | Family-disjoint macro-F1 0.7630; benign F1 improved to 0.8302, while XSS F1 fell to 0.6551. The benign/XSS trade-off remained; not promoted. |
| v1.10 | Family-disjoint macro-F1 0.8403 on 2,082 new rows. The boundary improved but still confused benign HTML and adjacent XSS; comparison evidence did not justify replacing the served v1.4; not promoted. |
| v1.11 | Full fit reproduced the v1.10 model. External payload-level macro-F1 was 0.9980 versus 0.9960 for v1.4, a 0.0020 gain below the recorded 0.01 practical-significance threshold; track closed without promotion. |
| v1.16 | Balanced 2,208 family rows (736/class, 63 families); 35,256 fit rows; family-disjoint OOF macro-F1 0.9254; external payload-level macro-F1 0.9989 vs 0.9960 for v1.4. Served by owner override from 13/12/2026 and selected primary 21/12/2026 (EV-42); separate 37-case runs recorded 20/12/2026 (EV-30/31). |
| v1.17 | 36,048 fit rows (added JSON-escape SQLi variants); family-disjoint OOF macro-F1 0.9460; preregistered held-out evaluations; not promoted. |
| v1.18 | 36,048 fit rows (added XSS evasion variants); family-disjoint OOF macro-F1 0.9607; external payload-level macro-F1 0.9980; not promoted. |
| v1.19 | 40,287 fit rows (33,048 base + 4,239 benign counterexamples + 3,000 family rows); family-disjoint OOF macro-F1 0.9607; external 0.9980. Passed 5/5 preregistered gates on frozen v1.19b 320-case mixed held-out; promoted primary/serving 25/12/2026 (EV-51). Disclosed caveat: standalone ML-probe SQLi regression. |
| v1.20 | 400-case holdout evaluation failed Gate 3; not promoted (`results/v120/AUDIT-v120.md`). |
| v1.21 | 36,048 fit rows (v1.20 base assembly + controlled HPP-merge variants); family-disjoint OOF macro-F1 0.9274; external 0.9970. Frozen 480-case mixed held-out: gates 1–4 and 6 pass, **Gate 5 fails** (15 invalid/incomplete rows from runtime timeouts/log corruption, not model-verdict failures). Not gate-promoted; owner override 27/12/2026 to primary/serving with Gate 5 failure disclosed. |

## Known limitations

- Family-disjoint evaluation remains **NOT EVALUATED** for the original 33,118
  HttpParams/Mendeley rows because they lack family metadata. Do not describe
  the added-family evaluations as resolving this gap.
- The v1.8–v1.10 family-disjoint results cover only added rows. They are not a
  full-training-set family-disjoint score.
- Benign HTML and XSS syntax overlap. In v1.10 OOF, 84/180 benign HTML examples
  were predicted as XSS and 89/180 adjacent XSS examples as benign.
- The v1.10-to-v1.4 comparison used different training conditions: v1.4 had
  the 33,118-row base, while v1.10 OOF folds trained on subsets of the 2,082
  added rows. Its result is not a controlled architecture comparison.
- External holdout scores are payload-level, not family-disjoint; Mendeley XSS
  samples are safety-neutralized and do not establish executable-XSS detection.

## Promotion decision

The dataset-expansion track closed at v1.11 and no candidate from v1.5 through v1.20 passed a preregistered promotion gate (v1.20 failed Gate 3). On 21/12/2026 the project owner selected v1.16 as primary for the whole project (EV-42). On 25/12/2026 the owner promoted **v1.19** to primary/serving after the frozen v1.19b 320-case mixed SQLi+XSS held-out evaluation passed all five preregistered gates against v1.16. On 27/12/2026, after the frozen 480-case v1.21 evaluation passed gates 1–4 and 6 but failed Gate 5, the owner explicitly overrode the gate and chose **v1.21** as primary/serving; the lab serves v1.21 with CRS PL1, and the Gate 5 failure (15 invalid/incomplete evidence rows) is disclosed. On 28/12/2026 the owner approved the nine-document v1.21 submission package and set the submission verdict **`READY`** with the definition: "READY = chủ đồ án đã duyệt gói nộp v1.21 theo owner override, các caveat được công bố đầy đủ. READY KHÔNG có nghĩa mọi gate đã đạt." Disclosed caveats remain: Gate 5 failure and lower OOF macro-F1 of v1.21, no end-to-end bypass/FP improvement on the 480-case corpus, post-hoc 204-case headline (EV-50), standalone ML-probe SQLi regression of v1.19 (`ML-blocked 79→49/80`, `ML true bypass 1→12`), and the v1.17 JSON-escape augmentation interpretation. The approval is an owner decision (EV-58), not new experimental evidence, and does not turn Gate 5 into a pass; these are management/version-selection decisions, not experimental proof that v1.21 beats every earlier version on every metric.

## Evidence

This card summarizes the existing records in
`results/tables/v1.4-promotion-20261201.md`, the v1.5/v1.5.1/v1.6 evaluation
tables, `results/tables/v1.4-oof-group-disjoint-20261203.md`,
`report/v1.8-family-disjoint-analysis-20261204.md`,
`report/v1.9-analysis-20261204.md`, `report/v1.10-analysis-20261204.md`,
`results/tables/v1.11-full-fit-external-20261204.md`, and the final report. It
adds no new experiment or metric.
