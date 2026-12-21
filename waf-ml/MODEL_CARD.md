# Optional — Model Card: T03 ML-WAF

## Intended use

The model is a research component in the local T03 WAF lab. It scores HTTP
request text as `benign`, `sqli`, or `xss`; the surrounding service applies the
configured enforcement policy. It is not evaluated as a production traffic
detector.

## Served model

The lab serves `lr-tfidf-3cls-1.16` with CRS at PL1. On 21/12/2026 the project owner selected v1.16 as the primary version for the whole project (EV-42); the serving override was first applied on 13/12/2026. v1.16 has 35,256 fit rows, 2,208 family rows across 63 families (736 per class), family-disjoint OOF macro-F1 0.9254, and external payload-level macro-F1 0.9989 versus 0.9959 for v1.4 (+0.0030, below the 0.01 significance threshold). v1.4 remains the stronger model on the 2,082-row family set when predicting directly (0.9128 vs 0.8403 for v1.10). The owner's version choice establishes project scope; it does not establish that v1.16 beats v1.4 on every metric.

## Training data and method

- v1.4 combines the HttpParams training split, lab corpus rows, and a sampled
  Mendeley XSS source. The recorded fit has 33,118 rows: 17,145 benign,
  7,372 SQLi, and 8,601 XSS.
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

The dataset-expansion track closed at v1.11 and no candidate from v1.5 through v1.15 was promoted. On 21/12/2026 the project owner selected v1.16 as primary for the whole project; the lab serves it with CRS PL1. This is a version-selection decision, not new experimental evidence that v1.16 beats v1.4 on every metric.

## Evidence

This card summarizes the existing records in
`results/tables/v1.4-promotion-20261201.md`, the v1.5/v1.5.1/v1.6 evaluation
tables, `results/tables/v1.4-oof-group-disjoint-20261203.md`,
`report/v1.8-family-disjoint-analysis-20261204.md`,
`report/v1.9-analysis-20261204.md`, `report/v1.10-analysis-20261204.md`,
`results/tables/v1.11-full-fit-external-20261204.md`, and the final report. It
adds no new experiment or metric.
