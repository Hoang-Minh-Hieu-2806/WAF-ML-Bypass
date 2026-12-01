# Dataset-source trial — 2026-11-15

**Follow-up 01/12/2026:** Multi-Class v2 was selected as the supplementary source and packaged as candidate `waf-ml/artifacts/v1.6/`. Locked RUN-A/RUN-B and the no-promotion decision are in [v1.6 lab evaluation](v1.6-source-multiclass-labeval-20261201.md). The source remains a trial; v1.1 still serves.

## Scope and environment

Exploratory audit of three proposed sources for the current request-payload WAF classifier. A separate candidate was trained only from the source that was available and compatible enough to test. No baseline artifact, production service, 37-case evidence, or corpus file was modified. The candidate is not promoted. Because the fit includes the lab corpus, RUN-A/RUN-B on this artifact are operational integration checks only; they cannot serve as independent model-quality or promotion evidence.

Training used the existing v1.4 fit rows (33,118, including lab-derived rows/variants from `dataset/bypass`) plus 6,410 unique rows from the Multi-Class source, with the existing TF-IDF char n-gram + LogisticRegression settings. It ran in the repo's Docker image: Python 3.11, scikit-learn 1.7.1, NumPy 1.26.4, SciPy 1.13.1. New-source split: normalized text SHA-256 first-byte bucket `<51/256` as holdout; no family IDs, so the split is payload-level.

## Source audit

| Source | File-level finding | Decision |
|---|---|---|
| [Multi-Class Web Attack Dataset, v2](https://data.mendeley.com/datasets/zhzd5j9ffy/2) | Downloaded `baseline_dataset.csv` (25,736 rows; SHA-256 `d3b3509555924de6e1d37522806f2debd97ea6659e8254a95ad98d19c28a24d`). Raw labels: Normal 12,000; XSS 3,057; SQLi 3,216; CMDi 2,568; LFI 3,000; SSRF 1,895. The file has `method`, `url`, `payload`, 56 engineered features and `label`. Only Normal/XSS/SQLi were considered. Using the WAF's current query-value/body extraction left 8,475 unique usable payloads after removing 830 duplicate rows and one conflicting payload (`@`); 8,967 in-scope rows had no scoreable query/body value. After exact overlap exclusion against existing project sources, 6,410 rows entered train and 1,665 clean rows remained in holdout. | **Conditional fit; P1 trial done.** Use only raw request values, never the 56 engineered features. Its raw request data does not map fully to current WAF input, and there are no family IDs. |
| [Obfuscated XSS Dataset, Mendeley v1](https://data.mendeley.com/datasets/z6xm42spk6/1) and the author's [Kaggle mirror, current v2](https://www.kaggle.com/datasets/mahadihasanshaisob/xss-payloads-with-obfuscated-llm-specialized) | Mendeley's official file-list API returns `[]`. The Kaggle page belongs to the same author and explicitly links the Mendeley DOI; its current v2 CSV is `FInal_XSS_Obfuscated_LLM.csv`, 27,314 rows, columns `Sentence,Label`, labels 5,248 benign / 22,066 XSS. These match Mendeley's published counts, but the unavailable Mendeley file prevents byte-for-byte identity verification. Kaggle v1 is a different, older 21,410-row file and was not used. Kaggle v2 reports Apache 2.0, while Mendeley reports CC BY 4.0; do not assume these licenses are interchangeable. V2 ZIP SHA-256 `454b95e4303b02e86ab92d96ecab499c455c7e752e10009598f68eb9b0d1f598`; CSV SHA-256 `26a07c058a24c605c4cb51b1521311ba03223ec293725b67839d75c7b3c4607c`. | **Author mirror file-audited; not trained.** After `strip + lowercase`, it has 27,205 unique payloads, 109 duplicate rows, and 10 conflicting-label payload groups (24 rows). Exact comparison with the existing 1,831,254-row XSS source used by v1.5 finds 10,789 shared unique payloads with matching labels; 16,416 payloads are unique to this mirror. The 10,789 shared payloads map to 10,822 mirror rows before internal dedup. |
| [RbSQLi v4](https://data.mendeley.com/datasets/xz4d5zj5yw/4) | Downloaded archive SHA-256 `f0d5ef498a933ec3edd929df234a672439ae4988ad5efa8589cdea8a42a7c390` (174,509,146 bytes). Contains one 1.39-GB CSV with 10,190,450 rows and columns `sql_query`, `injection_type`, `vulnerability_status`, plus SQL structure fields. Verified labels: 7,490,880 `No` / `None_Type` and 2,699,570 `Yes` across six SQLi categories. It contains SQL statements, not HTTP request values, and no XSS class. | **Do not add directly to this model.** It can be a separate SQL-query classification experiment after label/quality review; it is not a compatible WAF request corpus. |

## Near-duplicate and family leakage audit

The Multi-Class source provides no family IDs. A diagnostic char_wb TF-IDF (2–5 grams) cosine search found 161/1,746 payload-hash holdout rows with a nearest train payload at similarity >=0.90; 85/1,746 were >=0.95. At a 0.90 similarity graph threshold, 107 inferred lexical components crossed the hash split, containing 162 holdout rows. These are approximate lexical groups, not author-verified families, but they show the payload-level holdout is not independent. Treat its high score as potentially optimistic; family-disjoint evaluation remains outstanding. Full output: `temp/candidate-source-trial-20261115/near_duplicate_audit.json`.
## Candidate results

| Holdout | v1.4 baseline | Combined trial | Reading |
|---|---:|---:|---|
| New Multi-Class clean payload holdout (1,665 rows) | Accuracy 78.50%, macro-F1 0.793, P1 binary F1 0.835 | Accuracy 97.54%, macro-F1 0.975, P1 binary F1 0.986 | Strong gain on this payload-level source split; not family-disjoint, and likely public-template overlap remains possible despite exact dedup. |
| Existing HttpParams external holdout (10,211) | Accuracy 99.951%, macro-F1 0.9960 | Accuracy 99.951%, macro-F1 0.9978 | No accuracy change; macro-F1 slightly higher. SQLi recall moved 0.99972 → 0.99917; XSS recall moved 0.97740 → 0.98870. |
| Existing XSS-source holdout (10,000) | Accuracy 99.68%, macro-F1 0.9968; benign→XSS FPR 0.02% | Accuracy 99.56%, macro-F1 0.9956; benign→XSS FPR 0.26% | Candidate has a measurable XSS/benign false-positive regression (1 → 13 benign rows). |
| 37 lab cases, offline scores only | 0 FP, 1 FN (`hpp-mal-004`) | 0 FP, 0 FN | Candidate crosses the SQLi attack-score threshold for `hpp-mal-004` (0.250 → 0.595). This is not RUN-A/RUN-B or WAF-path evidence. |

P1 policy is evaluated as `P(sqli)+P(xss) >= 0.5`; argmax class metrics are reported separately in the raw metrics file. No threshold was tuned. The model fit totals 39,528 rows: benign 18,968; SQLi 9,886; XSS 10,674.

## Obfuscated XSS author-mirror external diagnostic

After removing normalized exact overlaps with the full XSS source already used by v1.5, deduplicating within this mirror, and dropping all 10 conflicting-label payload groups, 16,406 payloads remained: 1,761 benign and 14,645 XSS. This filtered diagnostic file has SHA-256 `3c2dd92b486774bd3a3f3dde0a1902663b576eb9c17f9ce001c9d0efd42a2f8c`.

The pinned v1.5.1 artifact (`lr-tfidf-3cls-1.5.1`, scikit-learn 1.7.1; model SHA-256 `2d52ddafdef7a6ab35c65b72024b5934cb2561ab8e8d9447d9b4bd11d64e5d79`) was scored without retraining or threshold changes. With the existing P1 policy `P(sqli)+P(xss) >= 0.5`, results were: accuracy 86.42%, XSS precision 97.83%, XSS recall 86.71%, XSS F1 0.9194, and benign FPR 16.01%. Confusion matrix `[TN, FP, FN, TP] = [1,479, 282, 1,946, 12,699]`. Argmax predicted benign 3,491, SQLi 725, and XSS 12,190; argmax XSS recall was 81.84%, benign specificity 84.50%. This is a payload-level source diagnostic with a highly imbalanced evaluation set (89.3% XSS), not family-disjoint or WAF/browser evidence. It shows this source contains useful difficult examples, but the current candidate misses many of its exact-new XSS payloads and falsely flags 16% of its benign examples.

## RUN-A / RUN-B integration results

| Run | Candidate evidence | Comparison | Reading |
|---|---|---|---|
| RUN-A direct, `20261115T065218Z-e76f76c1` | 111 rows (37 cases × PL1–3). Direct ML blocked 16/16 SQLi and 6/6 XSS malicious cases at every PL; blocked 0/15 benign cases. | Compared with locked v1.1 RUN-A, the only ML decision change was `hpp-mal-004`: `true_bypass` → blocked at all three PLs. | No new ML miss/FPR appeared on these lab cases. CRS still had one direct `hpp-mal-004` bypass at PL1/2; PL3 had none. Two SQLi cases were `pass_without_effect`; `xss-de-mal-001` was `execution_unverified` on the CRS path at PL1/2, even though the candidate ML path blocked it. |
| RUN-B hybrid, `20261115T065532Z-0cc4a146` | 111 rows. At PL1/2, four malicious requests reached ML after CRS and all four were blocked; zero benign requests reached ML. At PL3, CRS blocked all malicious cases before ML. | Compared with locked v1.1 hybrid RUN-B, `hpp-mal-004` changed from `true_bypass` to blocked by ML. Compared with v1.2 hybrid RUN-B #2, the six miss events (three cases at PL1 and PL2) became blocked, and `xss-pd-ben-001` changed from false positive block to allowed at PL1. | No new miss/FPR was observed in the exercised candidate paths. Hybrid ML did not get benign traffic in this run, so the hybrid path itself does not measure ML benign FPR; RUN-A's direct ML probe covered the 15 benign lab cases. |

Both runs recorded candidate model version `source-trial-multiclass-20261115`, model SHA-256 `bd7354d000ff9c09f6cd28ebf06ed8757519ce7cb30918e3fc6a604ef36a0c89`, and metrics SHA-256 `2d8482acdae18c4ebdcb3b2534ec14b1aaeed34804e978a040123b52199781fd`. Run metadata records commit `ae68ebeee66c5b6a1c5126e932d2069a581b2128`. The candidate image was staged locally as `waf-ml-bypass-waf-ml:source-trial-correct-20261115` (image ID `sha256:4be69d92cc31350430f653c14fc0b35b2f822ea7f62442fa3ef06a54fac6c348`). The runner's image inventory also lists an older `source-trial-defaultdir` image and does not unambiguously identify the service image per PL; use the recorded runtime model version and artifact hashes as the candidate identity.

These are lab integration checks, not independent quality evidence: the candidate fit contains `dataset/bypass` lab-derived rows/variants. In addition, the source holdout has substantial inferred near-duplicate overlap. No threshold or corpus was changed. The default service was restored to v1.1 and CRS PL1 after both runs.

## Decision

The Multi-Class source remains a **candidate only**, not a promotion recommendation. Its source holdout has inferred family overlap, and its XSS holdout shows a false-positive regression. RUN-A/RUN-B showed no new ML miss/FPR among the tested paths and fixed the observed v1.1/v1.2 lab misses, but the fit includes lab-derived rows from `dataset/bypass`; therefore, the 37-case matrix cannot establish independent model generalization or promotion readiness.

RbSQLi should remain outside the main request-payload training set. The Obfuscated XSS author's Kaggle mirror is useful as an external challenge set, but do not add it directly to main training yet: exact overlap is substantial, 10 payload groups have conflicting labels, the candidate's external FPR/miss rates are poor, and its license differs from the linked Mendeley page. The runtime consumes extracted query/body values joined as text (`waf-ml/app.py:L94-L105`); a `Sentence` can be mapped to one such text sample, but it is not a full HTTP request. No service configuration changed; docker-compose still defaults to v1.1. Locked v1.4/v1.5 artifacts are unchanged.

## Reproducibility files

- Candidate model and complete JSON metrics: `temp/candidate-source-trial-20261115/` (ignored local experiment output).
- Driver/audit scripts: `temp/candidate_source_trial_20261115.py`, `temp/audit_trial_holdouts_20261115.py` (ignored, one-off scripts).
- Downloaded sources: `dataset/raw/candidate-sources-20261115/` (ignored raw data).
- Obfuscated XSS author's Kaggle mirror v2: `dataset/raw/candidate-sources-20261115/obfuscated-xss-kaggle-mirror-v2/xss-payloads-with-obfuscated-llm-specialized.zip` (ignored; ZIP and inner CSV SHA-256 recorded above).
- Public API metadata snapshot: the same folder contains `kaggle-dataset-v2.json`, `kaggle-files-v2.json`, `mendeley-dataset-v1.json`, and `mendeley-files-v1.json` (the last is the official empty `[]` file listing).
- Older Kaggle v1 archive: `dataset/raw/candidate-sources-20261115/obfuscated-xss-kaggle-mirror-v1/xss-payloads-with-obfuscated-llm-specialized.zip` (audited as 21,410 rows; not the 27,314-row Mendeley-described version).
- Obfuscated XSS source-dedup and v1.5.1 scoring helper/output: `temp/audit_obfuscated_xss_unique_v1_5_1.py`, `temp/candidate-source-trial-20261115/obfuscated-xss-v2-exact-new.csv` (ignored diagnostic files).

