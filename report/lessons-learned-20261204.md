# Lessons learned — T03 dataset-expansion track

## 1. The same hash bug four times

The report hash did not match the committed JSON four times: parsing-discrepancy-extended, v1.8, a v1.9 correction, and the follow-up root-cause pass. The pattern was always the same. JSON written in text mode on Windows used CRLF, while Git stored the normalized LF blob. Hashing the working-tree file or an in-memory Python object therefore produced a different SHA-256 from the evidence actually committed. Binary `.joblib` artifacts never drifted.

Fix: [`waf-ml/report_hashes.py`](../waf-ml/report_hashes.py) hashes the closed file on disk and cross-checks it against the staged or committed Git blob, raising on mismatch. All later reports paste the returned dict verbatim. Rule learned: a hash in a report must describe the final bytes a reviewer can check out, not the bytes a script held before its last write.

## 2. Optimistic bias from invented families

The v1.7 pseudo-family run reported macro-F1 around 0.9975. The groups were inferred from templates rather than supplied by a source or generator, so held-out "families" still shared construction patterns with training rows. The first honest family-disjoint run on v1.8 dropped to 0.7994. The earlier number was not a result; it was leakage by construction. Rule learned: provenance of the group label matters more than the split function.

## 3. One-sided data moves the boundary the wrong way

v1.9 fixed three of four weak benign families and raised benign F1 from 0.673 to 0.830, but XSS precision fell from 0.878 to 0.580. Adding 180 safe HTML examples taught the model what benign looks like, not where benign ends and real XSS begins. v1.10 added 180 XSS examples using the same tags and attributes; precision recovered to 0.818 and macro-F1 reached 0.8403, yet the boundary still confused 84 benign HTML rows and 89 adjacent XSS rows. Rule learned: for a classifier boundary, counterexamples from both sides are the feature, not extra volume from one side.

## 4. Compare against the served model on the real question

A strong OOF number is not a promotion argument by itself. v1.10 OOF was trained on roughly 1,900 family rows per fold, while the served v1.4 model had 33,118 base rows. Direct prediction by v1.4 on the same 2,082 family rows gave macro-F1 0.9128, with only 18/180 HTML errors and 0/180 adjacent XSS errors. The full-fit external test then showed v1.11 gaining only 0.0020 macro-F1 over v1.4, with two extra XSS rows correct out of 10,209. Rule learned: answer the deployment question with the served model and the normal holdout, and state when protocols are not comparable.

## 5. Stopping is a result

The stated practical-significance threshold was 0.01. The final gain was below it, so the dataset-expansion track was closed rather than extended into another round. Nothing about engineering discipline requires one more dataset when the metric and the limitation are already clear. Serve stayed `lr-tfidf-3cls-1.4` with CRS PL1; v1.5 through v1.11 remain candidates.

## 6. Keep the uncomfortable caveats visible

The original 33,118 rows are still **NOT EVALUATED** family-disjoint. External holdout scores are payload-level, not family-disjoint. Char-level TF-IDF sees surface characters, not semantics. These caveats stayed in every table and in the model card instead of being smoothed over. A reviewer should be able to find the weakest claim as easily as the strongest one.
