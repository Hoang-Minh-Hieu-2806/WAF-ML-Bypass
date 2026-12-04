import hashlib, json, random
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score

ROOT = Path(__file__).resolve().parents[1]
sys_path = str(Path(__file__).resolve().parent)
import sys
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

from build_dataset import row_values
from dataset_expansion import (LICENSES, SOURCE_SECLISTS, SOURCE_SELF,
                               build_rows, source_hashes)
from train import (CLASS_ORDER, THRESHOLD, binary_attack_metrics,
                   build_pipeline, family_counts, make_valid_splits,
                   per_class_metrics, validate_splits)
from train_xss_augmented import (SEED, TEST_BUCKET_CUTOFF, TEST_QUOTAS,
                                 TRAIN_QUOTAS, _dedupe, _load_http_rows,
                                 _reservoir_add)

MENDELEY = (Path.home() / "Downloads" /
            "Large-Scale Annotated Dataset for Cross-Site Scrip" /
            "Large-Scale Annotated Dataset for Cross-Site Scrip" /
            "Dataset" / "xss_dataset.csv")


def normalize(text):
    return text.strip().lower()


def metric_block(labels, predictions):
    labels = np.asarray(labels)
    predictions = np.asarray(predictions)
    return {
        "rows": int(len(labels)),
        "accuracy": float(accuracy_score(labels, predictions)),
        "macro_f1": float(f1_score(labels, predictions, labels=CLASS_ORDER,
                                   average="macro", zero_division=0)),
        "per_class": per_class_metrics(labels, predictions),
        "confusion_labels": CLASS_ORDER,
        "confusion_matrix": confusion_matrix(labels, predictions, labels=CLASS_ORDER).tolist(),
    }


def v14_fit_rows():
    external_train, _, _ = _dedupe(_load_http_rows(ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"))
    http_test, _, _ = _dedupe(_load_http_rows(ROOT / "dataset/raw/httpparamsdataset/payload_test.csv"))
    lab, _, _ = _dedupe([(text, label) for text, label, _ in row_values()])
    external_keys = {normalize(text) for text, _ in external_train}
    base = external_train + [row for row in lab if normalize(row[0]) not in external_keys]
    base_keys = {normalize(text) for text, _ in base}
    lab_keys = {normalize(text) for text, _ in lab}
    http_test = [row for row in http_test if normalize(row[0]) not in lab_keys]
    test_keys = {normalize(text) for text, _ in http_test}

    reservoirs = {split: {label: [0, []] for label in ("0", "1")}
                  for split in ("train", "test")}
    rngs = {split: {label: random.Random(SEED + index)
                    for index, label in enumerate(("0", "1"))}
            for split in ("train", "test")}
    seen = {}
    if not MENDELEY.exists():
        raise FileNotFoundError(f"Mendeley source missing: {MENDELEY}")
    import csv
    with MENDELEY.open(newline="", encoding="utf-8-sig") as stream:
        for row in csv.DictReader(stream):
            label = (row.get("Label") or "").strip()
            text = (row.get("Query") or "").strip()
            if label not in ("0", "1") or not text:
                continue
            key = text.lower()
            if key in seen:
                continue
            seen[key] = label
            if key in base_keys:
                continue
            digest = hashlib.sha256(key.encode("utf-8")).digest()
            split = "test" if digest[0] < TEST_BUCKET_CUTOFF else "train"
            if split == "test":
                quotas = TEST_QUOTAS
            else:
                if key in test_keys:
                    continue
                quotas = TRAIN_QUOTAS
            _reservoir_add(reservoirs[split], text, label, quotas, rngs[split][label])
    xss_train = [row for label in ("0", "1") for row in reservoirs["train"][label][1]]
    fit, _, dups = _dedupe(base + xss_train)
    return fit, http_test, dups


def main():
    fit_rows, http_test, fit_dups = v14_fit_rows()
    new_rows = build_rows()
    fit_keys = {normalize(text) for text, _ in fit_rows}
    new_rows = [row for row in new_rows
                if normalize(row["text"]) not in fit_keys]
    seen = set()
    unique_new = []
    for row in new_rows:
        key = normalize(row["text"])
        if key and key not in seen:
            seen.add(key)
            unique_new.append(row)
    new_rows = unique_new
    test_keys = {normalize(text) for text, _ in http_test}
    new_keys = {normalize(row["text"]) for row in new_rows}
    http_test = [row for row in http_test if normalize(row[0]) not in new_keys]

    all_texts = [text for text, _ in fit_rows] + [row["text"] for row in new_rows]
    all_labels = [label for _, label in fit_rows] + [row["label"] for row in new_rows]
    final_model = build_pipeline().fit(all_texts, all_labels)

    new_texts = [row["text"] for row in new_rows]
    new_labels = np.asarray([row["label"] for row in new_rows])
    new_groups = np.asarray([row["family"] for row in new_rows])
    splits, validation = make_valid_splits(new_texts, new_labels, new_groups)
    if not validation["valid"]:
        raise RuntimeError(json.dumps(validation, ensure_ascii=False))
    oof_pred = np.empty(len(new_texts), dtype=object)
    for train_index, val_index in splits:
        fold_model = build_pipeline().fit([new_texts[i] for i in train_index],
                                          new_labels[train_index])
        oof_pred[val_index] = fold_model.predict([new_texts[i] for i in val_index])

    test_texts = [text for text, _ in http_test]
    test_labels = [label for _, label in http_test]
    baseline_path = ROOT / "waf-ml/artifacts/v1.4/model.joblib"
    baseline = joblib.load(baseline_path)
    baseline_pred = baseline.predict(test_texts)
    candidate_pred = final_model.predict(test_texts)

    hashes = source_hashes()
    for name, path in (("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
                       ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv"),
                       ("mendeley_xss", MENDELEY)):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.8",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "dataset": {
            "v1_4_fit_rows": len(fit_rows),
            "v1_4_fit_duplicates_removed": fit_dups,
            "new_rows_appended": len(new_rows),
            "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_class_counts": dict(Counter(new_labels)),
            "new_sources": dict(Counter(row["source"] for row in new_rows)),
            "new_families": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "licenses": LICENSES,
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "only appended rows with author-defined/source-defined families",
            "protocol": validation.get("protocol"),
            "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test),
            "v1_4_baseline": metric_block(test_labels, baseline_pred),
            "v1_8_candidate": metric_block(test_labels, candidate_pred),
        },
        "promotion": "candidate_only; no promote decision by agent",
    }
    artifact = ROOT / "waf-ml/artifacts/v1.8"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    (artifact / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    raw = ROOT / "results/raw/v1.8"
    raw.mkdir(parents=True, exist_ok=True)
    (raw / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "v14_fit_rows": len(fit_rows), "new_rows": len(new_rows), "total": len(all_texts),
        "families_new": len(set(new_groups)),
        "family_oof_macro": metrics["evaluation_family_disjoint_new_only"]["metrics"]["macro_f1"],
        "external_v14": metrics["evaluation_full_dataset_holdout"]["v1_4_baseline"]["macro_f1"],
        "external_v18": metrics["evaluation_full_dataset_holdout"]["v1_8_candidate"]["macro_f1"],
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
