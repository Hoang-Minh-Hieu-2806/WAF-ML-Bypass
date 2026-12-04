import hashlib, json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.metrics import confusion_matrix

ROOT = Path(__file__).resolve().parents[1]
sys_path = str(Path(__file__).resolve().parent)
import sys
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

from dataset_expansion import build_rows as build_v18_rows, source_hashes as v18_hashes
from dataset_expansion_v19 import build_v19_rows
from train import (CLASS_ORDER, THRESHOLD, build_pipeline, family_counts,
                   make_valid_splits)
from train_v18 import metric_block, normalize, v14_fit_rows

V19_MODULE = ROOT / "waf-ml/dataset_expansion_v19.py"


def dedupe_new(rows, reserved_keys):
    seen = set(reserved_keys)
    unique = []
    for row in rows:
        key = normalize(row["text"])
        if key and key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def family_block(records, family):
    subset = [r for r in records if r["family"] == family]
    labels = np.asarray([r["true"] for r in subset])
    preds = np.asarray([r["pred"] for r in subset])
    correct = int(np.sum(labels == preds))
    benign = labels == "benign"
    return {
        "rows": len(subset), "correct": correct,
        "accuracy": correct / len(subset) if subset else None,
        "confusion": confusion_matrix(labels, preds, labels=CLASS_ORDER).tolist(),
        "benign_rows": int(np.sum(benign)),
        "benign_correct": int(np.sum(labels[benign] == preds[benign])) if benign.any() else 0,
        "benign_errors": int(np.sum(labels[benign] != preds[benign])) if benign.any() else 0,
        "benign_error_targets": dict(Counter(preds[labels[benign] != preds[benign]])) if benign.any() else {},
    }


def main():
    fit_rows, http_test, fit_dups = v14_fit_rows()
    fit_keys = {normalize(text) for text, _ in fit_rows}
    v18_rows = dedupe_new(build_v18_rows(), fit_keys)
    v18_keys = {normalize(row["text"]) for row in v18_rows}
    v19_rows = dedupe_new(build_v19_rows(), fit_keys | v18_keys)
    new_rows = v18_rows + v19_rows
    test_keys = {normalize(text) for text, _ in http_test}
    all_keys = fit_keys | {normalize(row["text"]) for row in new_rows}
    http_test = [row for row in http_test if normalize(row[0]) not in all_keys]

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
    records = []
    for fold, (train_idx, val_idx) in enumerate(splits, start=1):
        fold_model = build_pipeline().fit([new_texts[i] for i in train_idx],
                                          new_labels[train_idx])
        preds = fold_model.predict([new_texts[i] for i in val_idx])
        oof_pred[val_idx] = preds
        for i, pred in zip(val_idx, preds):
            records.append({"fold": fold, "true": str(new_labels[i]), "pred": str(pred),
                            "family": str(new_groups[i]), "source": new_rows[i]["source"]})

    test_texts = [text for text, _ in http_test]
    test_labels = [label for _, label in http_test]
    baseline = joblib.load(ROOT / "waf-ml/artifacts/v1.4/model.joblib")
    baseline_pred = baseline.predict(test_texts)
    candidate_pred = final_model.predict(test_texts)

    v18_family = json.loads((ROOT / "results/raw/v1.8/family_errors.json").read_text(encoding="utf-8"))
    targeted = {}
    for old, v2 in (("self.benign.numeric18", "self.benign.numeric18.v2"),
                    ("self.benign.html18", "self.benign.html18.v2"),
                    ("self.benign.sqlwords18", "self.benign.sqlwords18.v2"),
                    ("self.benign.attackwords18", "self.benign.attackwords18.v2")):
        targeted[old] = {"v1_8": v18_family["per_family"].get(old), "v1_9_v2": family_block(records, v2)}

    hashes = v18_hashes()
    hashes["dataset_expansion_v19.py"] = hashlib.sha256(V19_MODULE.read_bytes()).hexdigest()
    for name, path in (("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
                       ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv")):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.9",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "dataset": {
            "v1_4_fit_rows": len(fit_rows), "v1_4_fit_duplicates_removed": fit_dups,
            "v1_8_new_rows_kept": len(v18_rows), "v1_9_targeted_rows_added": len(v19_rows),
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "targeted_v2_rows": dict(Counter(r["family"] for r in v19_rows)),
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "all rows with author-defined/source-defined families (v1.8 + v1.9)",
            "protocol": validation.get("protocol"), "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test),
            "v1_4_baseline": metric_block(test_labels, baseline_pred),
            "v1_9_candidate": metric_block(test_labels, candidate_pred),
        },
        "targeted_family_comparison": targeted,
        "promotion": "candidate_only; no promote decision by agent",
    }
    artifact = ROOT / "waf-ml/artifacts/v1.9"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    (artifact / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    raw = ROOT / "results/raw/v1.9"
    raw.mkdir(parents=True, exist_ok=True)
    (raw / "metrics.json").write_text(json.dumps(metrics, indent=2, ensure_ascii=False), encoding="utf-8")
    (raw / "family_errors.json").write_text(
        json.dumps({"per_family": {f: family_block(records, f) for f in sorted(set(new_groups))}},
                   indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({
        "v18_rows": len(v18_rows), "v19_rows": len(v19_rows), "total": len(all_texts),
        "families_new": len(set(new_groups)),
        "family_oof_macro": metrics["evaluation_family_disjoint_new_only"]["metrics"]["macro_f1"],
        "benign": metrics["evaluation_family_disjoint_new_only"]["metrics"]["per_class"]["benign"],
        "external_v19": metrics["evaluation_full_dataset_holdout"]["v1_9_candidate"]["macro_f1"],
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
