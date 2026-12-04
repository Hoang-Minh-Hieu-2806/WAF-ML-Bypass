import hashlib, json
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn

ROOT = Path(__file__).resolve().parents[1]
sys_path = str(Path(__file__).resolve().parent)
import sys
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

from dataset_expansion import build_rows as build_v18_rows, source_hashes as v18_hashes
from dataset_expansion_v19 import FAM_HTML, build_v19_rows
from dataset_expansion_v110 import FAM_XSS_ADJACENT, build_v110_rows
from train import CLASS_ORDER, THRESHOLD, build_pipeline, family_counts, make_valid_splits
from train_v18 import metric_block, normalize, v14_fit_rows
from train_v19 import dedupe_new, family_block

V19_MODULE = ROOT / "waf-ml/dataset_expansion_v19.py"
V110_MODULE = ROOT / "waf-ml/dataset_expansion_v110.py"
TRAIN_MODULE = ROOT / "waf-ml/train_v110.py"


def write_json_lf(path, payload):
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def main():
    fit_rows, http_test, fit_dups = v14_fit_rows()
    fit_keys = {normalize(text) for text, _ in fit_rows}
    v18_rows = dedupe_new(build_v18_rows(), fit_keys)
    v18_keys = {normalize(row["text"]) for row in v18_rows}
    v19_rows = dedupe_new(build_v19_rows(), fit_keys | v18_keys)
    existing_keys = fit_keys | v18_keys | {normalize(row["text"]) for row in v19_rows}
    v110_rows = dedupe_new(build_v110_rows(), existing_keys)
    new_rows = v18_rows + v19_rows + v110_rows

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

    v19_family = json.loads((ROOT / "results/raw/v1.9/family_errors.json").read_text(encoding="utf-8"))
    v19_metrics = json.loads((ROOT / "waf-ml/artifacts/v1.9/metrics.json").read_text(encoding="utf-8"))
    v19_eval = v19_metrics["evaluation_family_disjoint_new_only"]["metrics"]
    boundary = {
        FAM_HTML: {
            "v1_9": v19_family["per_family"].get(FAM_HTML),
            "v1_10": family_block(records, FAM_HTML),
        },
        FAM_XSS_ADJACENT: {
            "v1_9": None,
            "v1_10": family_block(records, FAM_XSS_ADJACENT),
        },
    }

    hashes = v18_hashes()
    for name, path in (("dataset_expansion_v19.py", V19_MODULE),
                       ("dataset_expansion_v110.py", V110_MODULE),
                       ("train_v110.py", TRAIN_MODULE),
                       ("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
                       ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv")):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.10",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "dataset": {
            "v1_4_fit_rows": len(fit_rows), "v1_4_fit_duplicates_removed": fit_dups,
            "v1_8_new_rows_kept": len(v18_rows), "v1_9_targeted_rows_added": len(v19_rows),
            "v1_10_adjacent_rows_added": len(v110_rows),
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "boundary_families": [FAM_HTML, FAM_XSS_ADJACENT],
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "all rows with author-defined/source-defined families (v1.8 + v1.9 + v1.10)",
            "protocol": validation.get("protocol"), "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test),
            "v1_4_baseline": metric_block(test_labels, baseline_pred),
            "v1_10_candidate": metric_block(test_labels, candidate_pred),
        },
        "boundary_family_comparison": boundary,
        "comparison_v1_9_to_v1_10": {
            "v1_9": {"macro_f1": v19_eval["macro_f1"], "per_class": v19_eval["per_class"]},
            "v1_10_per_class": None,
        },
        "promotion": "candidate_only; no promote decision by agent",
    }
    v110_eval = metrics["evaluation_family_disjoint_new_only"]["metrics"]
    metrics["comparison_v1_9_to_v1_10"]["v1_10_per_class"] = v110_eval["per_class"]
    metrics["gates"] = {
        "A1_macro_f1": {"threshold": 0.80, "value": v110_eval["macro_f1"],
                        "pass": bool(v110_eval["macro_f1"] >= 0.80)},
        "A2_per_class_f1": {
            label: {"threshold": 0.70, "value": v110_eval["per_class"][label]["f1"],
                    "pass": bool(v110_eval["per_class"][label]["f1"] >= 0.70)}
            for label in CLASS_ORDER
        },
    }

    artifact = ROOT / "waf-ml/artifacts/v1.10"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)

    raw = ROOT / "results/raw/v1.10"
    raw.mkdir(parents=True, exist_ok=True)
    write_json_lf(raw / "metrics.json", metrics)
    write_json_lf(raw / "family_errors.json",
                  {"per_family": {f: family_block(records, f) for f in sorted(set(new_groups))}})
    write_json_lf(raw / "boundary_confusion.json", boundary)

    print(json.dumps({
        "v18_rows": len(v18_rows), "v19_rows": len(v19_rows), "v110_rows": len(v110_rows),
        "total": len(all_texts), "families_new": len(set(new_groups)),
        "family_oof_macro": v110_eval["macro_f1"],
        "benign": v110_eval["per_class"]["benign"],
        "xss": v110_eval["per_class"]["xss"],
        "gates": metrics["gates"],
        "external_v110": metrics["evaluation_full_dataset_holdout"]["v1_10_candidate"]["macro_f1"],
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
