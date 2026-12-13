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
from dataset_expansion_v113 import build_v113_rows, source_hashes as v113_hashes
from dataset_expansion_v116 import _balance, build_v116_rows, source_hashes as v116_hashes
from train import CLASS_ORDER, THRESHOLD, build_pipeline, family_counts, make_valid_splits
from train_v18 import metric_block, normalize, v14_fit_rows
from train_v19 import dedupe_new, family_block
from train_v110 import write_json_lf
from train_v112 import lab_payload_keys

V116_MODULE = ROOT / "waf-ml/dataset_expansion_v116.py"
TRAIN_MODULE = ROOT / "waf-ml/train_v116.py"


def main():
    fit_rows, http_test, fit_dups = v14_fit_rows()
    original_fit_rows = len(fit_rows)
    lab_keys = lab_payload_keys()
    fit_rows = [(text, label) for text, label in fit_rows if normalize(text) not in lab_keys]
    fit_keys = {normalize(text) for text, _ in fit_rows}

    v18_rows = dedupe_new(build_v18_rows(), fit_keys)
    v18_keys = {normalize(row["text"]) for row in v18_rows}
    v19_rows = dedupe_new(build_v19_rows(), fit_keys | v18_keys)
    existing_keys = fit_keys | v18_keys | {normalize(row["text"]) for row in v19_rows}
    v110_rows = dedupe_new(build_v110_rows(), existing_keys)
    existing_keys |= {normalize(row["text"]) for row in v110_rows}
    v113_rows = [row for row in dedupe_new(build_v113_rows(), existing_keys)
                 if normalize(row["text"]) not in lab_keys]
    existing_keys |= {normalize(row["text"]) for row in v113_rows}
    v116_rows = [row for row in dedupe_new(build_v116_rows(), existing_keys)
                 if normalize(row["text"]) not in lab_keys]
    new_rows = [row for row in v18_rows + v19_rows + v110_rows + v113_rows + v116_rows
                if normalize(row["text"]) not in lab_keys]
    new_rows, balance_target = _balance(new_rows)

    excluded_http_test_for_lab = sum(normalize(text) in lab_keys for text, _ in http_test)
    http_test = [row for row in http_test if normalize(row[0]) not in lab_keys]
    all_keys = fit_keys | {normalize(row["text"]) for row in new_rows}
    excluded_http_test_for_train_overlap = sum(normalize(row[0]) in all_keys for row in http_test)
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
    test_labels = np.asarray([label for _, label in http_test])
    baseline = joblib.load(ROOT / "waf-ml/artifacts/v1.4/model.joblib")
    baseline_pred = baseline.predict(test_texts)
    candidate_pred = final_model.predict(test_texts)
    v14_metrics = metric_block(test_labels, baseline_pred)
    v116_metrics = metric_block(test_labels, candidate_pred)

    v113_metrics = json.loads((ROOT / "waf-ml/artifacts/v1.13/metrics.json").read_text(encoding="utf-8"))
    v113_eval = v113_metrics["evaluation_family_disjoint_new_only"]["metrics"]
    v113_boundary = json.loads((ROOT / "results/raw/v1.13/boundary_confusion.json").read_text(encoding="utf-8"))
    boundary = {
        FAM_HTML: {"v1_13": v113_boundary[FAM_HTML]["v1_13"], "v1_16": family_block(records, FAM_HTML)},
        FAM_XSS_ADJACENT: {"v1_13": v113_boundary[FAM_XSS_ADJACENT]["v1_13"],
                           "v1_16": family_block(records, FAM_XSS_ADJACENT)},
    }

    hashes = v18_hashes()
    hashes.update(v113_hashes())
    hashes.update(v116_hashes())
    for name, path in (("dataset_expansion_v116.py", V116_MODULE),
                       ("train_v116.py", TRAIN_MODULE),
                       ("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
                       ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv")):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.14",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "data_policy": ("v1.16 broadens attack payload coverage with public SecLists data, "
                        "capped per family. It is NOT production traffic and does not add "
                        "real benign request distribution."),
        "dataset": {
            "original_fit_rows": original_fit_rows,
            "v1_4_fit_rows": len(fit_rows), "v1_4_fit_duplicates_removed": fit_dups,
            "v1_4_fit_rows_excluded_lab_overlap": original_fit_rows - len(fit_rows),
            "v1_8_new_rows_kept": len(v18_rows), "v1_9_targeted_rows_added": len(v19_rows),
            "v1_10_adjacent_rows_added": len(v110_rows),
            "v1_13_seclists_rows_added": len(v113_rows),
            "v1_16_seclists_rows_added": len(v116_rows),
            "balanced_family_rows": len(new_rows), "balance_target_per_class": balance_target,
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "v1_16_family_rows": dict(__import__("collections").Counter(r["family"] for r in v116_rows)),
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "all rows with author-defined/source-defined families (v1.8 + v1.9 + v1.10 + v1.13 + v1.16)",
            "protocol": validation.get("protocol"), "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test),
            "v1_4_baseline": v14_metrics,
            "v1_16_candidate": v116_metrics,
        },
        "boundary_family_comparison": boundary,
        "comparison_v1_13_to_v1_16": {
            "v1_13": {"macro_f1": v113_eval["macro_f1"], "per_class": v113_eval["per_class"]},
            "v1_16": None,
        },
        "promotion": "candidate_only; no promote decision by agent",
    }
    v116_eval = metrics["evaluation_family_disjoint_new_only"]["metrics"]
    metrics["comparison_v1_13_to_v1_16"]["v1_16"] = {
        "macro_f1": v116_eval["macro_f1"], "per_class": v116_eval["per_class"]}
    metrics["gates"] = {
        "A1_macro_f1": {"threshold": 0.80, "value": v116_eval["macro_f1"],
                        "pass": bool(v116_eval["macro_f1"] >= 0.80)},
        "A2_per_class_f1": {
            label: {"threshold": 0.70, "value": v116_eval["per_class"][label]["f1"],
                    "pass": bool(v116_eval["per_class"][label]["f1"] >= 0.70)}
            for label in CLASS_ORDER
        },
    }

    artifact = ROOT / "waf-ml/artifacts/v1.16"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)

    raw = ROOT / "results/raw/v1.16"
    raw.mkdir(parents=True, exist_ok=True)
    write_json_lf(raw / "metrics.json", metrics)
    write_json_lf(raw / "family_errors.json",
                  {"per_family": {f: family_block(records, f) for f in sorted(set(new_groups))}})
    write_json_lf(raw / "boundary_confusion.json", boundary)

    print(json.dumps({
        "fit_rows": len(all_texts), "new_family_rows": len(new_rows),
        "v116_rows": len(v116_rows), "families_new": len(set(new_groups)),
        "family_oof_macro": v116_eval["macro_f1"],
        "benign": v116_eval["per_class"]["benign"],
        "xss": v116_eval["per_class"]["xss"],
        "external_v14": v14_metrics["macro_f1"], "external_v116": v116_metrics["macro_f1"],
        "gates": metrics["gates"],
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
