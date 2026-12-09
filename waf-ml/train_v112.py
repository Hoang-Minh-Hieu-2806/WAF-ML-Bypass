import hashlib, json
from datetime import datetime, timezone
from pathlib import Path
import platform

import joblib
import numpy as np
import scipy
import sklearn
import threadpoolctl
from sklearn.metrics import (accuracy_score, confusion_matrix, f1_score,
                             precision_recall_fscore_support)

ROOT = Path(__file__).resolve().parents[1]
sys_path = str(Path(__file__).resolve().parent)
import sys
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

from dataset_expansion import build_rows as build_v18_rows, source_hashes as v18_hashes
from dataset_expansion_v19 import FAM_HTML, build_v19_rows
from dataset_expansion_v110 import FAM_XSS_ADJACENT, build_v110_rows
from build_dataset import xss_variants
from train import (CLASS_ORDER, THRESHOLD, binary_attack_metrics, build_pipeline,
                   family_counts, make_valid_splits)
from train_v18 import MENDELEY, metric_block, normalize, v14_fit_rows
from train_v19 import dedupe_new, family_block

V19_MODULE = ROOT / "waf-ml/dataset_expansion_v19.py"
V110_MODULE = ROOT / "waf-ml/dataset_expansion_v110.py"
TRAIN_MODULE = ROOT / "waf-ml/train_v112.py"


def write_json_lf(path, payload):
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def binary_policy_metrics(labels, probabilities):
    truth = np.asarray([label != "benign" for label in labels], dtype=int)
    predicted = ((probabilities[:, 1] + probabilities[:, 2]) >= THRESHOLD).astype(int)
    precision, recall, f1, support = precision_recall_fscore_support(
        truth, predicted, labels=[0, 1], zero_division=0)
    return {
        "threshold": THRESHOLD,
        "labels": ["benign", "malicious"],
        "accuracy": float(accuracy_score(truth, predicted)),
        "per_class": {
            name: {"precision": float(precision[i]), "recall": float(recall[i]),
                  "f1": float(f1[i]), "support": int(support[i])}
            for i, name in enumerate(("benign", "malicious"))
        },
        "confusion_matrix": confusion_matrix(truth, predicted, labels=[0, 1]).tolist(),
    }


def lab_payload_keys():
    keys = set()
    for path in sorted((ROOT / "dataset/bypass").glob("*/cases.json")):
        for case in json.loads(path.read_text(encoding="utf-8")):
            request = case.get("request", case)
            payloads = [value for _, value in request.get("params", []) + request.get("form", [])]
            for payload in payloads:
                keys.add(normalize(payload))
                if case.get("vuln") == "xss" and case.get("label") == "malicious":
                    keys.update(normalize(value) for value in xss_variants(payload))
    return keys


def main():
    if sklearn.__version__ != "1.7.1":
        raise RuntimeError(f"v1.12 requires scikit-learn 1.7.1, got {sklearn.__version__}")
    fit_rows, http_test, fit_dups = v14_fit_rows()
    original_http_test_rows = len(http_test)
    lab_keys = lab_payload_keys()
    original_fit_rows = len(fit_rows)
    fit_rows = [(text, label) for text, label in fit_rows if normalize(text) not in lab_keys]
    fit_keys = {normalize(text) for text, _ in fit_rows}
    v18_rows = dedupe_new(build_v18_rows(), fit_keys)
    v18_keys = {normalize(row["text"]) for row in v18_rows}
    v19_rows = dedupe_new(build_v19_rows(), fit_keys | v18_keys)
    existing_keys = fit_keys | v18_keys | {normalize(row["text"]) for row in v19_rows}
    v110_rows = dedupe_new(build_v110_rows(), existing_keys)
    new_rows = v18_rows + v19_rows + v110_rows
    original_new_rows = len(new_rows)
    new_rows = [row for row in new_rows if normalize(row["text"]) not in lab_keys]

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
    oof_probabilities = np.zeros((len(new_texts), len(CLASS_ORDER)), dtype=float)
    records = []
    fold_train_counts = []
    for fold, (train_idx, val_idx) in enumerate(splits, start=1):
        fold_texts = [text for text, _ in fit_rows] + [new_texts[i] for i in train_idx]
        fold_labels = [label for _, label in fit_rows] + [new_labels[i] for i in train_idx]
        fold_train_counts.append({"fold": fold, "base_rows": len(fit_rows),
                                  "new_family_rows": len(train_idx),
                                  "total_rows": len(fold_texts)})
        fold_model = build_pipeline().fit(fold_texts, fold_labels)
        fold_texts_valid = [new_texts[i] for i in val_idx]
        preds = fold_model.predict(fold_texts_valid)
        fold_probabilities = fold_model.predict_proba(fold_texts_valid)
        for class_index, label in enumerate(CLASS_ORDER):
            oof_probabilities[val_idx, class_index] = fold_probabilities[:, list(fold_model.classes_).index(label)]
        oof_pred[val_idx] = preds
        for i, pred in zip(val_idx, preds):
            records.append({"fold": fold, "true": str(new_labels[i]), "pred": str(pred),
                            "family": str(new_groups[i]), "source": new_rows[i]["source"]})

    test_texts = [text for text, _ in http_test]
    test_labels = [label for _, label in http_test]
    baseline = joblib.load(ROOT / "waf-ml/artifacts/v1.4/model.joblib")
    baseline_pred = baseline.predict(test_texts)
    candidate_pred = final_model.predict(test_texts)
    baseline_new_pred = baseline.predict(new_texts)
    baseline_test_probabilities = baseline.predict_proba(test_texts)
    candidate_test_probabilities = final_model.predict_proba(test_texts)
    baseline_new_probabilities = baseline.predict_proba(new_texts)
    binary_family_oof = binary_attack_metrics(new_labels, oof_probabilities, THRESHOLD)
    binary_family_v14 = binary_attack_metrics(new_labels, baseline_new_probabilities, THRESHOLD)
    binary_test_v14 = binary_attack_metrics(test_labels, baseline_test_probabilities, THRESHOLD)
    binary_test_v112 = binary_attack_metrics(test_labels, candidate_test_probabilities, THRESHOLD)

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
    hashes["dataset_expansion.py"] = hashlib.sha256(
        (ROOT / "waf-ml/dataset_expansion.py").read_bytes()).hexdigest()
    for name, path in (("dataset_expansion_v19.py", V19_MODULE),
                       ("dataset_expansion_v110.py", V110_MODULE),
                       ("train_v112.py", TRAIN_MODULE),
                       ("train.py", ROOT / "waf-ml/train.py"),
                       ("train_v18.py", ROOT / "waf-ml/train_v18.py"),
                       ("train_v19.py", ROOT / "waf-ml/train_v19.py"),
                       ("build_dataset.py", ROOT / "waf-ml/build_dataset.py"),
                       ("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
                       ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv")):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    for path in sorted((ROOT / "dataset/bypass").glob("*/cases.json")):
        hashes[str(path.relative_to(ROOT))] = hashlib.sha256(path.read_bytes()).hexdigest()
    hashes["mendeley_xss"] = hashlib.sha256(MENDELEY.read_bytes()).hexdigest()
    source_reports = {}
    for source in sorted({row["source"] for row in new_rows}):
        indexes = [i for i, row in enumerate(new_rows) if row["source"] == source]
        source_labels = new_labels[indexes]
        source_predictions = oof_pred[indexes]
        source_probabilities = oof_probabilities[indexes]
        source_reports[source] = {
            "rows": len(indexes),
            "class_counts": {label: int(np.sum(source_labels == label)) for label in CLASS_ORDER},
            "argmax_metrics": metric_block(source_labels, source_predictions),
            "p1_attack_vs_benign": binary_policy_metrics(source_labels, source_probabilities),
        }

    metrics = {
        "model_version": "lr-tfidf-3cls-1.12",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "architecture": platform.machine(),
        "sklearn_version": sklearn.__version__,
        "dependency_versions": {"numpy": np.__version__, "scipy": scipy.__version__,
                                "joblib": joblib.__version__,
                                "threadpoolctl": threadpoolctl.__version__},
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "dataset": {
            "base_fit_rows_before_lab_exclusion": original_fit_rows,
            "base_fit_rows_after_lab_exclusion": len(fit_rows),
            "base_fit_duplicates_removed": fit_dups,
            "v1_4_fit_lab_payload_rows_excluded": original_fit_rows - len(fit_rows),
            "v1_8_new_rows_kept": len(v18_rows), "v1_9_targeted_rows_added": len(v19_rows),
            "v1_10_adjacent_rows_added": len(v110_rows),
            "new_family_rows_excluded_for_lab_overlap": original_new_rows - len(new_rows),
            "http_test_rows_original": original_http_test_rows,
            "http_test_rows_excluded_for_lab_overlap": excluded_http_test_for_lab,
            "http_test_rows_excluded_for_train_overlap": excluded_http_test_for_train_overlap,
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "new_family_rows_by_source": source_reports,
            "base_fit_source_breakdown": "not available from v1.4 row loader; report base total/class counts separately",
            "boundary_families": [FAM_HTML, FAM_XSS_ADJACENT],
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "held-out family groups from v1.8-v1.10 additions; each fold also trains on the original base rows after exact lab-payload and XSS-variant exclusion; original base rows have no family labels, so family leakage against that base remains NOT EVALUATED",
            "protocol": validation.get("protocol"), "random_state": 29,
            "validation": validation,
            "fold_training_rows": fold_train_counts,
            "metrics": metric_block(new_labels, oof_pred),
            "p1_attack_vs_benign": binary_family_oof,
            "p1_full_metrics": binary_policy_metrics(new_labels, oof_probabilities),
            "v1_4_baseline_same_rows": metric_block(new_labels, baseline_new_pred),
            "v1_4_baseline_p1_attack_vs_benign": binary_family_v14,
            "v1_4_baseline_p1_full_metrics": binary_policy_metrics(new_labels, baseline_new_probabilities),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test),
            "v1_4_baseline": metric_block(test_labels, baseline_pred),
            "v1_4_baseline_p1_attack_vs_benign": binary_test_v14,
            "v1_4_baseline_p1_full_metrics": binary_policy_metrics(test_labels, baseline_test_probabilities),
            "v1_12_candidate": metric_block(test_labels, candidate_pred),
            "v1_12_candidate_p1_attack_vs_benign": binary_test_v112,
            "v1_12_candidate_p1_full_metrics": binary_policy_metrics(test_labels, candidate_test_probabilities),
        },
        "boundary_family_comparison": boundary,
        "comparison_v1_9_to_v1_12": {
            "v1_9": {"macro_f1": v19_eval["macro_f1"], "per_class": v19_eval["per_class"]},
            "v1_12_per_class": None,
        },
        "promotion": "candidate_only; no promote decision by agent",
    }
    v110_eval = metrics["evaluation_family_disjoint_new_only"]["metrics"]
    metrics["comparison_v1_9_to_v1_12"]["v1_12_per_class"] = v110_eval["per_class"]
    metrics["gates"] = {
        "A1_macro_f1": {"threshold": 0.80, "value": v110_eval["macro_f1"],
                        "pass": bool(v110_eval["macro_f1"] >= 0.80)},
        "A2_per_class_f1": {
            label: {"threshold": 0.70, "value": v110_eval["per_class"][label]["f1"],
                    "pass": bool(v110_eval["per_class"][label]["f1"] >= 0.70)}
            for label in CLASS_ORDER
        },
    }

    artifact = ROOT / "waf-ml/artifacts/v1.12"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)

    raw = ROOT / "results/raw/v1.12"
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
        "external_v112": metrics["evaluation_full_dataset_holdout"]["v1_12_candidate"]["macro_f1"],
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
