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

from dataset_expansion import build_rows as build_v18_rows
from dataset_expansion_v19 import build_v19_rows
from dataset_expansion_v110 import build_v110_rows
from train import CLASS_ORDER, build_pipeline
from train_v18 import metric_block, normalize, v14_fit_rows
from train_v19 import dedupe_new
from train_v110 import write_json_lf

V14_MODEL = ROOT / "waf-ml/artifacts/v1.4/model.joblib"
TRAIN_MODULE = ROOT / "waf-ml/train_v111.py"
V110_MODULE = ROOT / "waf-ml/dataset_expansion_v110.py"


def main():
    fit_rows, http_test, fit_dups = v14_fit_rows()
    fit_keys = {normalize(text) for text, _ in fit_rows}
    v18_rows = dedupe_new(build_v18_rows(), fit_keys)
    v18_keys = {normalize(row["text"]) for row in v18_rows}
    v19_rows = dedupe_new(build_v19_rows(), fit_keys | v18_keys)
    existing_keys = fit_keys | v18_keys | {normalize(row["text"]) for row in v19_rows}
    v110_rows = dedupe_new(build_v110_rows(), existing_keys)
    new_rows = v18_rows + v19_rows + v110_rows
    assert len(new_rows) == 2082, len(new_rows)

    all_texts = [text for text, _ in fit_rows] + [row["text"] for row in new_rows]
    all_labels = [label for _, label in fit_rows] + [row["label"] for row in new_rows]
    assert len(all_texts) == 35200, len(all_texts)
    final_model = build_pipeline().fit(all_texts, all_labels)

    test_keys = {normalize(text) for text, _ in http_test}
    all_keys = fit_keys | {normalize(row["text"]) for row in new_rows}
    http_test = [row for row in http_test if normalize(row[0]) not in all_keys]
    test_texts = [text for text, _ in http_test]
    test_labels = np.asarray([label for _, label in http_test])
    assert len(test_texts) == 10209, len(test_texts)

    baseline = joblib.load(V14_MODEL)
    baseline_pred = baseline.predict(test_texts)
    candidate_pred = final_model.predict(test_texts)
    v14_metrics = metric_block(test_labels, baseline_pred)
    v111_metrics = metric_block(test_labels, candidate_pred)
    deltas = {
        "macro_f1": v111_metrics["macro_f1"] - v14_metrics["macro_f1"],
        "accuracy": v111_metrics["accuracy"] - v14_metrics["accuracy"],
        "per_class_f1": {label: v111_metrics["per_class"][label]["f1"] -
                         v14_metrics["per_class"][label]["f1"] for label in CLASS_ORDER},
    }

    metrics = {
        "model_version": "lr-tfidf-3cls-1.11",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "dataset": {
            "v1_4_fit_rows": len(fit_rows), "v1_4_fit_duplicates_removed": fit_dups,
            "v1_8_new_rows_kept": len(v18_rows), "v1_9_targeted_rows_added": len(v19_rows),
            "v1_10_adjacent_rows_added": len(v110_rows),
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
        },
        "evaluation_external_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(test_texts),
            "v1_4_baseline": v14_metrics,
            "v1_11_full_fit": v111_metrics,
        },
        "comparison": {
            "delta": deltas,
            "improvement_negligible": bool(deltas["macro_f1"] < 0.01 and
                                           max(deltas["per_class_f1"].values()) < 0.01),
        },
        "source_sha256": {
            "train_v111.py": hashlib.sha256(TRAIN_MODULE.read_bytes()).hexdigest(),
            "dataset_expansion_v110.py": hashlib.sha256(V110_MODULE.read_bytes()).hexdigest(),
        },
        "decision": "no promote; close dataset expansion track; serve stays lr-tfidf-3cls-1.4",
    }

    artifact = ROOT / "waf-ml/artifacts/v1.11"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)

    raw = ROOT / "results/raw/v1.11"
    raw.mkdir(parents=True, exist_ok=True)
    write_json_lf(raw / "metrics.json", metrics)

    print(json.dumps({
        "rows_external": len(test_texts),
        "v1_4_macro_f1": v14_metrics["macro_f1"],
        "v1_11_macro_f1": v111_metrics["macro_f1"],
        "macro_delta": deltas["macro_f1"],
        "per_class_f1_delta": deltas["per_class_f1"],
        "improvement_negligible": metrics["comparison"]["improvement_negligible"],
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
