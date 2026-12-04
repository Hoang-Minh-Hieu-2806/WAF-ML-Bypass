import json
import sys
from collections import Counter
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import confusion_matrix

ROOT = Path(__file__).resolve().parents[1]
sys_path = str(Path(__file__).resolve().parent)
if sys_path not in sys.path:
    sys.path.insert(0, sys_path)

from dataset_expansion import build_rows as build_v18_rows
from dataset_expansion_v19 import FAM_HTML, build_v19_rows
from dataset_expansion_v110 import FAM_XSS_ADJACENT, build_v110_rows
from train import CLASS_ORDER
from train_v18 import metric_block, normalize, v14_fit_rows
from train_v19 import dedupe_new
from train_v110 import write_json_lf

V14_MODEL = ROOT / "waf-ml/artifacts/v1.4/model.joblib"
V14_METRICS = ROOT / "waf-ml/artifacts/v1.4/metrics.json"
V10_METRICS = ROOT / "waf-ml/artifacts/v1.10/metrics.json"
V10_BOUNDARY = ROOT / "results/raw/v1.10/boundary_confusion.json"
OUT = ROOT / "results/raw/v1.10-vs-v1.4-live-comparison-20261204.json"


def family_summary(records, family):
    subset = [row for row in records if row["family"] == family]
    errors = [row for row in subset if row["pred"] != row["true"]]
    return {
        "rows": len(subset),
        "correct": len(subset) - len(errors),
        "accuracy": (len(subset) - len(errors)) / len(subset) if subset else None,
        "error_rows": len(errors),
        "error_targets": dict(Counter(row["pred"] for row in errors)),
        "confusion": confusion_matrix(
            [row["true"] for row in subset],
            [row["pred"] for row in subset],
            labels=CLASS_ORDER).tolist(),
    }


def main():
    fit_rows, _, _ = v14_fit_rows()
    fit_keys = {normalize(text) for text, _ in fit_rows}
    v18_rows = dedupe_new(build_v18_rows(), fit_keys)
    v18_keys = {normalize(row["text"]) for row in v18_rows}
    v19_rows = dedupe_new(build_v19_rows(), fit_keys | v18_keys)
    existing_keys = fit_keys | v18_keys | {normalize(row["text"]) for row in v19_rows}
    v110_rows = dedupe_new(build_v110_rows(), existing_keys)
    new_rows = v18_rows + v19_rows + v110_rows
    assert len(new_rows) == 2082, len(new_rows)

    model = joblib.load(V14_MODEL)
    preds = model.predict([row["text"] for row in new_rows])
    labels = np.asarray([row["label"] for row in new_rows])
    records = [{"family": row["family"], "true": row["label"],
                "pred": str(pred), "source": row["source"]}
               for row, pred in zip(new_rows, preds)]

    v14_metrics = metric_block(labels, preds)
    v10_metrics = json.loads(V10_METRICS.read_text(encoding="utf-8"))
    v10_boundary = json.loads(V10_BOUNDARY.read_text(encoding="utf-8"))
    boundary = {
        FAM_HTML: {
            "v1_4": family_summary(records, FAM_HTML),
            "v1_10": v10_boundary[FAM_HTML]["v1_10"],
        },
        FAM_XSS_ADJACENT: {
            "v1_4": family_summary(records, FAM_XSS_ADJACENT),
            "v1_10": v10_boundary[FAM_XSS_ADJACENT]["v1_10"],
        },
    }
    payload = {
        "protocol": "v1.4 served model direct predict vs v1.10 family-disjoint OOF on the same rows",
        "rows": len(new_rows),
        "families": len({row["family"] for row in new_rows}),
        "v1_4_model_version": json.loads(V14_METRICS.read_text(encoding="utf-8"))["model_version"],
        "v1_10_model_version": v10_metrics["model_version"],
        "v1_4_metrics": v14_metrics,
        "v1_10_metrics": v10_metrics["evaluation_family_disjoint_new_only"]["metrics"],
        "boundary_families": boundary,
    }
    write_json_lf(OUT, payload)
    print(json.dumps({
        "rows": payload["rows"], "families": payload["families"],
        "v1_4_macro_f1": v14_metrics["macro_f1"],
        "v1_10_macro_f1": payload["v1_10_metrics"]["macro_f1"],
        "v1_4_html18_errors": boundary[FAM_HTML]["v1_4"]["error_rows"],
        "v1_4_adjacent_errors": boundary[FAM_XSS_ADJACENT]["v1_4"]["error_rows"],
        "v1_10_html18_errors": boundary[FAM_HTML]["v1_10"]["benign_errors"],
        "v1_10_adjacent_errors": (boundary[FAM_XSS_ADJACENT]["v1_10"]["rows"] -
                                  boundary[FAM_XSS_ADJACENT]["v1_10"]["correct"]),
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
