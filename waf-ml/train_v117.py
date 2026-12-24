#!/usr/bin/env python3
"""Train the v1.17 candidate: v1.16 fit assembly + JSON-escape augmentation.

Preregistered in waf-ml/PREREG-v117.md (frozen). Only writes artifacts/v1.17.
"""
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "waf-ml"))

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

V117_MODULE = ROOT / "waf-ml/train_v117.py"
PREREG = ROOT / "waf-ml/PREREG-v117.md"
HELDOUT = ROOT / "dataset/bypass-extended/v117-heldout-20261224"
ESCAPE = {"'": "\\u0027", "=": "\\u003d", " ": "\\u0020", "-": "\\u002d", "#": "\\u0023"}
_ESCAPE_TABLE = str.maketrans(ESCAPE)


def corpus_payloads(rel_dirs):
    """Normalized request payload values, matching results/v117/heldout_overlap.py."""
    out = set()
    for rel in rel_dirs:
        for path in sorted((ROOT / rel).glob("*/cases.json")):
            for case in json.loads(path.read_text(encoding="utf-8")):
                req = case.get("request", case)
                for _, value in req.get("params", []) + req.get("form", []):
                    out.add(normalize(value))
                if isinstance(req.get("raw_body"), str):
                    out.add(normalize(req["raw_body"]))
    return out


def escape_variant(text):
    return text.translate(_ESCAPE_TABLE)


def main():
    fit_rows, http_test, fit_dups = v14_fit_rows()
    original_fit_rows = len(fit_rows)
    lab_keys = lab_payload_keys()
    fit_rows = [(text, label) for text, label in fit_rows if normalize(text) not in lab_keys]
    fit_keys = {normalize(text) for text, _ in fit_rows}

    # Exact v1.16 data assembly, stopping before _balance.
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
    prebalance_rows = [row for row in v18_rows + v19_rows + v110_rows + v113_rows + v116_rows
                       if normalize(row["text"]) not in lab_keys]

    v116_balanced, v116_target = _balance(prebalance_rows)
    v116_fit_keys = fit_keys | {normalize(row["text"]) for row in v116_balanced}

    # JSON-escape variants of malicious pre-balance family rows.
    locked = corpus_payloads(["dataset/bypass"])
    extended = corpus_payloads(["dataset/bypass-extended/r2-20261224",
                                "dataset/bypass-extended/r3-20261224",
                                "dataset/bypass-extended/pd-json-unicode-20261221"])
    heldout = corpus_payloads(["dataset/bypass-extended/v117-heldout-20261224"])
    input_keys = fit_keys | {normalize(row["text"]) for row in prebalance_rows}
    variants, variant_keys = [], set()
    seen_variant_keys = set()
    stats = {
        "malicious_rows_considered": 0, "variants_generated": 0,
        "variants_deduplicated": 0, "variants_dropped_overlap": {
            "locked_37": 0, "extended_204": 0, "heldout_150": 0, "total": 0},
    }
    for row in prebalance_rows:
        if row["label"] == "benign":
            continue
        stats["malicious_rows_considered"] += 1
        text = row["text"]
        if not any(ch in text for ch in ESCAPE):
            continue
        stats["variants_generated"] += 1
        variant_text = escape_variant(text)
        key = normalize(variant_text)
        if key in input_keys or key in seen_variant_keys:
            stats["variants_deduplicated"] += 1
            continue
        seen_variant_keys.add(key)
        if key in locked or key in extended or key in heldout:
            for name, values in (("locked_37", locked), ("extended_204", extended),
                                 ("heldout_150", heldout)):
                if key in values:
                    stats["variants_dropped_overlap"][name] += 1
            stats["variants_dropped_overlap"]["total"] += 1
            continue
        variants.append({"text": variant_text, "label": row["label"],
                         "family": row["family"], "source": row["source"]})
        variant_keys.add(key)

    new_rows, balance_target = _balance(prebalance_rows + variants)
    v117_fit_keys = fit_keys | {normalize(row["text"]) for row in new_rows}
    added_keys = v117_fit_keys - v116_fit_keys
    removed_keys = v116_fit_keys - v117_fit_keys
    v117_by_key = {normalize(row["text"]): row for row in new_rows}
    v116_by_key = {normalize(row["text"]): row for row in v116_balanced}
    retained_variants = [row for row in new_rows if normalize(row["text"]) in variant_keys]
    fit_diff = {
        "v1_16_fit_rows": len(v116_fit_keys),
        "v1_17_fit_rows": len(v117_fit_keys),
        "added": len(added_keys),
        "removed": len(removed_keys),
        "added_by_label": dict(Counter(v117_by_key[k]["label"] for k in added_keys)),
        "removed_by_label": dict(Counter(v116_by_key[k]["label"] for k in removed_keys)),
        "variants_retained_after_balance": len(retained_variants),
    }

    # Fit / evaluate exactly as v1.16, with the augmented balanced pool.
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
    v117_metrics = metric_block(test_labels, candidate_pred)

    v113_metrics = json.loads((ROOT / "waf-ml/artifacts/v1.13/metrics.json").read_text(encoding="utf-8"))
    v113_eval = v113_metrics["evaluation_family_disjoint_new_only"]["metrics"]
    v113_boundary = json.loads((ROOT / "results/raw/v1.13/boundary_confusion.json").read_text(encoding="utf-8"))
    boundary = {
        FAM_HTML: {"v1_13": v113_boundary[FAM_HTML]["v1_13"], "v1_17": family_block(records, FAM_HTML)},
        FAM_XSS_ADJACENT: {"v1_13": v113_boundary[FAM_XSS_ADJACENT]["v1_13"],
                           "v1_17": family_block(records, FAM_XSS_ADJACENT)},
    }

    hashes = v18_hashes()
    hashes.update(v113_hashes())
    hashes.update(v116_hashes())
    for name, path in (
        ("train_v117.py", V117_MODULE),
        ("PREREG-v117.md", PREREG),
        ("v117_heldout_hpp_cases", HELDOUT / "hpp/cases.json"),
        ("v117_heldout_parsing_discrepancy_cases", HELDOUT / "parsing-discrepancy/cases.json"),
        ("v117_heldout_case_comment_cases", HELDOUT / "case-comment/cases.json"),
        ("v117_heldout_double_encoding_cases", HELDOUT / "double-encoding/cases.json"),
        ("v117_heldout_build_cases", HELDOUT / "build_cases.py"),
        ("v117_heldout_README", HELDOUT / "README.md"),
        ("dataset_expansion_v116.py", ROOT / "waf-ml/dataset_expansion_v116.py"),
        ("train_v116.py", ROOT / "waf-ml/train_v116.py"),
        ("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
        ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv"),
    ):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.17",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "data_policy": ("v1.17 starts from exact v1.16 data assembly and adds JSON-escape "
                        "variants of malicious pre-balance family rows; NOT production traffic."),
        "augmentation": {
            "recipe": "replace each replacement_map key with the JSON-style \\uXXXX escape shown in its value",
            "replacement_map": ESCAPE,
            "v1_16_prebalance_new_rows": len(prebalance_rows),
            "v1_16_balance_target": v116_target,
            **stats,
            "variants_added_to_pool": len(variants),
            "v1_17_balance_target": balance_target,
            "variants_retained_after_balance": len(retained_variants),
            "v1_16_vs_v1_17_fit_inputs_diff": fit_diff,
        },
        "dataset": {
            "original_fit_rows": original_fit_rows,
            "v1_4_fit_rows": len(fit_rows), "v1_4_fit_duplicates_removed": fit_dups,
            "v1_4_fit_rows_excluded_lab_overlap": original_fit_rows - len(fit_rows),
            "v1_8_new_rows_kept": len(v18_rows), "v1_9_targeted_rows_added": len(v19_rows),
            "v1_10_adjacent_rows_added": len(v110_rows),
            "v1_13_seclists_rows_added": len(v113_rows),
            "v1_16_seclists_rows_added": len(v116_rows),
            "v1_16_prebalance_new_rows": len(prebalance_rows),
            "balanced_family_rows": len(new_rows), "balance_target_per_class": balance_target,
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "v1_17_family_rows": dict(Counter(r["family"] for r in new_rows)),
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "all rows with author-defined/source-defined families (v1.8 + v1.9 + v1.10 + v1.13 + v1.16 + v1.17 variants)",
            "protocol": validation.get("protocol"), "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test),
            "v1_4_baseline": v14_metrics,
            "v1_17_candidate": v117_metrics,
        },
        "boundary_family_comparison": boundary,
        "comparison_v1_13_to_v1_17": {
            "v1_13": {"macro_f1": v113_eval["macro_f1"], "per_class": v113_eval["per_class"]},
            "v1_17": None,
        },
        "promotion": "candidate_only; no promote decision by agent",
    }
    v117_eval = metrics["evaluation_family_disjoint_new_only"]["metrics"]
    metrics["comparison_v1_13_to_v1_17"]["v1_17"] = {
        "macro_f1": v117_eval["macro_f1"], "per_class": v117_eval["per_class"]}
    metrics["gates"] = {
        "A1_macro_f1": {"threshold": 0.80, "value": v117_eval["macro_f1"],
                        "pass": bool(v117_eval["macro_f1"] >= 0.80)},
        "A2_per_class_f1": {
            label: {"threshold": 0.70, "value": v117_eval["per_class"][label]["f1"],
                    "pass": bool(v117_eval["per_class"][label]["f1"] >= 0.70)}
            for label in CLASS_ORDER
        },
    }

    artifact = ROOT / "waf-ml/artifacts/v1.17"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)

    raw = ROOT / "results/raw/v1.17"
    raw.mkdir(parents=True, exist_ok=True)
    write_json_lf(raw / "metrics.json", metrics)
    write_json_lf(raw / "family_errors.json",
                  {"per_family": {f: family_block(records, f) for f in sorted(set(new_groups))}})
    write_json_lf(raw / "boundary_confusion.json", boundary)

    print(json.dumps({
        "fit_rows": len(all_texts), "new_family_rows": len(new_rows),
        "variants_generated": stats["variants_generated"],
        "variants_deduplicated": stats["variants_deduplicated"],
        "variants_dropped_overlap": stats["variants_dropped_overlap"]["total"],
        "variants_retained_after_balance": len(retained_variants),
        "fit_inputs_diff": fit_diff,
        "family_oof_macro": v117_eval["macro_f1"],
        "benign": v117_eval["per_class"]["benign"],
        "sqli": v117_eval["per_class"]["sqli"],
        "xss": v117_eval["per_class"]["xss"],
        "external_v14": v14_metrics["macro_f1"], "external_v117": v117_metrics["macro_f1"],
        "gates": metrics["gates"], "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
