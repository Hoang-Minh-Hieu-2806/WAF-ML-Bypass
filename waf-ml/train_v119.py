#!/usr/bin/env python3
"""Train v1.19: v1.18 XSS/SQLi assembly + benign encoded/escaped counterexamples.

Preregistered in waf-ml/PREREG-v119.md (frozen). Only writes artifacts/v1.19.
"""
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import joblib
import numpy as np
import sklearn

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "waf-ml"))

from dataset_expansion import build_rows as build_v18_rows, source_hashes as v18_hashes
from dataset_expansion_v19 import build_v19_rows
from dataset_expansion_v110 import build_v110_rows
from dataset_expansion_v113 import build_v113_rows, source_hashes as v113_hashes
from dataset_expansion_v116 import _balance, build_v116_rows, source_hashes as v116_hashes
from train import CLASS_ORDER, THRESHOLD, build_pipeline, family_counts, make_valid_splits
from train_v18 import metric_block, normalize, v14_fit_rows
from train_v19 import dedupe_new, family_block
from train_v110 import write_json_lf
from train_v112 import lab_payload_keys
from train_v118 import (ESCAPE, V118_TRANSFORMS, case_variant, comment_variant,
                        corpus_payloads, double_url_variant, escape_variant)

V119_MODULE = ROOT / "waf-ml/train_v119.py"
PREREG = ROOT / "waf-ml/PREREG-v119.md"
MIXED_CORPUS = ROOT / "dataset/bypass-extended/v119-heldout-20261224"


def benign_transforms(text):
    yield "benign_url", quote(text, safe="")
    yield "benign_double_url", quote(quote(text, safe=""), safe="")
    yield "benign_json_escape", escape_variant(text)
    case = case_variant(text)
    if case != text:
        yield "benign_case", case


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
    prebalance_rows = [row for row in v18_rows + v19_rows + v110_rows + v113_rows + v116_rows
                       if normalize(row["text"]) not in lab_keys]

    locked = corpus_payloads(["dataset/bypass"])
    extended = corpus_payloads(["dataset/bypass-extended/r2-20261224",
                                "dataset/bypass-extended/r3-20261224",
                                "dataset/bypass-extended/pd-json-unicode-20261221"])
    old150 = corpus_payloads(["dataset/bypass-extended/v117-heldout-20261224"])
    heldout300 = corpus_payloads(["dataset/bypass-extended/v117-heldout300-20261224"])
    xss160 = corpus_payloads(["dataset/bypass-extended/v118-xss-heldout-20261224"])
    mixed160 = corpus_payloads(["dataset/bypass-extended/v119-heldout-20261224"])
    eval_blocked = locked | extended | old150 | heldout300 | xss160 | mixed160
    new_eval = locked | old150 | heldout300 | xss160 | mixed160

    # v1.17 JSON-escape variants (same recipe, filtered against all eval corpora).
    input_keys = fit_keys | {normalize(row["text"]) for row in prebalance_rows}
    variants_117, variant_keys_117, seen_117 = [], set(), set()
    stats_117 = {"malicious_rows_considered": 0, "variants_generated": 0,
                 "variants_deduplicated": 0, "variants_dropped_overlap": 0}
    for row in prebalance_rows:
        if row["label"] == "benign":
            continue
        stats_117["malicious_rows_considered"] += 1
        text = row["text"]
        if not any(ch in text for ch in ESCAPE):
            continue
        stats_117["variants_generated"] += 1
        key = normalize(escape_variant(text))
        if key in input_keys or key in seen_117:
            stats_117["variants_deduplicated"] += 1
            continue
        seen_117.add(key)
        if key in eval_blocked:
            stats_117["variants_dropped_overlap"] += 1
            continue
        variants_117.append({"text": escape_variant(text), "label": row["label"],
                             "family": row["family"], "source": row["source"]})
        variant_keys_117.add(key)

    prebalance_for_v119 = [row for row in prebalance_rows
                           if normalize(row["text"]) not in eval_blocked]
    dropped_prebalance_overlap = len(prebalance_rows) - len(prebalance_for_v119)
    variants_117_for_v119 = [row for row in variants_117
                             if normalize(row["text"]) not in new_eval]
    input_keys_119 = input_keys | variant_keys_117

    # v1.18 XSS evasion variants (same transforms as train_v118).
    variants_118, seen_118 = [], set()
    stats_118 = {"xss_rows_considered": 0, "variants_generated": 0,
                 "variants_by_type": dict.fromkeys((n for n, _ in V118_TRANSFORMS), 0),
                 "variants_deduplicated": 0, "variants_dropped_overlap": 0}
    for row in prebalance_for_v119:
        if row["label"] != "xss":
            continue
        stats_118["xss_rows_considered"] += 1
        for kind, func in V118_TRANSFORMS:
            text = func(row["text"])
            if not text or text == row["text"]:
                continue
            stats_118["variants_generated"] += 1
            key = normalize(text)
            if key in input_keys_119 or key in seen_118:
                stats_118["variants_deduplicated"] += 1
                continue
            seen_118.add(key)
            if key in eval_blocked:
                stats_118["variants_dropped_overlap"] += 1
                continue
            variants_118.append({"text": text, "label": "xss",
                                 "family": row["family"], "source": row["source"]})
            stats_118["variants_by_type"][kind] += 1

    # v1.19 benign counterexamples added directly to base fit rows (not family-balanced).
    benign_rows = [row for row in prebalance_for_v119 if row["label"] == "benign"]
    counterexamples, seen_ben = [], set()
    stats_ben = {"benign_rows_considered": len(benign_rows), "variants_generated": 0,
                 "variants_by_type": {}, "variants_deduplicated": 0,
                 "variants_dropped_overlap": 0}
    existing_all = input_keys_119 | seen_118 | {normalize(r["text"]) for r in variants_118}
    for row in benign_rows:
        for kind, text in benign_transforms(row["text"]):
            if not text or text == row["text"]:
                continue
            stats_ben["variants_generated"] += 1
            key = normalize(text)
            if key in existing_all or key in seen_ben:
                stats_ben["variants_deduplicated"] += 1
                continue
            seen_ben.add(key)
            if key in eval_blocked:
                stats_ben["variants_dropped_overlap"] += 1
                continue
            counterexamples.append((text, "benign"))
            stats_ben["variants_by_type"][kind] = stats_ben["variants_by_type"].get(kind, 0) + 1

    # Assemble family pool: v1.16 pre-balance rows + v1.17 + v1.18 variants.
    family_pool = prebalance_for_v119 + variants_117_for_v119 + variants_118
    new_rows, balance_target = _balance(family_pool)

    fit_rows_119 = fit_rows + counterexamples
    fit_keys_119 = {normalize(t) for t, _ in fit_rows_119}
    v119_fit_keys = fit_keys_119 | {normalize(r["text"]) for r in new_rows}
    overlap_final = {
        "locked_37": len(v119_fit_keys & locked),
        "extended_204": len(v119_fit_keys & extended),
        "old_150": len(v119_fit_keys & old150),
        "heldout_300": len(v119_fit_keys & heldout300),
        "xss_160": len(v119_fit_keys & xss160),
        "mixed_160": len(v119_fit_keys & mixed160),
    }
    if overlap_final["mixed_160"] or overlap_final["xss_160"] or overlap_final["heldout_300"]:
        raise RuntimeError(f"v1.19 fit inputs overlap held-out corpora: {overlap_final}")

    # Fit / evaluate with unchanged features/classifier/threshold/splits.
    http_test = [row for row in http_test if normalize(row[0]) not in lab_keys]
    http_test = [row for row in http_test if normalize(row[0]) not in v119_fit_keys]
    all_texts = [text for text, _ in fit_rows_119] + [row["text"] for row in new_rows]
    all_labels = [label for _, label in fit_rows_119] + [row["label"] for row in new_rows]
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
    baseline14 = joblib.load(ROOT / "waf-ml/artifacts/v1.4/model.joblib")
    baseline_pred = baseline14.predict(test_texts)
    candidate_pred = final_model.predict(test_texts)
    v14_metrics = metric_block(test_labels, baseline_pred)
    v119_metrics = metric_block(test_labels, candidate_pred)

    hashes = v18_hashes()
    hashes.update(v113_hashes())
    hashes.update(v116_hashes())
    for name, path in (
        ("train_v119.py", V119_MODULE),
        ("PREREG-v119.md", PREREG),
        ("mixed_heldout_build_cases", MIXED_CORPUS / "build_cases.py"),
        ("mixed_heldout_hpp_cases", MIXED_CORPUS / "hpp/cases.json"),
        ("mixed_heldout_parsing_discrepancy_cases", MIXED_CORPUS / "parsing-discrepancy/cases.json"),
        ("mixed_heldout_case_comment_cases", MIXED_CORPUS / "case-comment/cases.json"),
        ("mixed_heldout_double_encoding_cases", MIXED_CORPUS / "double-encoding/cases.json"),
        ("mixed_heldout_README", MIXED_CORPUS / "README.md"),
        ("train_v118.py", ROOT / "waf-ml/train_v118.py"),
        ("dataset_expansion_v116.py", ROOT / "waf-ml/dataset_expansion_v116.py"),
        ("train_v116.py", ROOT / "waf-ml/train_v116.py"),
        ("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
        ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv"),
    ):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.19",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "data_policy": ("v1.19 starts from v1.18 assembly and adds benign URL/JSON-escape/case "
                        "counterexamples to base fit rows; NOT production traffic."),
        "augmentation": {
            "v117_json_escape": stats_117,
            "v118_xss_evasion": stats_118,
            "v119_benign_counterexamples": stats_ben,
            "prebalance_rows_dropped_for_eval_overlap": dropped_prebalance_overlap,
            "v117_variants_dropped_for_new_eval_overlap":
                len(variants_117) - len(variants_117_for_v119),
            "v119_benign_counterexamples_added": len(counterexamples),
            "balance_target": balance_target,
        },
        "dataset": {
            "original_fit_rows": original_fit_rows,
            "v1_4_fit_rows": len(fit_rows),
            "v1_4_fit_duplicates_removed": fit_dups,
            "v1_4_fit_rows_excluded_lab_overlap": original_fit_rows - len(fit_rows),
            "v119_benign_counterexamples": len(counterexamples),
            "v119_base_fit_rows": len(fit_rows_119),
            "balanced_family_rows": len(new_rows), "balance_target_per_class": balance_target,
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "v1_19_family_rows": dict(Counter(r["family"] for r in new_rows)),
            "eval_overlap_in_final_fit": overlap_final,
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "rows with author/source-defined families (v1.16 prebalance + v1.17/v1.18 variants)",
            "protocol": validation.get("protocol"), "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test), "v1_4_baseline": v14_metrics,
            "v1_19_candidate": v119_metrics,
        },
        "promotion": "candidate_only; no promote decision by agent",
    }
    metrics["gates"] = {
        "A1_macro_f1": {"threshold": 0.80,
                        "value": metrics["evaluation_family_disjoint_new_only"]["metrics"]["macro_f1"],
                        "pass": bool(metrics["evaluation_family_disjoint_new_only"]["metrics"]["macro_f1"] >= 0.80)},
        "A2_per_class_f1": {
            label: {"threshold": 0.70,
                    "value": metrics["evaluation_family_disjoint_new_only"]["metrics"]["per_class"][label]["f1"],
                    "pass": bool(metrics["evaluation_family_disjoint_new_only"]["metrics"]["per_class"][label]["f1"] >= 0.70)}
            for label in CLASS_ORDER},
    }

    artifact = ROOT / "waf-ml/artifacts/v1.19"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)
    raw = ROOT / "results/raw/v1.19"
    raw.mkdir(parents=True, exist_ok=True)
    write_json_lf(raw / "metrics.json", metrics)
    out_dir = ROOT / "results/v119"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "v119_fit_keys.json").write_text(
        json.dumps(sorted(v119_fit_keys), ensure_ascii=False) + "\n",
        encoding="utf-8", newline="\n")
    print(json.dumps({
        "fit_rows": len(all_texts),
        "new_family_rows": len(new_rows),
        "benign_counterexamples_added": len(counterexamples),
        "benign_stats": stats_ben,
        "xss_v118_stats": stats_118,
        "final_fit_overlap": overlap_final,
        "family_oof_macro": metrics["evaluation_family_disjoint_new_only"]["metrics"]["macro_f1"],
        "per_class_f1": {k: v["f1"] for k, v in
                         metrics["evaluation_family_disjoint_new_only"]["metrics"]["per_class"].items()},
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
