#!/usr/bin/env python3
"""Train v1.21: v1.20 base assembly + HPP-merge malicious/benign contrast variants.

Preregistered in waf-ml/PREREG-v121.md (frozen). Only writes artifacts/v1.21.
"""
import hashlib
import json
import sys
from collections import Counter, OrderedDict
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

V121_MODULE = ROOT / "waf-ml/train_v121.py"
PREREG = ROOT / "waf-ml/PREREG-v121.md"
CORPUS = ROOT / "dataset/bypass-extended/v121-heldout-20261225"
SQLI_DOUBLE_CAP_PER_FAMILY = 10
BENIGN_CONTRAST_CAP_PER_FAMILY = 24
HPP_MALICIOUS_CAP_PER_FAMILY = 8
HPP_BENIGN_CAP_PER_FAMILY = 4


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
    mixed320 = corpus_payloads(["dataset/bypass-extended/v119b-heldout-20261224"])
    mixed400 = corpus_payloads(["dataset/bypass-extended/v120-heldout-20261225"])
    mixed480 = corpus_payloads(["dataset/bypass-extended/v121-heldout-20261225"])
    eval_blocked = (locked | extended | old150 | heldout300 | xss160 | mixed160 | mixed320
                    | mixed400 | mixed480)
    new_eval = (locked | old150 | heldout300 | xss160 | mixed160 | mixed320 | mixed400
                | mixed480)

    prebalance_for_v121 = [row for row in prebalance_rows
                           if normalize(row["text"]) not in eval_blocked]
    dropped_prebalance_overlap = len(prebalance_rows) - len(prebalance_for_v121)
    input_keys = fit_keys | {normalize(row["text"]) for row in prebalance_for_v121}

    # 1) v1.17 JSON-escape variants (same recipe as v1.17/v1.19 assembly).
    variants_117, seen_117 = [], set()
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
    keys_117 = {normalize(r["text"]) for r in variants_117}
    existing_all = input_keys | keys_117

    # 2) v1.18 XSS evasion variants (same as v1.18/v1.19).
    variants_118, seen_118 = [], set()
    stats_118 = {"xss_rows_considered": 0, "variants_generated": 0,
                 "variants_by_type": dict.fromkeys((n for n, _ in V118_TRANSFORMS), 0),
                 "variants_deduplicated": 0, "variants_dropped_overlap": 0}
    for row in prebalance_for_v121:
        if row["label"] != "xss":
            continue
        stats_118["xss_rows_considered"] += 1
        for kind, func in V118_TRANSFORMS:
            text = func(row["text"])
            if not text or text == row["text"]:
                continue
            stats_118["variants_generated"] += 1
            key = normalize(text)
            if key in existing_all or key in seen_118:
                stats_118["variants_deduplicated"] += 1
                continue
            seen_118.add(key)
            if key in eval_blocked:
                stats_118["variants_dropped_overlap"] += 1
                continue
            variants_118.append({"text": text, "label": "xss",
                                 "family": row["family"], "source": row["source"]})
            stats_118["variants_by_type"][kind] += 1
    keys_118 = {normalize(r["text"]) for r in variants_118}
    existing_all |= keys_118

    # 3) v1.20-introduced malicious SQLi double-URL contrast variants, capped per family.
    sqli_double, seen_sd = [], set()
    sd_per_family = Counter()
    stats_sqli_double = {"rows_considered": 0, "variants_generated": 0,
                         "variants_added": 0, "variants_capped": 0,
                         "variants_deduplicated": 0, "variants_dropped_overlap": 0,
                         "cap_per_family": SQLI_DOUBLE_CAP_PER_FAMILY}
    family_rows = OrderedDict()
    for row in sorted(prebalance_for_v121, key=lambda r: (r["family"], r["text"])):
        family_rows.setdefault(row["family"], []).append(row)
    for family, rows in family_rows.items():
        for row in rows:
            if row["label"] != "sqli":
                continue
            stats_sqli_double["rows_considered"] += 1
            text = double_url_variant(row["text"])
            if not text or text == row["text"]:
                continue
            stats_sqli_double["variants_generated"] += 1
            key = normalize(text)
            if key in existing_all or key in seen_sd:
                stats_sqli_double["variants_deduplicated"] += 1
                continue
            seen_sd.add(key)
            if key in eval_blocked:
                stats_sqli_double["variants_dropped_overlap"] += 1
                continue
            if sd_per_family[family] >= SQLI_DOUBLE_CAP_PER_FAMILY:
                stats_sqli_double["variants_capped"] += 1
                continue
            sqli_double.append({"text": text, "label": "sqli",
                                "family": family, "source": row["source"]})
            sd_per_family[family] += 1
            existing_all.add(key)
            stats_sqli_double["variants_added"] += 1

    # 4) v1.20-introduced benign encoded/escaped/case contrast variants, capped per family.
    benign_contrast, seen_ben = [], set()
    ben_per_family = Counter()
    stats_benign = {"rows_considered": 0, "variants_generated": 0,
                    "variants_added": 0, "variants_capped": 0,
                    "variants_deduplicated": 0, "variants_dropped_overlap": 0,
                    "variants_by_type": {}, "cap_per_family": BENIGN_CONTRAST_CAP_PER_FAMILY}
    for family, rows in family_rows.items():
        for row in rows:
            if row["label"] != "benign":
                continue
            stats_benign["rows_considered"] += 1
            for kind, text in benign_transforms(row["text"]):
                if not text or text == row["text"]:
                    continue
                stats_benign["variants_generated"] += 1
                key = normalize(text)
                if key in existing_all or key in seen_ben:
                    stats_benign["variants_deduplicated"] += 1
                    continue
                seen_ben.add(key)
                if key in eval_blocked:
                    stats_benign["variants_dropped_overlap"] += 1
                    continue
                if ben_per_family[family] >= BENIGN_CONTRAST_CAP_PER_FAMILY:
                    stats_benign["variants_capped"] += 1
                    continue
                benign_contrast.append({"text": text, "label": "benign",
                                        "family": family, "source": row["source"]})
                ben_per_family[family] += 1
                existing_all.add(key)
                stats_benign["variants_added"] += 1
                stats_benign["variants_by_type"][kind] = (
                    stats_benign["variants_by_type"].get(kind, 0) + 1)

    # 5) v1.21 HPP-merge variants: join malicious/benign family rows with benign decoys.
    decoys = sorted((row["text"] for row in prebalance_for_v121
                     if row["label"] == "benign" and 2 <= len(row["text"]) <= 40),
                    key=lambda text: (len(text), text))
    stats_hpp = {"families_considered": len(family_rows), "decoys_available": len(decoys),
                 "variants_generated": 0, "variants_added": 0,
                 "variants_deduplicated": 0, "variants_dropped_overlap": 0,
                 "cap_malicious_per_family": HPP_MALICIOUS_CAP_PER_FAMILY,
                 "cap_benign_per_family": HPP_BENIGN_CAP_PER_FAMILY,
                 "recipe": "family rows joined with benign training decoy in both orders"}
    hpp_variants, seen_hpp, hpp_counts = [], set(), Counter()
    for family_index, (family, rows) in enumerate(family_rows.items()):
        for label in ("sqli", "xss", "benign"):
            cap = (HPP_BENIGN_CAP_PER_FAMILY if label == "benign"
                   else HPP_MALICIOUS_CAP_PER_FAMILY)
            label_rows = [row for row in rows if row["label"] == label]
            for row_index, row in enumerate(label_rows):
                for order in (0, 1):
                    if hpp_counts[(family, label)] >= cap:
                        break
                    decoy = decoys[(family_index * 7 + row_index * 3 + order) % len(decoys)]
                    text = f"{row['text']} {decoy}" if order == 0 else f"{decoy} {row['text']}"
                    stats_hpp["variants_generated"] += 1
                    key = normalize(text)
                    if key in existing_all or key in seen_hpp:
                        stats_hpp["variants_deduplicated"] += 1
                        continue
                    seen_hpp.add(key)
                    if key in eval_blocked:
                        stats_hpp["variants_dropped_overlap"] += 1
                        continue
                    hpp_variants.append({"text": text, "label": row["label"],
                                         "family": f"{family}.hpp", "source": row["source"]})
                    hpp_counts[(family, label)] += 1
                    existing_all.add(key)
                    stats_hpp["variants_added"] += 1

    # Assemble family-balanced pool (base fit rows remain the unchanged 33,048 v1.16 rows).
    family_pool = (prebalance_for_v121 + variants_117 + variants_118
                   + sqli_double + benign_contrast + hpp_variants)
    new_rows, balance_target = _balance(family_pool)

    v121_fit_rows = fit_rows  # base rows unchanged (no 4,239 base counterexamples)
    fit_keys_base = {normalize(t) for t, _ in v121_fit_rows}
    v121_fit_keys = fit_keys_base | {normalize(r["text"]) for r in new_rows}
    overlap_final = {
        "locked_37": len(v121_fit_keys & locked),
        "extended_204": len(v121_fit_keys & extended),
        "old_150": len(v121_fit_keys & old150),
        "heldout_300": len(v121_fit_keys & heldout300),
        "xss_160": len(v121_fit_keys & xss160),
        "mixed_160": len(v121_fit_keys & mixed160),
        "mixed_320": len(v121_fit_keys & mixed320),
        "mixed_400": len(v121_fit_keys & mixed400),
        "mixed_480": len(v121_fit_keys & mixed480),
    }
    if any(overlap_final[k] for k in ("locked_37", "old_150", "heldout_300", "xss_160",
                                      "mixed_160", "mixed_320", "mixed_400", "mixed_480")):
        raise RuntimeError(f"v1.21 fit inputs overlap eval corpora: {overlap_final}")

    # Compare with v1.19 fit keys if present.
    fit_diff = None
    p119 = ROOT / "results/v119/v119_fit_keys.json"
    if p119.exists():
        v119_keys = {normalize(v) for v in json.loads(p119.read_text(encoding="utf-8"))}
        fit_diff = {
            "v119_fit_rows": len(v119_keys),
            "v121_fit_rows": len(v121_fit_keys),
            "added": len(v121_fit_keys - v119_keys),
            "removed": len(v119_keys - v121_fit_keys),
        }

    http_test = [row for row in http_test if normalize(row[0]) not in lab_keys]
    http_test = [row for row in http_test if normalize(row[0]) not in v121_fit_keys]
    all_texts = [text for text, _ in v121_fit_rows] + [row["text"] for row in new_rows]
    all_labels = [label for _, label in v121_fit_rows] + [row["label"] for row in new_rows]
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
    v121_metrics = metric_block(test_labels, candidate_pred)

    hashes = v18_hashes()
    hashes.update(v113_hashes())
    hashes.update(v116_hashes())
    for name, path in (
        ("train_v121.py", V121_MODULE),
        ("PREREG-v121.md", PREREG),
        ("v121_heldout_build_cases", CORPUS / "build_cases.py"),
        ("v121_heldout_hpp_cases", CORPUS / "hpp/cases.json"),
        ("v121_heldout_parsing_discrepancy_cases", CORPUS / "parsing-discrepancy/cases.json"),
        ("v121_heldout_case_comment_cases", CORPUS / "case-comment/cases.json"),
        ("v121_heldout_double_encoding_cases", CORPUS / "double-encoding/cases.json"),
        ("v121_heldout_README", CORPUS / "README.md"),
        ("train_v118.py", ROOT / "waf-ml/train_v118.py"),
        ("dataset_expansion_v116.py", ROOT / "waf-ml/dataset_expansion_v116.py"),
        ("train_v116.py", ROOT / "waf-ml/train_v116.py"),
        ("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
        ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv"),
    ):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.21",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "data_policy": ("v1.21 uses v1.20 base assembly + controlled HPP-merge variants "
                        "(malicious/benign family rows joined with benign training decoys, capped per "
                        "family); NOT production traffic."),
        "augmentation": {
            "v117_json_escape": stats_117,
            "v118_xss_evasion": stats_118,
            "v121_sqli_double_url": stats_sqli_double,
            "v121_benign_contrast": stats_benign,
            "v121_hpp_merge": stats_hpp,
            "prebalance_rows_dropped_for_eval_overlap": dropped_prebalance_overlap,
            "balance_target": balance_target,
            "v119_vs_v121_fit_inputs_diff": fit_diff,
        },
        "dataset": {
            "original_fit_rows": original_fit_rows,
            "v1_4_fit_rows": len(fit_rows),
            "v1_4_fit_duplicates_removed": fit_dups,
            "v1_4_fit_rows_excluded_lab_overlap": original_fit_rows - len(fit_rows),
            "prebalance_rows_used_v121": len(prebalance_for_v121),
            "v121_sqli_double_variants": len(sqli_double),
            "v121_benign_contrast_variants": len(benign_contrast),
            "v121_hpp_variants": len(hpp_variants),
            "v121_hpp_family_rows_selected": dict(Counter(r["family"].rsplit(".hpp", 1)[0] for r in new_rows if r["family"].endswith(".hpp"))),
            "v121_hpp_rows_selected_total": sum(1 for r in new_rows if r["family"].endswith(".hpp")),
            "v121_base_fit_rows": len(v121_fit_rows),
            "balanced_family_rows": len(new_rows), "balance_target_per_class": balance_target,
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "v1_21_family_rows": dict(Counter(r["family"] for r in new_rows)),
            "eval_overlap_in_final_fit": overlap_final,
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "rows with author/source-defined families (v1.16 prebalance + v1.17/v1.18/v1.20/v1.21 variants)",
            "protocol": validation.get("protocol"), "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test), "v1_4_baseline": v14_metrics,
            "v1_21_candidate": v121_metrics,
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

    artifact = ROOT / "waf-ml/artifacts/v1.21"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)
    raw = ROOT / "results/raw/v1.21"
    raw.mkdir(parents=True, exist_ok=True)
    write_json_lf(raw / "metrics.json", metrics)
    out_dir = ROOT / "results/v121"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "v121_fit_keys.json").write_text(
        json.dumps(sorted(v121_fit_keys), ensure_ascii=False) + "\n",
        encoding="utf-8", newline="\n")
    print(json.dumps({
        "fit_rows": len(all_texts),
        "base_rows": len(v121_fit_rows),
        "new_family_rows": len(new_rows),
        "sqli_double_added": len(sqli_double),
        "benign_contrast_added": len(benign_contrast),
        "hpp_added": len(hpp_variants),
        "stats_hpp": stats_hpp,
        "stats_sqli": stats_sqli_double,
        "stats_benign": stats_benign,
        "final_fit_overlap": overlap_final,
        "fit_diff_vs_v119": fit_diff,
        "family_oof_macro": metrics["evaluation_family_disjoint_new_only"]["metrics"]["macro_f1"],
        "per_class_f1": {k: v["f1"] for k, v in
                         metrics["evaluation_family_disjoint_new_only"]["metrics"]["per_class"].items()},
        "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
