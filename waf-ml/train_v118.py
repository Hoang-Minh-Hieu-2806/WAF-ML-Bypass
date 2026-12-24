#!/usr/bin/env python3
"""Train the v1.18 candidate: v1.17 assembly + XSS evasion augmentation.

Preregistered in waf-ml/PREREG-v118-xss.md (frozen). Only writes artifacts/v1.18.
Does not touch v1.16 or v1.17 artifacts or any frozen corpus.
"""
import hashlib
import json
import re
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

V118_MODULE = ROOT / "waf-ml/train_v118.py"
PREREG = ROOT / "waf-ml/PREREG-v118-xss.md"
XSS_CORPUS = ROOT / "dataset/bypass-extended/v118-xss-heldout-20261224"
ESCAPE = {"'": "\\u0027", "=": "\\u003d", " ": "\\u0020", "-": "\\u002d", "#": "\\u0023"}
_ESCAPE_TABLE = str.maketrans(ESCAPE)


def corpus_payloads(rel_dirs):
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


def _alt_case(name):
    return "".join(ch.upper() if i % 2 == 0 else ch.lower() for i, ch in enumerate(name))


_TAG_RE = re.compile(r"(?<=<)(/?)([A-Za-z][A-Za-z0-9:-]*)")
_ATTR_RE = re.compile(r"(\s)(on[a-z]+)(\s*=)", re.IGNORECASE)
_SCRIPT_OPEN_RE = re.compile(r"(<script\b[^>]*>)", re.IGNORECASE)
_HANDLER_RE = re.compile(r"(\bon[a-z]+\s*=\s*)([\"']?)", re.IGNORECASE)
_JS_URL_RE = re.compile(r"(javascript\s*:)\s*", re.IGNORECASE)


def case_variant(text):
    out = _TAG_RE.sub(lambda m: "<" + m.group(1) + _alt_case(m.group(2)), text)
    out = _ATTR_RE.sub(lambda m: m.group(1) + _alt_case(m.group(2)) + m.group(3), out)
    return out


def comment_variant(text):
    out = _SCRIPT_OPEN_RE.sub(lambda m: m.group(1) + "/*c*/", text)
    out = _HANDLER_RE.sub(lambda m: m.group(1) + m.group(2) + "/*c*/", out)
    out = _JS_URL_RE.sub(lambda m: m.group(1) + "/*c*/", out)
    return out


def double_url_variant(text):
    return quote(quote(text, safe=""), safe="")


V118_TRANSFORMS = (("xss_case", case_variant), ("xss_comment", comment_variant),
                   ("xss_double_url", double_url_variant))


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

    # v1.16 and v1.17 fit keys (reproduced exactly, read-only comparison).
    v116_balanced, v116_target = _balance(prebalance_rows)
    v116_fit_keys = fit_keys | {normalize(row["text"]) for row in v116_balanced}

    locked = corpus_payloads(["dataset/bypass"])
    extended = corpus_payloads(["dataset/bypass-extended/r2-20261224",
                                "dataset/bypass-extended/r3-20261224",
                                "dataset/bypass-extended/pd-json-unicode-20261221"])
    old150 = corpus_payloads(["dataset/bypass-extended/v117-heldout-20261224"])
    heldout300 = corpus_payloads(["dataset/bypass-extended/v117-heldout300-20261224"])
    new_xss = corpus_payloads(["dataset/bypass-extended/v118-xss-heldout-20261224"])
    eval_blocked = locked | extended | old150 | heldout300 | new_xss

    # v1.17 JSON-escape variants (same recipe as train_v117, additionally filtered vs new corpora).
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

    v117_pool = prebalance_rows + variants_117
    v117_balanced, v117_target = _balance(v117_pool)
    v117_fit_keys = fit_keys | {normalize(row["text"]) for row in v117_balanced}

    # v1.18 XSS augmentation: case toggling, comment insertion, double URL encoding.
    prebalance_for_v118 = [row for row in prebalance_rows
                           if normalize(row["text"]) not in eval_blocked]
    dropped_prebalance_overlap = len(prebalance_rows) - len(prebalance_for_v118)
    variants_117_for_v118 = [row for row in variants_117
                             if normalize(row["text"]) not in (locked | extended | old150
                                                               | heldout300 | new_xss)]
    input_keys_118 = input_keys | variant_keys_117
    variants_118, seen_118 = [], set()
    stats_118 = {"xss_rows_considered": 0, "variants_generated": 0,
                 "variants_by_type": dict.fromkeys((name for name, _ in V118_TRANSFORMS), 0),
                 "variants_deduplicated": 0,
                 "variants_dropped_overlap": {"locked_37": 0, "extended_204": 0,
                                              "old_150": 0, "heldout_300": 0,
                                              "xss_160": 0}}
    xss_rows = [row for row in prebalance_for_v118 if row["label"] == "xss"]
    for row in xss_rows:
        stats_118["xss_rows_considered"] += 1
        for kind, func in V118_TRANSFORMS:
            text = func(row["text"])
            if not text or text == row["text"]:
                continue
            stats_118["variants_generated"] += 1
            key = normalize(text)
            if key in input_keys_118 or key in seen_118:
                stats_118["variants_deduplicated"] += 1
                continue
            seen_118.add(key)
            hit = None
            for corpus_name, values in (("locked_37", locked), ("extended_204", extended),
                                        ("old_150", old150), ("heldout_300", heldout300),
                                        ("xss_160", new_xss)):
                if key in values:
                    hit = corpus_name
                    break
            if hit:
                stats_118["variants_dropped_overlap"][hit] += 1
                continue
            variants_118.append({"text": text, "label": "xss",
                                 "family": row["family"], "source": row["source"]})
            stats_118["variants_by_type"][kind] += 1
    stats_118["variants_dropped_overlap"]["total"] = sum(
        stats_118["variants_dropped_overlap"].values())

    v118_pool = prebalance_for_v118 + variants_117_for_v118 + variants_118
    new_rows, balance_target = _balance(v118_pool)
    v118_fit_keys = fit_keys | {normalize(row["text"]) for row in new_rows}
    added_keys = v118_fit_keys - v117_fit_keys
    removed_keys = v117_fit_keys - v118_fit_keys
    v118_by_key = {normalize(row["text"]): row for row in new_rows}
    v117_by_key = {normalize(row["text"]): row for row in v117_balanced}
    retained_118 = [row for row in new_rows
                    if normalize(row["text"]) in {normalize(r["text"]) for r in variants_118}]
    fit_diff = {
        "v117_fit_rows": len(v117_fit_keys),
        "v118_fit_rows": len(v118_fit_keys),
        "added": len(added_keys), "removed": len(removed_keys),
        "added_by_label": dict(Counter(v118_by_key[k]["label"] for k in added_keys)),
        "removed_by_label": dict(Counter(v117_by_key[k]["label"] for k in removed_keys)),
        "v118_variants_retained_after_balance": len(retained_118),
    }
    new_xss_overlap_in_final_fit = sorted(v118_fit_keys & new_xss)
    eval_overlap_in_final_fit = {
        "locked_37": len(v118_fit_keys & locked),
        "extended_204": len(v118_fit_keys & extended),
        "old_150": len(v118_fit_keys & old150),
        "heldout_300": len(v118_fit_keys & heldout300),
        "xss_160": len(new_xss_overlap_in_final_fit),
    }
    if new_xss_overlap_in_final_fit:
        raise RuntimeError(f"v1.18 fit inputs overlap XSS held-out: {new_xss_overlap_in_final_fit[:5]}")

    # Fit / evaluate exactly as v1.16/v1.17, with the augmented balanced pool.
    http_test = [row for row in http_test if normalize(row[0]) not in lab_keys]
    all_keys = v118_fit_keys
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
    baseline14 = joblib.load(ROOT / "waf-ml/artifacts/v1.4/model.joblib")
    baseline_pred = baseline14.predict(test_texts)
    candidate_pred = final_model.predict(test_texts)
    v14_metrics = metric_block(test_labels, baseline_pred)
    v118_metrics = metric_block(test_labels, candidate_pred)

    hashes = v18_hashes()
    hashes.update(v113_hashes())
    hashes.update(v116_hashes())
    for name, path in (
        ("train_v118.py", V118_MODULE),
        ("PREREG-v118-xss.md", PREREG),
        ("xss_heldout_build_cases", XSS_CORPUS / "build_cases.py"),
        ("xss_heldout_hpp_cases", XSS_CORPUS / "hpp/cases.json"),
        ("xss_heldout_parsing_discrepancy_cases", XSS_CORPUS / "parsing-discrepancy/cases.json"),
        ("xss_heldout_case_comment_cases", XSS_CORPUS / "case-comment/cases.json"),
        ("xss_heldout_double_encoding_cases", XSS_CORPUS / "double-encoding/cases.json"),
        ("xss_heldout_README", XSS_CORPUS / "README.md"),
        ("dataset_expansion_v116.py", ROOT / "waf-ml/dataset_expansion_v116.py"),
        ("train_v116.py", ROOT / "waf-ml/train_v116.py"),
        ("http_train", ROOT / "dataset/raw/httpparamsdataset/payload_train.csv"),
        ("http_test", ROOT / "dataset/raw/httpparamsdataset/payload_test.csv"),
    ):
        hashes[name] = hashlib.sha256(path.read_bytes()).hexdigest()

    metrics = {
        "model_version": "lr-tfidf-3cls-1.18",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "threshold": THRESHOLD,
        "features": "TfidfVectorizer char_wb ngram_range=(1,2), sublinear_tf=True, min_df=1",
        "model": "LogisticRegression C=2.0, max_iter=2000, multiclass",
        "data_policy": ("v1.18 starts from the v1.17 assembly and adds XSS evasion variants "
                        "of malicious pre-balance family rows; NOT production traffic."),
        "augmentation": {
            "v117_json_escape": stats_117,
            "v118_xss_evasion": {**stats_118,
                                 "recipe": "mixed case tags/attrs; JS comment insertion in script/handler/javascript: URI; double URL encoding",
                                 "prebalance_rows_dropped_for_eval_overlap": dropped_prebalance_overlap,
                                 "v117_variants_dropped_for_new_eval_overlap":
                                     len(variants_117) - len(variants_117_for_v118)},
            "prebalance_new_rows": len(prebalance_rows),
            "v1_16_balance_target": v116_target,
            "v1_17_balance_target": v117_target,
            "v1_18_balance_target": balance_target,
            "v1_17_vs_v1_18_fit_inputs_diff": fit_diff,
        },
        "dataset": {
            "original_fit_rows": original_fit_rows,
            "v1_4_fit_rows": len(fit_rows),
            "v1_4_fit_duplicates_removed": fit_dups,
            "v1_4_fit_rows_excluded_lab_overlap": original_fit_rows - len(fit_rows),
            "v1_8_new_rows_kept": len(v18_rows), "v1_9_targeted_rows_added": len(v19_rows),
            "v1_10_adjacent_rows_added": len(v110_rows),
            "v1_13_seclists_rows_added": len(v113_rows),
            "v1_16_seclists_rows_added": len(v116_rows),
            "v1_16_prebalance_new_rows": len(prebalance_rows),
            "prebalance_rows_used_v118": len(prebalance_for_v118),
            "v118_variants_added": len(variants_118),
            "balanced_family_rows": len(new_rows), "balance_target_per_class": balance_target,
            "total_new_family_rows": len(new_rows), "total_fit_rows": len(all_texts),
            "class_counts": {label: int(sum(1 for value in all_labels if value == label))
                             for label in CLASS_ORDER},
            "new_family_count": len(set(new_groups)),
            "family_count_per_class_new": family_counts(new_labels, new_groups),
            "v1_18_family_rows": dict(Counter(r["family"] for r in new_rows)),
            "eval_overlap_in_final_fit": eval_overlap_in_final_fit,
            "source_sha256": hashes,
        },
        "evaluation_family_disjoint_new_only": {
            "scope": "all rows with author-defined/source-defined families",
            "protocol": validation.get("protocol"), "validation": validation,
            "metrics": metric_block(new_labels, oof_pred),
        },
        "evaluation_full_dataset_holdout": {
            "scope": "HttpParams external test; payload-level, NOT group-disjoint",
            "rows": len(http_test),
            "v1_4_baseline": v14_metrics,
            "v1_18_candidate": v118_metrics,
        },
        "boundary_family_comparison": {
            "html": family_block(records, "self.benign.html18.v2"),
            "xss_adjacent": family_block(records, "self.xss.html18-adjacent.v1"),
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

    artifact = ROOT / "waf-ml/artifacts/v1.18"
    artifact.mkdir(parents=True, exist_ok=True)
    joblib.dump(final_model, artifact / "model.joblib", compress=3)
    metrics["model_sha256"] = hashlib.sha256((artifact / "model.joblib").read_bytes()).hexdigest()
    write_json_lf(artifact / "metrics.json", metrics)

    raw = ROOT / "results/raw/v1.18"
    raw.mkdir(parents=True, exist_ok=True)
    write_json_lf(raw / "metrics.json", metrics)
    write_json_lf(raw / "family_errors.json",
                  {"per_family": {f: family_block(records, f) for f in sorted(set(new_groups))}})
    out_dir = ROOT / "results/v118-xss"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "v118_fit_keys.json").write_text(
        json.dumps(sorted(v118_fit_keys), ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({
        "fit_rows": len(all_texts),
        "new_family_rows": len(new_rows),
        "final_fit_overlap": eval_overlap_in_final_fit,
        "augmentation": stats_118,
        "fit_inputs_diff": fit_diff,
        "family_oof_macro": metrics["evaluation_family_disjoint_new_only"]["metrics"]["macro_f1"],
        "per_class_f1": {k: v["f1"] for k, v in
                         metrics["evaluation_family_disjoint_new_only"]["metrics"]["per_class"].items()},
        "external_v14": v14_metrics["macro_f1"], "external_v118": v118_metrics["macro_f1"],
        "gates": metrics["gates"], "model_sha256": metrics["model_sha256"],
    }, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
