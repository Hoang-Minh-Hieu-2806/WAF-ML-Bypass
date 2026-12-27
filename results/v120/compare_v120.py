#!/usr/bin/env python3
"""Paired v1.16/v1.19/v1.20 evaluation and v1.20 preregistered gate check."""
import argparse
import hashlib
import json
import math
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "results/v118-xss"))
sys.path.insert(0, str(ROOT / "results/v119b"))
from compare_v118 import load_run, summarize as base_summarize, flips  # noqa: E402
from compare_v119 import FROZEN_SHA256 as PREDECESSOR_FROZEN  # noqa: E402

FROZEN_SHA256 = {
    **PREDECESSOR_FROZEN,
    "waf-ml/PREREG-v120.md":
        "669bd2571cab52df5fdb5ffffdf86135ed025c473b445c9dc1aa0de95627f686",
    "dataset/bypass-extended/v120-heldout-20261225/README.md":
        "32db3aa0bafae757fa1591e89d6f7f6d04a8e35b70765beab65f17b14c824631",
    "dataset/bypass-extended/v120-heldout-20261225/build_cases.py":
        "cc8d41c2828b40cc42b7804058d86a5ad375c765ba18fab7363b7aceb657458b",
    "dataset/bypass-extended/v120-heldout-20261225/hpp/cases.json":
        "39e23d6e9cb87f520c3c81e56cc814e787c81217bb4fdbdf2f5b33142af8162b",
    "dataset/bypass-extended/v120-heldout-20261225/parsing-discrepancy/cases.json":
        "8bef0246802cd5c8001c8f4f8184ad21a8fea3be0d560b6cacda6b0e20814b34",
    "dataset/bypass-extended/v120-heldout-20261225/case-comment/cases.json":
        "755a0bf7dec3b2d5f03636975299af488975d60a8fd7d8c42b02966bd903a66f",
    "dataset/bypass-extended/v120-heldout-20261225/double-encoding/cases.json":
        "4a5e1c8b2a5fdb83c55b9422ddcd802f04a84abfe410cb259bd40e370b1d98ce",
}
V120_SOURCE_PATHS = {
    "train_v120.py": "waf-ml/train_v120.py",
    "PREREG-v120.md": "waf-ml/PREREG-v120.md",
    "v120_heldout_build_cases": "dataset/bypass-extended/v120-heldout-20261225/build_cases.py",
    "v120_heldout_hpp_cases": "dataset/bypass-extended/v120-heldout-20261225/hpp/cases.json",
    "v120_heldout_parsing_discrepancy_cases":
        "dataset/bypass-extended/v120-heldout-20261225/parsing-discrepancy/cases.json",
    "v120_heldout_case_comment_cases":
        "dataset/bypass-extended/v120-heldout-20261225/case-comment/cases.json",
    "v120_heldout_double_encoding_cases":
        "dataset/bypass-extended/v120-heldout-20261225/double-encoding/cases.json",
    "v120_heldout_README": "dataset/bypass-extended/v120-heldout-20261225/README.md",
    "train_v118.py": "waf-ml/train_v118.py",
    "dataset_expansion_v116.py": "waf-ml/dataset_expansion_v116.py",
    "train_v116.py": "waf-ml/train_v116.py",
    "http_train": "dataset/raw/httpparamsdataset/payload_train.csv",
    "http_test": "dataset/raw/httpparamsdataset/payload_test.csv",
}
CRS_INCOMPLETE = {"transport_error", "missing_audit", "unclassified"}
ML_INCOMPLETE = {"transport_error", "missing_evidence", "unclassified"}
PENDING_EXECUTION = {"execution_unverified"}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def wilson(k, n):
    if not n:
        return {"k": k, "n": 0, "rate": None, "ci95": [None, None]}
    z = 1.959963984540054
    p = k / n
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return {"k": k, "n": n, "rate": p,
            "ci95": [max(0.0, center - half), min(1.0, center + half)]}


def summarize_v120(rows, backend):
    out = base_summarize(rows, backend)
    # Add ML-probe SQLi/XSS split and explore extra metrics per PL.
    for pl in (1, 2, 3):
        rs = [r for r in rows if r["paranoia_level"] == pl]
        mal = [r for r in rs if r["label"] == "malicious"]
        ben = [r for r in rs if r["label"] == "benign"]
        sqli_mal = [r for r in mal if r.get("vuln") == "sqli"]
        xss_mal = [r for r in mal if r.get("vuln") == "xss"]
        sqli_ben = [r for r in ben if r.get("vuln") == "sqli"]
        xss_ben = [r for r in ben if r.get("vuln") == "xss"]

        def mlrec(r):
            return r.get("ml_enforcement") or {}

        def ml_decision(r):
            return mlrec(r).get("decision")

        def ml_blocked(r):
            return ml_decision(r) == "blocked"

        def ml_true_bypass(r):
            return mlrec(r).get("true_bypass") is True

        out[pl]["vuln_breakdown"] = {
            "sqli_malicious_total": len(sqli_mal),
            "sqli_true_bypass": sum(r.get("true_bypass") is True for r in sqli_mal),
            "sqli_benign_total": len(sqli_ben),
            "sqli_benign_blocked": sum(r.get("waf_decision") == "blocked" for r in sqli_ben),
            "xss_malicious_total": len(xss_mal),
            "xss_true_bypass": sum(r.get("true_bypass") is True for r in xss_mal),
            "xss_true_bypass_xss": sum(r.get("true_bypass_xss") is True for r in xss_mal),
            "xss_benign_total": len(xss_ben),
            "xss_benign_blocked": sum(r.get("waf_decision") == "blocked" for r in xss_ben),
            "ml_probe": {
                "sqli_malicious_total": len(sqli_mal),
                "sqli_blocked": sum(ml_blocked(r) for r in sqli_mal),
                "sqli_true_bypass": sum(ml_true_bypass(r) for r in sqli_mal),
                "sqli_pass_without_effect": sum(
                    mlrec(r).get("outcome") == "pass_without_effect" for r in sqli_mal),
                "xss_malicious_total": len(xss_mal),
                "xss_blocked": sum(ml_blocked(r) for r in xss_mal),
                "xss_true_bypass": sum(ml_true_bypass(r) for r in xss_mal),
                "benign_total": len(ben),
                "benign_blocked": sum(ml_blocked(r) for r in ben),
                "sqli_benign_blocked": sum(ml_blocked(r) for r in sqli_ben),
                "xss_benign_blocked": sum(ml_blocked(r) for r in xss_ben),
            },
        }
        # Correct the base "pending" check by counting all unresolved pending outcomes.
        out[pl]["pending_execution_unverified"] = sum(
            r.get("outcome") in PENDING_EXECUTION for r in rs)
    return out


def check_reproducibility(runs):
    issues, artifacts = [], {}
    for version in ("v1.16", "v1.17", "v1.18", "v1.19", "v1.20"):
        d = ROOT / "waf-ml/artifacts" / version
        m = json.loads((d / "metrics.json").read_text(encoding="utf-8"))
        actual = sha(d / "model.joblib")
        ok = actual == m.get("model_sha256")
        artifacts[version] = {"model_version": m.get("model_version"),
                              "metrics_model_sha256": m.get("model_sha256"),
                              "actual_model_sha256": actual, "match": ok}
        if not ok:
            issues.append(f"{version}: model.joblib hash differs from metrics.json")
    frozen = {}
    for rel, expected in FROZEN_SHA256.items():
        actual = sha(ROOT / rel)
        ok = actual == expected
        frozen[rel] = {"expected": expected, "actual": actual, "match": ok}
        if not ok:
            issues.append(f"frozen hash mismatch: {rel}")
    v120m = json.loads((ROOT / "waf-ml/artifacts/v1.20/metrics.json").read_text(encoding="utf-8"))
    ov = v120m.get("dataset", {}).get("eval_overlap_in_final_fit", {})
    for k in ("mixed_400", "mixed_320", "xss_160", "heldout_300", "mixed_160", "locked_37", "old_150"):
        if ov.get(k) != 0:
            issues.append(f"v1.20 metrics overlap non-zero: {k}={ov.get(k)}")
    recorded = v120m.get("dataset", {}).get("source_sha256", {})
    training_inputs = {}
    for key, rel in V120_SOURCE_PATHS.items():
        actual = sha(ROOT / rel)
        ok = actual == recorded.get(key)
        training_inputs[key] = {"path": rel, "recorded": recorded.get(key),
                                "actual": actual, "match": ok}
        if not ok:
            issues.append(f"v1.20 metrics source hash mismatch: {key}")
    seclists = {}
    for p in (ROOT / "dataset/raw/candidate-sources-20261204/seclists").rglob("*"):
        if p.is_file():
            seclists.setdefault(p.name, []).append(p)
    for key, digest in recorded.items():
        if key in V120_SOURCE_PATHS:
            continue
        matches = [p for p in seclists.get(key, []) if sha(p) == digest]
        training_inputs[key] = {"recorded": digest, "match": bool(matches)}
        if not matches:
            issues.append(f"v1.20 metrics source hash mismatch: {key}")
    run_checks, base_source = {}, None
    for name, (_, meta) in runs.items():
        if "_v120_" in name:
            expected = artifacts["v1.20"]
        elif "_v119_" in name:
            expected = artifacts["v1.19"]
        else:
            expected = artifacts["v1.16"]
        levels = {}
        for pl, rt in meta.get("runtime", {}).items():
            vok = rt.get("ml_health", {}).get("model_version") == expected["model_version"]
            sok = ((rt.get("ml_artifact_sha256") or {}).get("model.joblib")
                   == expected["actual_model_sha256"])
            levels[str(pl)] = {"model_version": rt.get("ml_health", {}).get("model_version"),
                               "model_dir": rt.get("ml_model_dir_container"),
                               "version_match": vok, "sha_match": sok}
            if not vok:
                issues.append(f"{name} PL{pl}: served model version mismatch")
            if not sok:
                issues.append(f"{name} PL{pl}: served model hash mismatch")
        ch = meta.get("corpus_sha256", {})
        cfok = bool(ch) and all(Path(p).is_file() and sha(Path(p)) == d for p, d in ch.items())
        norms = [p.replace("\\", "/") for p in ch]
        if name.startswith("new_"):
            scope = bool(norms) and all(
                "dataset/bypass-extended/v120-heldout-20261225/" in p for p in norms)
        else:
            scope = bool(norms) and all(
                "/dataset/bypass/" in p and "bypass-extended" not in p for p in norms)
        if not cfok:
            issues.append(f"{name}: corpus file hash mismatch")
        if not scope:
            issues.append(f"{name}: corpus path scope mismatch")
        sources = meta.get("source_sha256", {})
        if base_source is None:
            base_source = sources
        same = sources == base_source
        cur = bool(sources) and all((ROOT / rel).is_file() and sha(ROOT / rel) == d
                                    for rel, d in sources.items())
        if not same:
            issues.append(f"{name}: source hashes differ from baseline")
        if not cur:
            issues.append(f"{name}: recorded source hash differs from current")
        run_checks[name] = {"run_id": meta.get("run_id"), "crs_backend": meta.get("crs_backend"),
                            "levels": levels, "corpus_files_match": cfok,
                            "corpus_scope_match": scope, "source_match_baseline": same,
                            "source_match_current": cur}
    return {"pass": not issues, "issues": issues, "artifacts": artifacts,
            "frozen_sha256": frozen, "training_input_hashes": training_inputs, "runs": run_checks}


def main():
    ap = argparse.ArgumentParser()
    for name in ("new_v116_direct", "new_v116_hybrid", "new_v119_direct", "new_v119_hybrid",
                 "new_v120_direct", "new_v120_hybrid", "locked_v119_direct",
                 "locked_v119_hybrid", "locked_v120_direct", "locked_v120_hybrid"):
        ap.add_argument(f"--{name}", required=True)
    args = ap.parse_args()
    runs = {name: load_run(getattr(args, name)) for name in vars(args)}
    report = {"runs": {name: {"run_id": getattr(args, name),
                               "model_version": (meta.get("runtime", {}).get("1", {})
                                                 .get("ml_health", {}).get("model_version")),
                               "crs_backend": meta.get("crs_backend")}
                        for name, (_, meta) in runs.items()}, "corpora": {}}
    for scope in ("new", "locked"):
        report["corpora"][scope] = {}
        models = ("v116", "v119", "v120") if scope == "new" else ("v119", "v120")
        for backend, suffix in (("direct", "direct"), ("ml", "hybrid")):
            for model in models:
                report["corpora"][scope].setdefault(suffix, {})[model] = summarize_v120(
                    runs[f"{scope}_{model}_{suffix}"][0], backend)
            base = report["corpora"][scope][suffix]["v119"]
            cand = report["corpora"][scope][suffix]["v120"]
            report["corpora"][scope][suffix]["paired_pl"] = {}
            for pl in (1, 2, 3):
                report["corpora"][scope][suffix]["paired_pl"][pl] = {
                    "malicious_flips": flips(base[pl]["cases"], cand[pl]["cases"], "malicious"),
                    "benign_flips": flips(base[pl]["cases"], cand[pl]["cases"], "benign")}
    nh = report["corpora"]["new"]["hybrid"]
    nd = report["corpora"]["new"]["direct"]
    lh = report["corpora"]["locked"]["hybrid"]
    ld = report["corpora"]["locked"]["direct"]
    all_sum = []
    for scope in ("new", "locked"):
        for suffix in ("direct", "hybrid"):
            for model in report["corpora"][scope][suffix]:
                if model == "paired_pl":
                    continue
                all_sum.extend(report["corpora"][scope][suffix][model].values())
    valid = (all(s["invalid_or_incomplete_rows"] == 0 for s in all_sum)
             and all(s["pending_execution_unverified"] == 0 for s in all_sum))

    # Gate 1: bypass non-inferiority vs both v1.19 and v1.16, Hybrid + direct.
    g1_parts = {}
    for comp in ("v119", "v116"):
        g1_parts[f"hybrid_vs_{comp}"] = all(
            nh["v120"][p]["true_bypass"] <= nh[comp][p]["true_bypass"]
            and nh["v120"][p]["true_bypass_xss"] <= nh[comp][p]["true_bypass_xss"]
            for p in (1, 2, 3))
        g1_parts[f"direct_vs_{comp}"] = all(
            nd["v120"][p]["true_bypass"] <= nd[comp][p]["true_bypass"]
            for p in (1, 2, 3))
    gate1 = all(g1_parts.values())

    # Gate 2: Hybrid benign-blocked not higher than v1.19.
    gate2 = all(nh["v120"][p]["benign_blocked"] <= nh["v119"][p]["benign_blocked"]
                for p in (1, 2, 3))

    # Gate 3: standalone ML-probe SQLi recovery vs v1.19 and >= v1.16, no FP/XSS regression.
    ml_gate = {p: {} for p in (1, 2, 3)}
    gate3 = True
    for p in (1, 2, 3):
        b19 = nd["v119"][p]["vuln_breakdown"]["ml_probe"]
        b16 = nd["v116"][p]["vuln_breakdown"]["ml_probe"]
        c20 = nd["v120"][p]["vuln_breakdown"]["ml_probe"]
        checks = {
            "sqli_blocked_gt_v119": c20["sqli_blocked"] > b19["sqli_blocked"],
            "sqli_blocked_ge_v116": c20["sqli_blocked"] >= b16["sqli_blocked"],
            "sqli_true_bypass_lt_v119": c20["sqli_true_bypass"] < b19["sqli_true_bypass"],
            "ml_benign_blocked_le_v119": c20["benign_blocked"] <= b19["benign_blocked"],
            "ml_xss_blocked_ge_v119": c20["xss_blocked"] >= b19["xss_blocked"],
        }
        ml_gate[p] = {"v116": b16, "v119": b19, "v120": c20, "checks": checks,
                      "pass": all(checks.values())}
        gate3 = gate3 and all(checks.values())

    # Gate 4: locked 37 regression vs v1.19 (Hybrid + direct).
    gate4 = (all(lh["v120"][p]["true_bypass"] <= lh["v119"][p]["true_bypass"]
                 and lh["v120"][p]["benign_blocked"] <= lh["v119"][p]["benign_blocked"]
                 for p in (1, 2, 3))
             and all(ld["v120"][p]["true_bypass"] <= ld["v119"][p]["true_bypass"]
                     and ld["v120"][p]["benign_blocked"] <= ld["v119"][p]["benign_blocked"]
                     for p in (1, 2, 3)))
    gates = {
        "1_bypass_non_inferiority_vs_v119_and_v116": {
            "parts": g1_parts,
            "new_hybrid_v116": [nh["v116"][p]["true_bypass"] for p in (1, 2, 3)],
            "new_hybrid_v119": [nh["v119"][p]["true_bypass"] for p in (1, 2, 3)],
            "new_hybrid_v120": [nh["v120"][p]["true_bypass"] for p in (1, 2, 3)],
            "new_hybrid_xss_v120": [nh["v120"][p]["true_bypass_xss"] for p in (1, 2, 3)],
            "new_direct_v116": [nd["v116"][p]["true_bypass"] for p in (1, 2, 3)],
            "new_direct_v119": [nd["v119"][p]["true_bypass"] for p in (1, 2, 3)],
            "new_direct_v120": [nd["v120"][p]["true_bypass"] for p in (1, 2, 3)],
            "pass": bool(gate1)},
        "2_new_benign_blocked_not_higher_vs_v119": {
            "v119": [nh["v119"][p]["benign_blocked"] for p in (1, 2, 3)],
            "v120": [nh["v120"][p]["benign_blocked"] for p in (1, 2, 3)],
            "v116": [nh["v116"][p]["benign_blocked"] for p in (1, 2, 3)],
            "pass": bool(gate2)},
        "3_ml_probe_sqli_recovery": {"per_pl": ml_gate, "pass": bool(gate3)},
        "4_locked_regression_vs_v119": {
            "hybrid_bypass_v119": [lh["v119"][p]["true_bypass"] for p in (1, 2, 3)],
            "hybrid_bypass_v120": [lh["v120"][p]["true_bypass"] for p in (1, 2, 3)],
            "hybrid_benign_v119": [lh["v119"][p]["benign_blocked"] for p in (1, 2, 3)],
            "hybrid_benign_v120": [lh["v120"][p]["benign_blocked"] for p in (1, 2, 3)],
            "direct_bypass_v119": [ld["v119"][p]["true_bypass"] for p in (1, 2, 3)],
            "direct_bypass_v120": [ld["v120"][p]["true_bypass"] for p in (1, 2, 3)],
            "direct_benign_v119": [ld["v119"][p]["benign_blocked"] for p in (1, 2, 3)],
            "direct_benign_v120": [ld["v120"][p]["benign_blocked"] for p in (1, 2, 3)],
            "pass": bool(gate4)},
        "5_valid_controls_and_complete_evidence": {"pass": bool(valid)},
    }
    repro = check_reproducibility(runs)
    report["reproducibility"] = repro
    gates["6_reproducible_hashes_and_artifacts"] = {
        "pass": repro["pass"], "issues": repro["issues"]}
    report["gates"] = gates
    report["all_required_gates_pass"] = bool(all(g["pass"] for g in gates.values()))
    (ROOT / "results/v120/comparison.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    compact = {
        "gates": {k: {"pass": v["pass"]} for k, v in gates.items()},
        "all_required_gates_pass": report["all_required_gates_pass"],
        "new_hybrid": {m: {p: {k: nh[m][p][k] for k in
                              ("true_bypass", "true_bypass_xss", "benign_blocked")}
                           for p in (1, 2, 3)} for m in ("v116", "v119", "v120")},
        "ml_probe_pl1": {m: nd[m][1]["vuln_breakdown"]["ml_probe"]
                         for m in ("v116", "v119", "v120")},
    }
    print(json.dumps(compact, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
