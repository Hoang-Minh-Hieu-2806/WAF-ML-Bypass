#!/usr/bin/env python3
"""Paired v1.16-vs-v1.19 mixed held-out comparison and preregistered gate check."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "results/v118-xss"))
from compare_v118 import FROZEN_SHA256 as OLD_FROZEN, flips, load_run, summarize, wilson  # noqa: E402

FROZEN_SHA256 = {
    **OLD_FROZEN,
    "waf-ml/PREREG-v119.md":
        "79acf40cd329bc16557592d318ae741adc8c0a4f784b0b932cfb29cfbf1fee63",
    "dataset/bypass-extended/v119-heldout-20261224/README.md":
        "86c8e614222edf07528df6ddd57c0fc5be3c371567ad8de32321d9469261c025",
    "dataset/bypass-extended/v119-heldout-20261224/build_cases.py":
        "c6cfa43382dffe92feb689cac3c3c825593fb5692ade7ed42227ef48e3ff61b8",
    "dataset/bypass-extended/v119-heldout-20261224/hpp/cases.json":
        "7238361a14c36565660ec28528de8d3a452e956f97411f2d984edf592a3884cf",
    "dataset/bypass-extended/v119-heldout-20261224/parsing-discrepancy/cases.json":
        "0bf92d4f828c801c4fa78f489a43cad41de91e1261c38cddc08ac7abed4dbba9",
    "dataset/bypass-extended/v119-heldout-20261224/case-comment/cases.json":
        "68f2b8c32875bca836fc095b9dc59343ad6b4b2df7004c795e4fc97b424e0d03",
    "dataset/bypass-extended/v119-heldout-20261224/double-encoding/cases.json":
        "b2d8e2a66e2a9c7d6a3cf643012075fc8c53224850f0effb815128bc71759e53",
    "waf-ml/PREREG-v119b.md":
        "b194c21040d0c54e99d54e9ac30ebecaa21bfacb323f637db7954badf8f88ed5",
    "dataset/bypass-extended/v119b-heldout-20261224/README.md":
        "2b985190961c0b5b716035a622f1b5acf3265115191f55a636a7c83831306cc2",
    "dataset/bypass-extended/v119b-heldout-20261224/build_cases.py":
        "9c8fa5e0bfb21cf5cc7178eaf3341e88d7c61d3be13d8cd594ab30a0d04a4436",
    "dataset/bypass-extended/v119b-heldout-20261224/hpp/cases.json":
        "943c264bdb4841da266ad376c1894bcd23b6e545653383f82d8a56f5bef4e41a",
    "dataset/bypass-extended/v119b-heldout-20261224/parsing-discrepancy/cases.json":
        "ff8d9dd7ba6d16e8096f7a1c92aeaa6722056811c347b04214a4a7c8e3f48290",
    "dataset/bypass-extended/v119b-heldout-20261224/case-comment/cases.json":
        "e07d84dc5d34a2e89ba9f469adc2da62e4e629248b3ff4ec17f810ebf4b4b271",
    "dataset/bypass-extended/v119b-heldout-20261224/double-encoding/cases.json":
        "a4a510fde5144161ce04e7dbfe2694cba1ea90dc5b81fcafcb441c3684187ee8",
}
V119_SOURCE_PATHS = {
    "train_v119.py": "waf-ml/train_v119.py",
    "PREREG-v119.md": "waf-ml/PREREG-v119.md",
    "mixed_heldout_build_cases":
        "dataset/bypass-extended/v119-heldout-20261224/build_cases.py",
    "mixed_heldout_hpp_cases": "dataset/bypass-extended/v119-heldout-20261224/hpp/cases.json",
    "mixed_heldout_parsing_discrepancy_cases":
        "dataset/bypass-extended/v119-heldout-20261224/parsing-discrepancy/cases.json",
    "mixed_heldout_case_comment_cases":
        "dataset/bypass-extended/v119-heldout-20261224/case-comment/cases.json",
    "mixed_heldout_double_encoding_cases":
        "dataset/bypass-extended/v119-heldout-20261224/double-encoding/cases.json",
    "mixed_heldout_README": "dataset/bypass-extended/v119-heldout-20261224/README.md",
    "train_v118.py": "waf-ml/train_v118.py",
    "dataset_expansion_v116.py": "waf-ml/dataset_expansion_v116.py",
    "train_v116.py": "waf-ml/train_v116.py",
    "http_train": "dataset/raw/httpparamsdataset/payload_train.csv",
    "http_test": "dataset/raw/httpparamsdataset/payload_test.csv",
}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_reproducibility(runs):
    issues, artifacts = [], {}
    for version in ("v1.16", "v1.17", "v1.18", "v1.19"):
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
    v119m = json.loads((ROOT / "waf-ml/artifacts/v1.19/metrics.json").read_text(encoding="utf-8"))
    ov = v119m.get("dataset", {}).get("eval_overlap_in_final_fit", {})
    for k in ("mixed_160", "xss_160", "heldout_300", "locked_37", "old_150"):
        if ov.get(k) != 0:
            issues.append(f"v1.19 metrics overlap non-zero: {k}={ov.get(k)}")
    fit119 = set(json.loads((ROOT / "results/v119/v119_fit_keys.json")
                            .read_text(encoding="utf-8")))
    newvals = set()
    for p in sorted((ROOT / "dataset/bypass-extended/v119b-heldout-20261224").glob("*/cases.json")):
        for c in json.loads(p.read_text(encoding="utf-8")):
            req = c.get("request", c)
            for _, v in req.get("params", []) + req.get("form", []):
                newvals.add(v.strip().lower())
            if isinstance(req.get("raw_body"), str):
                newvals.add(req["raw_body"].strip().lower())
    if fit119 & newvals:
        issues.append(f"v1.19 fit overlaps v119b corpus: {len(fit119 & newvals)}")
    recorded = v119m.get("dataset", {}).get("source_sha256", {})
    training_inputs = {}
    for key, rel in V119_SOURCE_PATHS.items():
        actual = sha(ROOT / rel)
        ok = actual == recorded.get(key)
        training_inputs[key] = {"path": rel, "recorded": recorded.get(key),
                                "actual": actual, "match": ok}
        if not ok:
            issues.append(f"v1.19 metrics source hash mismatch: {key}")
    seclists = {}
    for p in (ROOT / "dataset/raw/candidate-sources-20261204/seclists").rglob("*"):
        if p.is_file():
            seclists.setdefault(p.name, []).append(p)
    for key, digest in recorded.items():
        if key in V119_SOURCE_PATHS:
            continue
        matches = [p for p in seclists.get(key, []) if sha(p) == digest]
        training_inputs[key] = {"recorded": digest, "match": bool(matches)}
        if not matches:
            issues.append(f"v1.19 metrics source hash mismatch: {key}")
    run_checks, base_source = {}, None
    for name, (_, meta) in runs.items():
        expected = artifacts["v1.16" if "_base_" in name else "v1.19"]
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
                "dataset/bypass-extended/v119b-heldout-20261224/" in p for p in norms)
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
    for name in ("new_base_direct", "new_base_hybrid", "new_cand_direct",
                 "new_cand_hybrid", "locked_base_direct", "locked_base_hybrid",
                 "locked_cand_direct", "locked_cand_hybrid"):
        ap.add_argument(f"--{name}", required=True)
    args = ap.parse_args()
    runs = {name: load_run(getattr(args, name)) for name in vars(args)}
    report = {"runs": {name: {"run_id": getattr(args, name),
                               "model_version": (meta.get("runtime", {}).get("1", {})
                                                 .get("ml_health", {}).get("model_version")),
                               "crs_backend": meta.get("crs_backend")}
                        for name, (_, meta) in runs.items()}, "corpora": {}}
    for corpus in ("new", "locked"):
        report["corpora"][corpus] = {}
        for backend, suffix in (("direct", "direct"), ("ml", "hybrid")):
            bsum = summarize(runs[f"{corpus}_base_{suffix}"][0], backend)
            csum = summarize(runs[f"{corpus}_cand_{suffix}"][0], backend)
            report["corpora"][corpus][suffix] = {"base": bsum, "candidate": csum}
            for pl in (1, 2, 3):
                report["corpora"][corpus][suffix].setdefault("paired_pl", {})[pl] = {
                    "malicious_flips": flips(bsum[pl]["cases"], csum[pl]["cases"], "malicious"),
                    "benign_flips": flips(bsum[pl]["cases"], csum[pl]["cases"], "benign")}
    nb = report["corpora"]["new"]["hybrid"]
    nd = report["corpora"]["new"]["direct"]
    lb = report["corpora"]["locked"]["hybrid"]
    all_sum = []
    for corpus in ("new", "locked"):
        for suffix in ("direct", "hybrid"):
            for side in ("base", "candidate"):
                all_sum.extend(report["corpora"][corpus][suffix][side].values())
    valid = (all(s["invalid_or_incomplete_rows"] == 0 for s in all_sum)
             and all(s["pending_execution_unverified"] == 0 for s in all_sum))
    gate1 = (all(nb["candidate"][p]["true_bypass"] <= nb["base"][p]["true_bypass"]
                 and nb["candidate"][p]["true_bypass_xss"] <= nb["base"][p]["true_bypass_xss"]
                 for p in (1, 2, 3))
             and all(nd["candidate"][p]["true_bypass"] <= nd["base"][p]["true_bypass"]
                     for p in (1, 2, 3)))
    gate2 = all(nb["candidate"][p]["benign_blocked"] <= nb["base"][p]["benign_blocked"]
                for p in (1, 2, 3))
    gate3 = (all(lb["candidate"][p]["true_bypass"] <= lb["base"][p]["true_bypass"]
                 for p in (1, 2, 3))
             and all(lb["candidate"][p]["benign_blocked"] <= lb["base"][p]["benign_blocked"]
                     for p in (1, 2, 3)))
    gates = {
        "1_mixed_bypass_not_higher_hybrid_and_direct_all_pl": {
            "hybrid_base_bypass": [nb["base"][p]["true_bypass"] for p in (1, 2, 3)],
            "hybrid_cand_bypass": [nb["candidate"][p]["true_bypass"] for p in (1, 2, 3)],
            "hybrid_base_xss": [nb["base"][p]["true_bypass_xss"] for p in (1, 2, 3)],
            "hybrid_cand_xss": [nb["candidate"][p]["true_bypass_xss"] for p in (1, 2, 3)],
            "direct_base": [nd["base"][p]["true_bypass"] for p in (1, 2, 3)],
            "direct_cand": [nd["candidate"][p]["true_bypass"] for p in (1, 2, 3)],
            "pass": bool(gate1)},
        "2_mixed_benign_blocked_not_higher_all_pl": {
            "base": [nb["base"][p]["benign_blocked"] for p in (1, 2, 3)],
            "candidate": [nb["candidate"][p]["benign_blocked"] for p in (1, 2, 3)],
            "pass": bool(gate2)},
        "3_locked_hybrid_bypass_and_benign_blocked_not_higher": {
            "base_bypass": [lb["base"][p]["true_bypass"] for p in (1, 2, 3)],
            "candidate_bypass": [lb["candidate"][p]["true_bypass"] for p in (1, 2, 3)],
            "base_benign_blocked": [lb["base"][p]["benign_blocked"] for p in (1, 2, 3)],
            "candidate_benign_blocked": [lb["candidate"][p]["benign_blocked"] for p in (1, 2, 3)],
            "pass": bool(gate3)},
        "4_valid_controls_and_complete_evidence": {"pass": bool(valid)},
    }
    repro = check_reproducibility(runs)
    report["reproducibility"] = repro
    gates["5_reproducible_hashes_and_artifacts"] = {
        "pass": repro["pass"], "issues": repro["issues"]}
    report["gates"] = gates
    report["all_required_gates_pass"] = bool(all(g["pass"] for g in gates.values()))
    (ROOT / "results/v119b/comparison.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    compact = {
        "gates": gates, "all_required_gates_pass": report["all_required_gates_pass"],
        "new_hybrid_base": {p: {k: nb["base"][p][k] for k in
                                ("true_bypass", "true_bypass_xss", "benign_blocked")}
                            for p in (1, 2, 3)},
        "new_hybrid_candidate": {p: {k: nb["candidate"][p][k] for k in
                                     ("true_bypass", "true_bypass_xss", "benign_blocked")}
                                 for p in (1, 2, 3)},
    }
    print(json.dumps(compact, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
