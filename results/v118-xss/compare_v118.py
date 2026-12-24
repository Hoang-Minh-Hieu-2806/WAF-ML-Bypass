#!/usr/bin/env python3
"""Paired v1.16-vs-v1.18 XSS held-out comparison and preregistered gate check."""
import argparse
import hashlib
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FROZEN_SHA256 = {
    "waf-ml/PREREG-v118-xss.md":
        "e04b01ce0e721b0e2e0794c459a6bd3b32b4fc5b5fc3ec0b8b723d038a544ab0",
    "dataset/bypass-extended/v118-xss-heldout-20261224/README.md":
        "9d397a1937dd33bba80e841a76eb0c122bccfa141837b276f5daebe8efb37067",
    "dataset/bypass-extended/v118-xss-heldout-20261224/build_cases.py":
        "d4739ab90c4ed09feb148172703d0a4c858ddfc691d424614ffd9a170572ecba",
    "dataset/bypass-extended/v118-xss-heldout-20261224/hpp/cases.json":
        "01ca1c526e8f44c870dad5739d3255184d2869b889e49b187639560e2e1f8cdc",
    "dataset/bypass-extended/v118-xss-heldout-20261224/parsing-discrepancy/cases.json":
        "cf9de9a201311344c2317dfde56baf2b4c02029ca5d5ea5c2a83bceb21b6be64",
    "dataset/bypass-extended/v118-xss-heldout-20261224/case-comment/cases.json":
        "fedaadc92144175deae71f135ec47b53d23f4fff9418c6a05fd2074c503724d2",
    "dataset/bypass-extended/v118-xss-heldout-20261224/double-encoding/cases.json":
        "c5044aa12b8de6e6f443ca007fad54f81ef395bbdf6cb49d7da0ba61a84c9d44",
    "waf-ml/PREREG-v117.md":
        "c36d09c0ba45fc839089e2a0781f5be4be4f6da215f5bb76b3c8318e0189ec88",
    "dataset/bypass-extended/v117-heldout-20261224/build_cases.py":
        "7ecde8a47bfcf761cac4ca8c3eeeb4a4eae47b991d2d80de139dfb7afbdc6429",
    "dataset/bypass-extended/v117-heldout-20261224/hpp/cases.json":
        "9ffe56366e6df3ac3d67ba0ad48fbf74d41e5e68dcad0994629bb257d13afab8",
    "dataset/bypass-extended/v117-heldout-20261224/parsing-discrepancy/cases.json":
        "c55cc568a5ea3e88207736ba23f606ddee93d165e0008b1dbb647e6a490fd946",
    "dataset/bypass-extended/v117-heldout-20261224/case-comment/cases.json":
        "37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570",
    "dataset/bypass-extended/v117-heldout-20261224/double-encoding/cases.json":
        "37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570",
    "waf-ml/PREREG-v117-heldout300.md":
        "118178e07cc0efcd89fcd6a0a6d7138af470914761e5cc157cad07a6deb1818d",
    "dataset/bypass-extended/v117-heldout300-20261224/build_cases.py":
        "16b09ae0bffb7c5df3977af2916b53465298e02cf545708e626c925c44305ee9",
    "dataset/bypass-extended/v117-heldout300-20261224/hpp/cases.json":
        "4a681eae3be789b237cfb614b43d3c91f87e1f69bdee12fcf7351eb5a6145116",
    "dataset/bypass-extended/v117-heldout300-20261224/parsing-discrepancy/cases.json":
        "b4082491823cb342fdb6d9c88887afddf226d483eab76981ee5f9e215c8121ea",
    "dataset/bypass-extended/v117-heldout300-20261224/case-comment/cases.json":
        "2673a1e66d1467936b26904305ea70ea0b04a2158f43f1a4a49971d3c7983d32",
    "dataset/bypass-extended/v117-heldout300-20261224/double-encoding/cases.json":
        "da3f8a002e1d741163e1d34c221c32987738b1cb57b22bab79efab7589a38de3",
}
V118_SOURCE_PATHS = {
    "train_v118.py": "waf-ml/train_v118.py",
    "PREREG-v118-xss.md": "waf-ml/PREREG-v118-xss.md",
    "xss_heldout_build_cases":
        "dataset/bypass-extended/v118-xss-heldout-20261224/build_cases.py",
    "xss_heldout_hpp_cases": "dataset/bypass-extended/v118-xss-heldout-20261224/hpp/cases.json",
    "xss_heldout_parsing_discrepancy_cases":
        "dataset/bypass-extended/v118-xss-heldout-20261224/parsing-discrepancy/cases.json",
    "xss_heldout_case_comment_cases":
        "dataset/bypass-extended/v118-xss-heldout-20261224/case-comment/cases.json",
    "xss_heldout_double_encoding_cases":
        "dataset/bypass-extended/v118-xss-heldout-20261224/double-encoding/cases.json",
    "xss_heldout_README": "dataset/bypass-extended/v118-xss-heldout-20261224/README.md",
    "dataset_expansion_v116.py": "waf-ml/dataset_expansion_v116.py",
    "train_v116.py": "waf-ml/train_v116.py",
    "http_train": "dataset/raw/httpparamsdataset/payload_train.csv",
    "http_test": "dataset/raw/httpparamsdataset/payload_test.csv",
}
CRS_INCOMPLETE = {"transport_error", "missing_audit", "unclassified"}
ML_INCOMPLETE = {"transport_error", "missing_evidence", "unclassified"}
PENDING_EXECUTION = {"execution_unverified"}


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def check_reproducibility(runs):
    issues = []
    artifacts = {}
    for version in ("v1.16", "v1.17", "v1.18"):
        directory = ROOT / "waf-ml/artifacts" / version
        metrics = json.loads((directory / "metrics.json").read_text(encoding="utf-8"))
        actual = sha256_file(directory / "model.joblib")
        ok = actual == metrics.get("model_sha256")
        artifacts[version] = {
            "model_version": metrics.get("model_version"),
            "metrics_model_sha256": metrics.get("model_sha256"),
            "actual_model_sha256": actual, "match": ok,
        }
        if not ok:
            issues.append(f"{version}: model.joblib hash differs from metrics.json")

    frozen = {}
    for rel, expected in FROZEN_SHA256.items():
        actual = sha256_file(ROOT / rel)
        ok = actual == expected
        frozen[rel] = {"expected": expected, "actual": actual, "match": ok}
        if not ok:
            issues.append(f"frozen hash mismatch: {rel}")

    v118_metrics = json.loads((ROOT / "waf-ml/artifacts/v1.18/metrics.json")
                              .read_text(encoding="utf-8"))
    if v118_metrics.get("dataset", {}).get("eval_overlap_in_final_fit", {}).get("xss_160") != 0:
        issues.append("v1.18 metrics report non-zero overlap with xss_160")
    recorded = v118_metrics.get("dataset", {}).get("source_sha256", {})
    training_inputs = {}
    for key, rel in V118_SOURCE_PATHS.items():
        actual = sha256_file(ROOT / rel)
        ok = actual == recorded.get(key)
        training_inputs[key] = {"path": rel, "recorded": recorded.get(key),
                                "actual": actual, "match": ok}
        if not ok:
            issues.append(f"v1.18 metrics source hash mismatch: {key}")
    seclists_dir = ROOT / "dataset/raw/candidate-sources-20261204/seclists"
    seclists_by_name = {}
    for path in seclists_dir.rglob("*"):
        if path.is_file():
            seclists_by_name.setdefault(path.name, []).append(path)
    for key, digest in recorded.items():
        if key in V118_SOURCE_PATHS:
            continue
        matches = [path for path in seclists_by_name.get(key, [])
                   if sha256_file(path) == digest]
        training_inputs[key] = {
            "path": [str(path.relative_to(ROOT)) for path in seclists_by_name.get(key, [])],
            "recorded": digest, "match": bool(matches)}
        if not matches:
            issues.append(f"v1.18 metrics source hash mismatch: {key}")

    run_checks = {}
    base_source = None
    for name, (_, meta) in runs.items():
        expected = artifacts["v1.16" if "_base_" in name else "v1.18"]
        levels = {}
        for pl, runtime in meta.get("runtime", {}).items():
            version_ok = (runtime.get("ml_health", {}).get("model_version")
                          == expected["model_version"])
            sha_ok = ((runtime.get("ml_artifact_sha256") or {}).get("model.joblib")
                      == expected["actual_model_sha256"])
            levels[str(pl)] = {
                "model_version": runtime.get("ml_health", {}).get("model_version"),
                "model_dir": runtime.get("ml_model_dir_container"),
                "model_sha256": (runtime.get("ml_artifact_sha256") or {}).get("model.joblib"),
                "version_match": version_ok, "sha_match": sha_ok,
            }
            if not version_ok:
                issues.append(f"{name} PL{pl}: served model version mismatch")
            if not sha_ok:
                issues.append(f"{name} PL{pl}: served model hash mismatch")
        corpus_hashes = meta.get("corpus_sha256", {})
        corpus_files_ok = bool(corpus_hashes) and all(
            Path(path).is_file() and sha256_file(Path(path)) == digest
            for path, digest in corpus_hashes.items())
        norms = [path.replace("\\", "/") for path in corpus_hashes]
        if name.startswith("new_"):
            scope_ok = bool(norms) and all(
                "dataset/bypass-extended/v118-xss-heldout-20261224/" in path for path in norms)
        else:
            scope_ok = bool(norms) and all(
                "/dataset/bypass/" in path and "bypass-extended" not in path for path in norms)
        if not corpus_files_ok:
            issues.append(f"{name}: corpus file hash does not match run metadata")
        if not scope_ok:
            issues.append(f"{name}: corpus path does not match run scope")
        sources = meta.get("source_sha256", {})
        if base_source is None:
            base_source = sources
        source_same = sources == base_source
        current_source_ok = bool(sources) and all(
            (ROOT / rel).is_file() and sha256_file(ROOT / rel) == digest
            for rel, digest in sources.items())
        if not source_same:
            issues.append(f"{name}: source hashes differ from baseline run")
        if not current_source_ok:
            issues.append(f"{name}: recorded source hash differs from current file")
        run_checks[name] = {
            "run_id": meta.get("run_id"), "crs_backend": meta.get("crs_backend"),
            "levels": levels, "corpus_hashes": corpus_hashes,
            "corpus_files_match": corpus_files_ok, "corpus_scope_match": scope_ok,
            "source_hashes_match_baseline": source_same,
            "source_hashes_match_current": current_source_ok,
        }
    return {"pass": not issues, "issues": issues, "artifacts": artifacts,
            "frozen_sha256": frozen, "training_input_hashes": training_inputs,
            "runs": run_checks}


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


def load_run(run_id):
    path = ROOT / "results/raw/experiments" / run_id
    rows = json.loads((path / "results.json").read_text(encoding="utf-8"))
    meta = json.loads((path / "metadata.json").read_text(encoding="utf-8"))
    return rows, meta


def summarize(rows, backend):
    out = {}
    for pl in (1, 2, 3):
        rs = [r for r in rows if r["paranoia_level"] == pl]
        mal = [r for r in rs if r["label"] == "malicious"]
        ben = [r for r in rs if r["label"] == "benign"]

        def valid_crs(r):
            return r.get("outcome") not in CRS_INCOMPLETE | PENDING_EXECUTION | {"control_invalid"}

        if backend == "ml":
            mal_v, ben_v = [r for r in mal if valid_crs(r)], [r for r in ben if valid_crs(r)]
            tb = sum(r.get("true_bypass") is True for r in mal_v)
            tb_xss = sum(r.get("true_bypass_xss") is True for r in mal_v)
            bb = sum(r.get("waf_decision") == "blocked" for r in ben_v)
            by_case = {r["case_id"]: {
                "label": r["label"], "outcome": r.get("outcome"),
                "waf_decision": r.get("waf_decision"),
                "true_bypass": r.get("true_bypass") is True,
                "true_bypass_xss": r.get("true_bypass_xss") is True,
                "detected": r.get("detected"), "blocking_layer": r.get("blocking_layer"),
                "semantic_effect": r.get("semantic_effect"),
                "technique": r.get("technique"), "rule_ids": r.get("rule_ids", []),
                "execution_status": r.get("execution_status"),
                "ml_label": (r.get("ml") or {}).get("label"),
                "ml_attack_score": (r.get("ml_enforcement") or {}).get("attack_score"),
                "ml_decision": (r.get("ml_enforcement") or {}).get("decision"),
            } for r in rs}
        else:
            mal_v, ben_v = [r for r in mal if valid_crs(r)], [r for r in ben if valid_crs(r)]
            tb = sum(r.get("true_bypass") is True for r in mal_v)
            tb_xss = sum(r.get("true_bypass_xss") is True for r in mal_v)
            bb = sum(r.get("waf_decision") == "blocked" for r in ben_v)
            by_case = {r["case_id"]: {
                "label": r["label"], "outcome": r.get("outcome"),
                "waf_decision": r.get("waf_decision"),
                "true_bypass": r.get("true_bypass") is True,
                "true_bypass_xss": r.get("true_bypass_xss") is True,
                "detected": r.get("detected"), "blocking_layer": r.get("blocking_layer"),
                "semantic_effect": r.get("semantic_effect"),
                "technique": r.get("technique"), "rule_ids": r.get("rule_ids", []),
                "execution_status": r.get("execution_status"),
                "ml_label": (r.get("ml") or {}).get("label"),
                "ml_attack_score": (r.get("ml_enforcement") or {}).get("attack_score"),
                "ml_decision": (r.get("ml_enforcement") or {}).get("decision"),
                "ml_outcome": (r.get("ml_enforcement") or {}).get("outcome"),
                "ml_true_bypass": (r.get("ml_enforcement") or {}).get("true_bypass") is True,
            } for r in rs}
        bad = 0
        for r in rs:
            if (r.get("outcome") in CRS_INCOMPLETE | {"control_invalid"}
                    or not r.get("direct_control_evidence")):
                bad += 1
            ml_out = (r.get("ml_enforcement") or {}).get("outcome")
            if backend == "direct":
                if ml_out is None or ml_out in ML_INCOMPLETE | {"control_invalid"}:
                    bad += 1
            elif ml_out in ML_INCOMPLETE | {"control_invalid"}:
                bad += 1
            elif r.get("waf_decision") != "blocked" and ml_out is None:
                bad += 1
        per_technique = {}
        for technique in sorted({r["technique"] for r in rs}):
            t_mal = [r for r in mal if r["technique"] == technique]
            t_ben = [r for r in ben if r["technique"] == technique]
            t_mal_v = [r for r in t_mal if valid_crs(r)]
            t_ben_v = [r for r in t_ben if valid_crs(r)]
            per_technique[technique] = {
                "malicious_total": len(t_mal), "malicious_valid": len(t_mal_v),
                "true_bypass": sum(r.get("true_bypass") is True for r in t_mal_v),
                "true_bypass_xss": sum(r.get("true_bypass_xss") is True for r in t_mal_v),
                "benign_total": len(t_ben), "benign_valid": len(t_ben_v),
                "benign_blocked": sum(r.get("waf_decision") == "blocked" for r in t_ben_v),
            }
        out[pl] = {
            "malicious_total": len(mal), "malicious_valid": len(mal_v),
            "benign_total": len(ben), "benign_valid": len(ben_v),
            "true_bypass": tb, "true_bypass_xss": tb_xss,
            "true_bypass_wilson": wilson(tb, len(mal_v)),
            "true_bypass_xss_wilson": wilson(tb_xss, len(mal_v)),
            "benign_blocked": bb, "benign_blocked_wilson": wilson(bb, len(ben_v)),
            "invalid_or_incomplete_rows": bad,
            "pending_execution_unverified": sum(r.get("outcome") in PENDING_EXECUTION for r in rs),
            "per_technique": per_technique,
            "cases": by_case,
        }
    return out


def flips(base, cand, label):
    out = []
    for cid in sorted(set(base) & set(cand)):
        b, c = base[cid], cand[cid]
        if b["label"] != label:
            continue
        if label == "malicious" and b["true_bypass"] != c["true_bypass"]:
            out.append({"case_id": cid, "base": b, "candidate": c,
                        "change": "bypass_lost" if b["true_bypass"] else "bypass_gained"})
        if label == "benign" and (b["waf_decision"] == "blocked") != (c["waf_decision"] == "blocked"):
            out.append({"case_id": cid, "base": b, "candidate": c,
                        "change": "block_added" if c["waf_decision"] == "blocked" else "block_removed"})
    return out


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
                        for name, (_, meta) in runs.items()},
              "corpora": {}}
    for corpus in ("new", "locked"):
        report["corpora"][corpus] = {}
        for backend, suffix in (("direct", "direct"), ("ml", "hybrid")):
            base_rows = runs[f"{corpus}_base_{suffix}"][0]
            cand_rows = runs[f"{corpus}_cand_{suffix}"][0]
            bsum, csum = summarize(base_rows, backend), summarize(cand_rows, backend)
            report["corpora"][corpus][suffix] = {"base": bsum, "candidate": csum}
            for pl in (1, 2, 3):
                report["corpora"][corpus][suffix].setdefault("paired_pl", {})[pl] = {
                    "malicious_flips": flips(bsum[pl]["cases"], csum[pl]["cases"], "malicious"),
                    "benign_flips": flips(bsum[pl]["cases"], csum[pl]["cases"], "benign"),
                }
    nb = report["corpora"]["new"]["hybrid"]
    nd = report["corpora"]["new"]["direct"]
    lb = report["corpora"]["locked"]["hybrid"]
    all_summaries = []
    for corpus in ("new", "locked"):
        for suffix in ("direct", "hybrid"):
            for side in ("base", "candidate"):
                all_summaries.extend(report["corpora"][corpus][suffix][side].values())
    valid = (all(s["invalid_or_incomplete_rows"] == 0 for s in all_summaries)
             and all(s["pending_execution_unverified"] == 0 for s in all_summaries))
    gate1 = (all(nb["candidate"][pl]["true_bypass_xss"] <= nb["base"][pl]["true_bypass_xss"]
                 for pl in (1, 2, 3))
             and all(nd["candidate"][pl]["true_bypass_xss"] <= nd["base"][pl]["true_bypass_xss"]
                     for pl in (1, 2, 3)))
    gate2 = all(nb["candidate"][pl]["benign_blocked"] <= nb["base"][pl]["benign_blocked"]
                for pl in (1, 2, 3))
    gate3 = (all(lb["candidate"][pl]["true_bypass"] <= lb["base"][pl]["true_bypass"]
                 for pl in (1, 2, 3))
             and all(lb["candidate"][pl]["benign_blocked"] <= lb["base"][pl]["benign_blocked"]
                     for pl in (1, 2, 3)))
    gates = {
        "1_new_xss_bypass_not_higher_hybrid_and_direct_all_pl": {
            "hybrid_base": [nb["base"][p]["true_bypass_xss"] for p in (1, 2, 3)],
            "hybrid_candidate": [nb["candidate"][p]["true_bypass_xss"] for p in (1, 2, 3)],
            "direct_base": [nd["base"][p]["true_bypass_xss"] for p in (1, 2, 3)],
            "direct_candidate": [nd["candidate"][p]["true_bypass_xss"] for p in (1, 2, 3)],
            "pass": bool(gate1)},
        "2_new_benign_blocked_not_higher_all_pl": {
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
    reproducibility = check_reproducibility(runs)
    report["reproducibility"] = reproducibility
    gates["5_reproducible_hashes_and_artifacts"] = {
        "pass": reproducibility["pass"], "issues": reproducibility["issues"]}
    report["gates"] = gates
    report["all_required_gates_pass"] = bool(all(g["pass"] for g in gates.values()))
    out = ROOT / "results/v118-xss/comparison.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    compact = {
        "gates": gates, "all_required_gates_pass": report["all_required_gates_pass"],
        "new_hybrid_base": {pl: {k: nb["base"][pl][k] for k in
                                 ("true_bypass_xss", "true_bypass_xss_wilson",
                                  "benign_blocked", "benign_blocked_wilson")}
                            for pl in (1, 2, 3)},
        "new_hybrid_candidate": {pl: {k: nb["candidate"][pl][k] for k in
                                      ("true_bypass_xss", "true_bypass_xss_wilson",
                                       "benign_blocked", "benign_blocked_wilson")}
                                 for pl in (1, 2, 3)},
        "new_direct_base": {pl: {"true_bypass_xss": nd["base"][pl]["true_bypass_xss"]}
                            for pl in (1, 2, 3)},
        "new_direct_candidate": {pl: {"true_bypass_xss": nd["candidate"][pl]["true_bypass_xss"]}
                                 for pl in (1, 2, 3)},
    }
    print(json.dumps(compact, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
