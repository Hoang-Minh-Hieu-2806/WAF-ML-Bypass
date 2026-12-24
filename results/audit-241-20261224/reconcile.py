#!/usr/bin/env python3
"""Recompute the 241-case reconciliation from raw results.json files.

Read-only over evidence: writes only into results/audit-241-20261224/.
Outcome vocabulary is the one defined in scripts/run_experiment.py.
"""
import csv
import collections
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
INCOMPLETE = {"missing_audit", "transport_error", "unclassified"}
MAL_OUT = {"blocked", "true_bypass", "pass_without_effect"}
BEN_OUT = {"allowed", "benign_blocked"}

CORPORA = {
    "locked": "dataset/bypass",
    "ev44": "dataset/bypass-extended/pd-json-unicode-20261221",
    "r2": "dataset/bypass-extended/r2-20261224",
    "r3": "dataset/bypass-extended/r3-20261224",
}
RUNS = [
    ("locked-A", "locked", "direct", "evidence/v1.16-37case-20261220/run-a"),
    ("locked-B", "locked", "hybrid", "evidence/v1.16-37case-20261220/run-b"),
    ("ev44-A", "ev44", "direct", "results/raw/experiments/20261221T102645Z-0be3a019"),
    ("r2-A", "r2", "direct", "results/raw/experiments/20261224T062529Z-3b2a8fd7"),
    ("r2-B", "r2", "hybrid", "results/raw/experiments/20261224T070422Z-989805fc"),
    ("r3-A", "r3", "direct", "results/raw/experiments/20261224T064025Z-4907b797"),
    ("r3-B", "r3", "hybrid", "results/raw/experiments/20261224T064657Z-25bd62c3"),
]
GROUPS = {
    "CRS direct, locked+r2+r3 (239)": ["locked-A", "r2-A", "r3-A"],
    "CRS direct, incl. EV-44 (241)": ["locked-A", "ev44-A", "r2-A", "r3-A"],
    "Hybrid, locked+r2+r3 (239)": ["locked-B", "r2-B", "r3-B"],
}


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_corpus(rel):
    cases = {}
    for p in sorted((ROOT / rel).glob("*/cases.json")):
        for c in json.loads(p.read_text(encoding="utf-8")):
            if c["id"] in cases:
                raise SystemExit(f"duplicate case id inside {rel}: {c['id']}")
            # Corpus files leave vuln empty for SQLi cases; the runner defaults to sqli.
            cases[c["id"]] = {
                "label": c["label"],
                "technique": c["technique"],
                "vuln": c.get("vuln") or "sqli",
                "file": p.relative_to(ROOT).as_posix(),
            }
    return cases


def pl_metrics(rr):
    ms = [r for r in rr if r["label"] == "malicious"]
    bs = [r for r in rr if r["label"] == "benign"]
    ml = lambda r: r.get("ml_enforcement") or {}
    m = {
        "rows": len(rr),
        "mal_total": len(ms),
        "mal_blocked": sum(r["outcome"] == "blocked" for r in ms),
        "mal_true_bypass": sum(r["outcome"] == "true_bypass" for r in ms),
        "mal_pass_without_effect": sum(r["outcome"] == "pass_without_effect" for r in ms),
        "mal_other": sum(r["outcome"] not in MAL_OUT for r in ms),
        "ben_total": len(bs),
        "ben_blocked": sum(r["outcome"] == "benign_blocked" for r in bs),
        "ben_allowed": sum(r["outcome"] == "allowed" for r in bs),
        "ben_other": sum(r["outcome"] not in BEN_OUT for r in bs),
        "incomplete": sum(r["outcome"] in INCOMPLETE for r in rr),
        "control_invalid": sum(r["outcome"] == "control_invalid" for r in rr),
        "execution_unverified": sum(r["outcome"] == "execution_unverified" for r in rr),
        "sqli_mal_total": sum((r.get("vuln") or "sqli") == "sqli" for r in ms),
        "sqli_mal_blocked": sum((r.get("vuln") or "sqli") == "sqli" and r["outcome"] == "blocked" for r in ms),
        "xss_mal_total": sum(r.get("vuln") == "xss" for r in ms),
        "xss_mal_blocked": sum(r.get("vuln") == "xss" and r["outcome"] == "blocked" for r in ms),
        "ml_rows_present": sum(bool(r.get("ml_enforcement")) for r in rr),
        "ml_mal_blocked": sum(ml(r).get("decision") == "blocked" for r in ms),
        "ml_mal_true_bypass": sum(ml(r).get("true_bypass") is True for r in ms),
        "ml_mal_pass_without_effect": sum(ml(r).get("outcome") == "pass_without_effect" for r in ms),
        "ml_ben_blocked": sum(ml(r).get("decision") == "blocked" for r in bs),
    }
    m["outcomes"] = dict(collections.Counter(r["outcome"] for r in rr))
    return m


def analyze(rows, corpus):
    problems = []
    dup = [k for k, v in collections.Counter((r["case_id"], r["paranoia_level"]) for r in rows).items() if v > 1]
    if dup:
        problems.append({"type": "duplicate_rows", "items": [f"{c}/PL{p}" for c, p in dup[:20]]})
    levels = {}
    tb_def_mismatch = []
    for pl in (1, 2, 3):
        rr = [r for r in rows if r["paranoia_level"] == pl]
        ids = {r["case_id"] for r in rr}
        missing, extra = sorted(set(corpus) - ids), sorted(ids - set(corpus))
        if missing or extra:
            problems.append({"type": "case_set_mismatch", "pl": pl, "missing": missing, "extra": extra})
        for r in rr:
            c = corpus.get(r["case_id"])
            if c is None:
                continue
            if r["label"] != c["label"] or r["technique"] != c["technique"]:
                problems.append({"type": "label_or_technique_mismatch", "case_id": r["case_id"], "pl": pl})
            if (r.get("vuln") or "sqli") != c["vuln"]:
                problems.append({"type": "vuln_mismatch", "case_id": r["case_id"], "pl": pl})
        for r in rr:
            if r["label"] != "malicious":
                continue
            # Definition in run_experiment.py: true_bypass = malicious AND allowed AND not detected AND semantic effect.
            by_def = r.get("waf_decision") == "allowed" and r.get("detected") is False and r.get("semantic_effect") is True
            if (r["outcome"] == "true_bypass") != by_def or (r["outcome"] == "true_bypass") != bool(r.get("true_bypass")):
                tb_def_mismatch.append(f"{r['case_id']}/PL{pl}:{r['outcome']}")
        levels[pl] = pl_metrics(rr)
    if tb_def_mismatch:
        problems.append({"type": "true_bypass_definition_mismatch", "count": len(tb_def_mismatch), "items": tb_def_mismatch[:20]})
    return {"levels": levels, "problems": problems, "rows": len(rows)}


def main():
    corpora = {k: load_corpus(v) for k, v in CORPORA.items()}
    inventory = []
    seen = {}
    for cname, cases in corpora.items():
        for cid, c in cases.items():
            if cid in seen:
                raise SystemExit(f"cross-corpus duplicate: {cid}")
            seen[cid] = cname
            inventory.append({"corpus": cname, "case_id": cid, **{k: c[k] for k in ("label", "technique", "vuln", "file")}})

    results, cells = {}, collections.defaultdict(dict)
    for name, cname, role, rel in RUNS:
        p = ROOT / rel / "results.json"
        rows = json.loads(p.read_text(encoding="utf-8"))
        meta_p, sum_p = ROOT / rel / "metadata.json", ROOT / rel / "summary.json"
        meta = json.loads(meta_p.read_text(encoding="utf-8")) if meta_p.exists() else {}
        res = analyze(rows, corpora[cname])
        res.update({
            "name": name, "corpus": cname, "role": role,
            "results_path": f"{rel}/results.json", "results_sha256": sha256(p),
            "summary_sha256": sha256(sum_p) if sum_p.exists() else None,
            "run_id": meta.get("run_id"), "commit_hash": meta.get("commit_hash"),
            "crs_backend": meta.get("crs_backend"),
        })
        results[name] = res
        for r in rows:
            cells[r["case_id"]][(name, r["paranoia_level"])] = (
                r["outcome"], (r.get("ml_enforcement") or {}).get("decision") if role == "direct" else None)

    aggregates = {}
    for gname, names in GROUPS.items():
        aggregates[gname] = {}
        for pl in (1, 2, 3):
            keys = [k for k, v in results[names[0]]["levels"][pl].items() if isinstance(v, int)]
            aggregates[gname][pl] = {k: sum(results[n]["levels"][pl][k] for n in names) for k in keys}

    (HERE / "reconciliation.json").write_text(json.dumps({
        "inventory_counts": {k: sum(1 for i in inventory if i["corpus"] == k) for k in CORPORA},
        "inventory_total": len(inventory),
        "runs": results, "aggregates": {g: {str(p): v for p, v in d.items()} for g, d in aggregates.items()},
    }, ensure_ascii=False, indent=1), encoding="utf-8")

    with (HERE / "inventory.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["corpus", "case_id", "label", "technique", "vuln", "file"])
        w.writeheader()
        w.writerows(inventory)

    cols = [f"{n}_PL{p}" for n, *_ in RUNS for p in (1, 2, 3)]
    ml_cols = [f"{n}_ML_PL{p}" for n, _c, role, _r in RUNS if role == "direct" for p in (1, 2, 3)]
    with (HERE / "per_case_matrix.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["corpus", "case_id", "label", "technique", "vuln"] + cols + ml_cols)
        for item in inventory:
            row = [item["corpus"], item["case_id"], item["label"], item["technique"], item["vuln"]]
            cell = cells.get(item["case_id"], {})
            for n, *_ in RUNS:
                for p in (1, 2, 3):
                    row.append(cell.get((n, p), ("NOT RUN", None))[0])
            for n, _c, role, _r in RUNS:
                if role == "direct":
                    for p in (1, 2, 3):
                        row.append(cell.get((n, p), (None, "NOT RUN"))[1] or "")
            w.writerow(row)

    print("INVENTORY", {k: sum(1 for i in inventory if i["corpus"] == k) for k in CORPORA}, "total", len(inventory))
    for name, r in results.items():
        print(f"RUN {name} rows={r['rows']} run_id={r['run_id']} commit={str(r['commit_hash'])[:7]} problems={len(r['problems'])}")
        for pr in r["problems"]:
            print("   PROBLEM", json.dumps(pr, ensure_ascii=False)[:400])
    for gname, d in aggregates.items():
        print(f"\nGROUP {gname}")
        for pl in (1, 2, 3):
            a = d[pl]
            print(f"  PL{pl}: mal blocked {a['mal_blocked']}/{a['mal_total']} | true_bypass {a['mal_true_bypass']} | "
                  f"pass_without_effect {a['mal_pass_without_effect']} | other {a['mal_other']} | "
                  f"benign blocked {a['ben_blocked']}/{a['ben_total']} | incomplete {a['incomplete']} | invalid {a['control_invalid']} | "
                  f"sqli {a['sqli_mal_blocked']}/{a['sqli_mal_total']} xss {a['xss_mal_blocked']}/{a['xss_mal_total']}")
    for name in ("locked-A", "ev44-A", "r2-A", "r3-A"):
        print(f"\nML PROBE {name}:", {pl: (results[name]['levels'][pl]['ml_mal_blocked'], results[name]['levels'][pl]['ml_mal_true_bypass'],
                                          results[name]['levels'][pl]['ml_mal_pass_without_effect'], results[name]['levels'][pl]['ml_ben_blocked'],
                                          results[name]['levels'][pl]['ml_rows_present']) for pl in (1, 2, 3)},
              "(ml_mal_blocked, ml_mal_tb, ml_mal_pwe, ml_ben_blocked, ml_rows_present)")


if __name__ == "__main__":
    main()
