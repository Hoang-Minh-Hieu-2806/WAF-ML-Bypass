#!/usr/bin/env python3
"""Overlap check for the 160-case XSS held-out corpus (read-only).

Checks every normalized request value (params/form/raw_body) of the new XSS corpus against:
  1. locked 37
  2. extended 204 (r2, r3, pd-json-unicode)
  3. old held-out 150
  4. new SQLi held-out 300
  5. reconstructed v1.16 fit inputs
  6. reconstructed v1.17 fit inputs
  7. optional reconstructed v1.18 fit inputs (--fit118-report path from training metrics)
  8. internal duplicates
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "waf-ml"))
sys.path.insert(0, str(ROOT / "results/v117-heldout300"))
sys.path.insert(0, str(ROOT / "results/audit-241-20261224"))
from overlap_check import cases_payloads  # noqa: E402
from train_v18 import normalize  # noqa: E402

NEW = ROOT / "dataset/bypass-extended/v118-xss-heldout-20261224"
CORPORA = [
    "dataset/bypass",
    "dataset/bypass-extended/r2-20261224",
    "dataset/bypass-extended/r3-20261224",
    "dataset/bypass-extended/pd-json-unicode-20261221",
    "dataset/bypass-extended/v117-heldout-20261224",
    "dataset/bypass-extended/v117-heldout300-20261224",
]


def new_payloads(root=NEW):
    out = {}
    for p in sorted(root.glob("*/cases.json")):
        for c in json.loads(p.read_text(encoding="utf-8")):
            req = c.get("request", c)
            vals = [v for _, v in req.get("params", []) + req.get("form", [])]
            if isinstance(req.get("raw_body"), str):
                vals.append(req["raw_body"])
            for v in vals:
                out.setdefault(normalize(v), set()).add(c["id"])
    return out


def main():
    from overlap300 import fit_sets
    fit116, fit117 = fit_sets()
    fit118 = set()
    if len(sys.argv) > 1:
        fit118_path = Path(sys.argv[1])
        raw = json.loads(fit118_path.read_text(encoding="utf-8"))
        texts = raw if isinstance(raw, list) else raw.get("fit_texts", [])
        fit118 = {normalize(v) for v in texts}
    held = new_payloads()
    hits = {"internal_dupes": {k: sorted(v) for k, v in held.items() if len(v) > 1}}
    names = {"locked_37": "dataset/bypass",
             "extended_204": ["dataset/bypass-extended/r2-20261224",
                              "dataset/bypass-extended/r3-20261224",
                              "dataset/bypass-extended/pd-json-unicode-20261221"],
             "old_150": "dataset/bypass-extended/v117-heldout-20261224",
             "heldout_300": "dataset/bypass-extended/v117-heldout300-20261224"}
    for name, rels in names.items():
        rels = [rels] if isinstance(rels, str) else rels
        other = cases_payloads(rels)
        hits[name] = {k: sorted(other[k]) for k in held if k in other}
    hits["v116_fit"] = {k: [] for k in held if k in fit116}
    hits["v117_fit"] = {k: [] for k in held if k in fit117}
    if fit118:
        hits["v118_fit"] = {k: [] for k in held if k in fit118}
    print("new XSS corpus distinct normalized values", len(held))
    total = 0
    for name, found in hits.items():
        print(f"{name}: {len(found)}")
        for k, ids in list(found.items())[:80]:
            print(f"  {ids[:4]} {k[:110]!r}")
        total += len(found)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
