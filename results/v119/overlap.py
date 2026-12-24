#!/usr/bin/env python3
"""Overlap check for the 160-case mixed held-out corpus (read-only)."""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "waf-ml"))
sys.path.insert(0, str(ROOT / "results/v117-heldout300"))
sys.path.insert(0, str(ROOT / "results/audit-241-20261224"))
from overlap_check import cases_payloads  # noqa: E402
from train_v18 import normalize  # noqa: E402
from overlap300 import fit_sets  # noqa: E402

NEW = ROOT / "dataset/bypass-extended/v119-heldout-20261224"
OLD = [
    "dataset/bypass",
    "dataset/bypass-extended/r2-20261224",
    "dataset/bypass-extended/r3-20261224",
    "dataset/bypass-extended/pd-json-unicode-20261221",
    "dataset/bypass-extended/v117-heldout-20261224",
    "dataset/bypass-extended/v117-heldout300-20261224",
    "dataset/bypass-extended/v118-xss-heldout-20261224",
]


def payloads(root):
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
    held = payloads(NEW)
    fit116, fit117 = fit_sets()
    fit118 = set()
    p118 = ROOT / "results/v118-xss/v118_fit_keys.json"
    if p118.exists():
        fit118 = {normalize(v) for v in json.loads(p118.read_text(encoding="utf-8"))}
    fit119 = set()
    if len(sys.argv) > 1:
        fit119 = {normalize(v) for v in json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))}
    other = cases_payloads(OLD)
    hits = {
        "old_all": {k: sorted(other[k]) for k in held if k in other},
        "v116_fit": {k: [] for k in held if k in fit116},
        "v117_fit": {k: [] for k in held if k in fit117},
        "v118_fit": {k: [] for k in held if k in fit118},
        "internal_dupes": {k: sorted(v) for k, v in held.items() if len(v) > 1},
    }
    if fit119:
        hits["v119_fit"] = {k: [] for k in held if k in fit119}
    print("new mixed corpus distinct normalized values", len(held))
    total = 0
    for name, found in hits.items():
        print(f"{name}: {len(found)}")
        for k, ids in list(found.items())[:80]:
            print(f"  {ids[:4]} {k[:110]!r}")
        total += len(found)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
