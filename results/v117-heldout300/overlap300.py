#!/usr/bin/env python3
"""Overlap check for the 300-case held-out corpus (read-only).

Checks every normalized request value (params/form/raw_body) of the new corpus against:
  1. the locked 37-case corpus (dataset/bypass)
  2. the 204-case extended corpus (r2, r3, pd-json-unicode)
  3. the old frozen 150-case held-out corpus (v117-heldout-20261224)
  4. the v1.16 fit inputs reconstructed exactly as train_v116 builds them
  5. the v1.17 fit inputs reconstructed as train_v117 builds them
  6. duplicates inside the new corpus itself
Exit 1 if any overlap is found. Writes nothing.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "waf-ml"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "results/audit-241-20261224"))
from overlap_check import cases_payloads  # noqa: E402
from train_v18 import normalize, v14_fit_rows  # noqa: E402
from train_v19 import dedupe_new  # noqa: E402
from train_v112 import lab_payload_keys  # noqa: E402

NEW = ROOT / "dataset/bypass-extended/v117-heldout300-20261224"
OLD150 = ROOT / "dataset/bypass-extended/v117-heldout-20261224"
ESCAPE = {"'": "\\u0027", "=": "\\u003d", " ": "\\u0020", "-": "\\u002d", "#": "\\u0023"}


def new_payloads():
    out = {}
    for p in sorted(NEW.glob("*/cases.json")):
        for c in json.loads(p.read_text(encoding="utf-8")):
            req = c.get("request", c)
            vals = [v for _, v in req.get("params", []) + req.get("form", [])]
            if isinstance(req.get("raw_body"), str):
                vals.append(req["raw_body"])
            for v in vals:
                out.setdefault(normalize(v), set()).add(c["id"])
    return out


def fit_sets():
    from dataset_expansion import build_rows as b18
    from dataset_expansion_v19 import build_v19_rows
    from dataset_expansion_v110 import build_v110_rows
    from dataset_expansion_v113 import build_v113_rows
    from dataset_expansion_v116 import build_v116_rows
    from dataset_expansion_v116 import _balance

    fit_rows, _, _ = v14_fit_rows()
    lab = lab_payload_keys()
    fit_rows = [(x, y) for x, y in fit_rows if normalize(x) not in lab]
    fit_keys = {normalize(x) for x, _ in fit_rows}
    v18 = dedupe_new(b18(), fit_keys)
    v18k = {normalize(r["text"]) for r in v18}
    v19 = dedupe_new(build_v19_rows(), fit_keys | v18k)
    ek = fit_keys | v18k | {normalize(r["text"]) for r in v19}
    v110 = dedupe_new(build_v110_rows(), ek)
    ek |= {normalize(r["text"]) for r in v110}
    v113 = [r for r in dedupe_new(build_v113_rows(), ek) if normalize(r["text"]) not in lab]
    ek |= {normalize(r["text"]) for r in v113}
    v116 = [r for r in dedupe_new(build_v116_rows(), ek) if normalize(r["text"]) not in lab]
    new = [r for r in v18 + v19 + v110 + v113 + v116 if normalize(r["text"]) not in lab]
    v116_new, _ = _balance(new)
    fit116 = fit_keys | {normalize(r["text"]) for r in v116_new}

    # v1.17: JSON-escape variants of malicious pre-balance rows, then balance.
    locked = cases_payloads(["dataset/bypass"])
    extended = cases_payloads(["dataset/bypass-extended/r2-20261224",
                               "dataset/bypass-extended/r3-20261224",
                               "dataset/bypass-extended/pd-json-unicode-20261221"])
    old150 = cases_payloads(["dataset/bypass-extended/v117-heldout-20261224"])
    input_keys = fit_keys | {normalize(r["text"]) for r in new}
    variants, seen = [], set()
    table = str.maketrans(ESCAPE)
    for row in new:
        if row["label"] == "benign":
            continue
        text = row["text"]
        if not any(ch in text for ch in ESCAPE):
            continue
        variant = text.translate(table)
        key = normalize(variant)
        if key in input_keys or key in seen or key in locked or key in extended or key in old150:
            continue
        seen.add(key)
        variants.append({"text": variant, "label": row["label"],
                         "family": row["family"], "source": row["source"]})
    v117_new, _ = _balance(new + variants)
    fit117 = fit_keys | {normalize(r["text"]) for r in v117_new}
    return fit116, fit117


def main():
    held = new_payloads()
    lock = cases_payloads(["dataset/bypass"])
    ext = cases_payloads(["dataset/bypass-extended/r2-20261224",
                          "dataset/bypass-extended/r3-20261224",
                          "dataset/bypass-extended/pd-json-unicode-20261221"])
    old150 = cases_payloads(["dataset/bypass-extended/v117-heldout-20261224"])
    fit116, fit117 = fit_sets()
    hits = {
        "locked_37": {k: sorted(lock[k]) for k in held if k in lock},
        "extended_204": {k: sorted(ext[k]) for k in held if k in ext},
        "old_heldout_150": {k: sorted(old150[k]) for k in held if k in old150},
        "v116_fit": {k: [] for k in held if k in fit116},
        "v117_fit": {k: [] for k in held if k in fit117},
        "internal_dupes": {k: sorted(v) for k, v in held.items() if len(v) > 1},
    }
    print("new held-out distinct normalized values", len(held))
    total = 0
    for name, found in hits.items():
        print(f"{name}: {len(found)}")
        for k, ids in list(found.items())[:80]:
            print(f"  {ids[:4]} {k[:100]!r}")
        total += len(found)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
