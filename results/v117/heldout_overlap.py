#!/usr/bin/env python3
"""Overlap check for the v1.17 held-out corpus (read-only).

Checks every normalized request value of the held-out cases against:
  1. the locked 37-case corpus (dataset/bypass)
  2. the 204-case extended corpus (r2, r3, pd-json-unicode)
  3. the v1.16 fit inputs reconstructed exactly as waf-ml/train_v116.main() builds them
  4. duplicates inside the held-out corpus itself
Exit code 1 if any overlap is found. Writes nothing.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "waf-ml"))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "results/audit-241-20261224"))
from overlap_check import cases_payloads  # noqa: E402  (reuses the audited helper; main() not called)
from train_v18 import normalize  # noqa: E402

HELD = ROOT / "dataset/bypass-extended/v117-heldout-20261224"


def held_payloads():
    out = {}
    for p in sorted(HELD.glob("*/cases.json")):
        for c in json.loads(p.read_text(encoding="utf-8")):
            req = c["request"]
            vals = [v for _, v in req.get("params", []) + req.get("form", [])]
            if isinstance(req.get("raw_body"), str):
                vals.append(req["raw_body"])
            for v in vals:
                out.setdefault(normalize(v), set()).add(c["id"])
    return out


def fit_inputs():
    import train_v116 as t
    from train_v18 import v14_fit_rows
    from train_v19 import dedupe_new
    from dataset_expansion import build_rows as b18
    from dataset_expansion_v19 import build_v19_rows
    from dataset_expansion_v110 import build_v110_rows
    from dataset_expansion_v113 import build_v113_rows
    from dataset_expansion_v116 import build_v116_rows
    from train_v112 import lab_payload_keys

    fit_rows, _, _ = v14_fit_rows()
    lab = lab_payload_keys()
    fit_rows = [(x, y) for x, y in fit_rows if normalize(x) not in lab]
    fk = {normalize(x) for x, _ in fit_rows}
    v18 = dedupe_new(b18(), fk)
    v18k = {normalize(r["text"]) for r in v18}
    v19 = dedupe_new(build_v19_rows(), fk | v18k)
    ek = fk | v18k | {normalize(r["text"]) for r in v19}
    v110 = dedupe_new(build_v110_rows(), ek)
    ek |= {normalize(r["text"]) for r in v110}
    v113 = [r for r in dedupe_new(build_v113_rows(), ek) if normalize(r["text"]) not in lab]
    ek |= {normalize(r["text"]) for r in v113}
    v116 = [r for r in dedupe_new(build_v116_rows(), ek) if normalize(r["text"]) not in lab]
    new = [r for r in v18 + v19 + v110 + v113 + v116 if normalize(r["text"]) not in lab]
    new, _ = t._balance(new)
    return {normalize(x) for x, _ in fit_rows} | {normalize(r["text"]) for r in new}


def main():
    held = held_payloads()
    lock = cases_payloads(["dataset/bypass"])
    ext = cases_payloads(["dataset/bypass-extended/r2-20261224",
                          "dataset/bypass-extended/r3-20261224",
                          "dataset/bypass-extended/pd-json-unicode-20261221"])
    fit = fit_inputs()
    hits = {
        "locked_37": {k: sorted(lock[k]) for k in held if k in lock},
        "extended_204": {k: sorted(ext[k]) for k in held if k in ext},
        "v116_fit": {k: [] for k in held if k in fit},
        "internal_dupes": {k: sorted(v) for k, v in held.items() if len(v) > 1},
    }
    print("held-out distinct normalized values", len(held))
    total = 0
    for name, found in hits.items():
        print(f"{name}: {len(found)}")
        for k, ids in list(found.items())[:60]:
            print(f"  {ids[:4]} {k[:80]!r}")
        total += len(found)
    return 1 if total else 0


if __name__ == "__main__":
    sys.exit(main())
