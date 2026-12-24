#!/usr/bin/env python3
"""Read-only overlap check: extended cases (r2, r3, EV-44) vs v1.16 fit inputs.

Reproduces the data assembly of waf-ml/train_v116.main() up to the point just
before model fitting. Does not fit, save or modify any artifact.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "waf-ml"))
sys.path.insert(0, str(ROOT / "scripts"))

import train_v116 as t  # noqa: E402  (imports only; main() is not called)
from train_v18 import normalize, v14_fit_rows  # noqa: E402
from train_v19 import dedupe_new  # noqa: E402
from dataset_expansion import build_rows as build_v18_rows  # noqa: E402
from dataset_expansion_v19 import build_v19_rows  # noqa: E402
from dataset_expansion_v110 import build_v110_rows  # noqa: E402
from dataset_expansion_v113 import build_v113_rows  # noqa: E402
from dataset_expansion_v116 import build_v116_rows  # noqa: E402
from train_v112 import lab_payload_keys  # noqa: E402


def cases_payloads(rel_dirs):
    out = {}
    for rel in rel_dirs:
        for p in sorted((ROOT / rel).glob("*/cases.json")):
            for c in json.loads(p.read_text(encoding="utf-8")):
                req = c.get("request", c)
                for _, v in req.get("params", []) + req.get("form", []):
                    out.setdefault(normalize(v), set()).add(c["id"])
                if isinstance(req.get("raw_body"), str):
                    out.setdefault(normalize(req["raw_body"]), set()).add(c["id"])
    return out


def main():
    fit_rows, http_test, _ = v14_fit_rows()
    lab_keys = lab_payload_keys()
    fit_rows = [(x, y) for x, y in fit_rows if normalize(x) not in lab_keys]
    fit_keys = {normalize(x) for x, _ in fit_rows}
    v18 = dedupe_new(build_v18_rows(), fit_keys)
    v18k = {normalize(r["text"]) for r in v18}
    v19 = dedupe_new(build_v19_rows(), fit_keys | v18k)
    ek = fit_keys | v18k | {normalize(r["text"]) for r in v19}
    v110 = dedupe_new(build_v110_rows(), ek)
    ek |= {normalize(r["text"]) for r in v110}
    v113 = [r for r in dedupe_new(build_v113_rows(), ek) if normalize(r["text"]) not in lab_keys]
    ek |= {normalize(r["text"]) for r in v113}
    v116 = [r for r in dedupe_new(build_v116_rows(), ek) if normalize(r["text"]) not in lab_keys]
    new_rows = [r for r in v18 + v19 + v110 + v113 + v116 if normalize(r["text"]) not in lab_keys]
    new_rows, balance_target = t._balance(new_rows)
    fit_texts = {normalize(x) for x, _ in fit_rows} | {normalize(r["text"]) for r in new_rows}
    ext_payloads = cases_payloads([
        "dataset/bypass-extended/r2-20261224",
        "dataset/bypass-extended/r3-20261224",
        "dataset/bypass-extended/pd-json-unicode-20261221",
    ])
    lab = cases_payloads(["dataset/bypass"])
    exact = {k: sorted(v) for k, v in ext_payloads.items() if k in fit_texts}
    lab_hit = {k for k in ext_payloads if k in lab_keys}
    print("fit_rows(after lab filter)", len(fit_rows), "new_rows", len(new_rows), "total", len(fit_texts))
    print("extended distinct normalized payloads", len(ext_payloads))
    print("extended payloads exactly in fit inputs (normalized)", len(exact))
    for k, ids in list(exact.items())[:40]:
        print("  HIT", ids[:3], repr(k[:90]))
    print("extended payloads matching locked lab keys (incl. xss variants)", len(lab_hit))


if __name__ == "__main__":
    main()
