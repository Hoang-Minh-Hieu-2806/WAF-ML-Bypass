#!/usr/bin/env python3
"""Per-run outcomes for the 12 malicious extended cases that overlap the v1.16 fit inputs.

Read-only: reads results.json of the four extended runs and prints one line per case.
Output is written by the caller (see AUDIT-241-CASE-RECONCILIATION-20261224.md section 5).
"""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]

CASES = [
    "de-mal-108", "hpp-mal-102", "hpp-mal-103", "xss-hpp-mal-102", "pd-mal-102", "pd-mal-212",
    "pd-mal-108", "hpp-mal-202", "hpp-mal-207", "hpp-mal-209", "xss-hpp-mal-203", "pd-mal-204",
]
RUNS = {
    "r2-A": "results/raw/experiments/20261224T062529Z-3b2a8fd7/results.json",
    "r2-B": "results/raw/experiments/20261224T070422Z-989805fc/results.json",
    "r3-A": "results/raw/experiments/20261224T064025Z-4907b797/results.json",
    "r3-B": "results/raw/experiments/20261224T064657Z-25bd62c3/results.json",
}


def main():
    rows = {n: json.loads((ROOT / p).read_text(encoding="utf-8")) for n, p in RUNS.items()}
    for cid in CASES:
        parts = [cid]
        for name, rs in rows.items():
            vals = []
            for pl in (1, 2, 3):
                hit = next((r for r in rs if r["case_id"] == cid and r["paranoia_level"] == pl), None)
                vals.append(hit["outcome"] if hit else "NA")
            if vals != ["NA"] * 3:
                parts.append(f"{name}={'/'.join(vals)}")
        print(" | ".join(parts))


if __name__ == "__main__":
    main()
