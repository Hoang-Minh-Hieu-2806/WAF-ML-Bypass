#!/usr/bin/env python3
"""Freeze hashes for the v1.21 preregistration and 480-case corpus."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATHS = [
    "waf-ml/PREREG-v121.md",
    "dataset/bypass-extended/v121-heldout-20261225/README.md",
    "dataset/bypass-extended/v121-heldout-20261225/build_cases.py",
    "dataset/bypass-extended/v121-heldout-20261225/hpp/cases.json",
    "dataset/bypass-extended/v121-heldout-20261225/parsing-discrepancy/cases.json",
    "dataset/bypass-extended/v121-heldout-20261225/case-comment/cases.json",
    "dataset/bypass-extended/v121-heldout-20261225/double-encoding/cases.json",
]


def main():
    frozen = {
        "frozen_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "sha256": {rel: hashlib.sha256((ROOT / rel).read_bytes()).hexdigest()
                   for rel in PATHS},
    }
    out = ROOT / "results/v121/frozen_hashes.json"
    out.write_text(json.dumps(frozen, ensure_ascii=False, indent=2) + "\n",
                   encoding="utf-8", newline="\n")
    print(json.dumps(frozen, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
