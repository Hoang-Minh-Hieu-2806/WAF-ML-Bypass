#!/usr/bin/env python3
"""Direct-control check for the v1.17 held-out corpus (no WAF, no scored run).

Sends each case directly to the lab app (standard transport, as run_experiment.py does)
and applies run_experiment.control_check to the app evidence. Exit 1 on any invalid control.
"""
import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import run_experiment as r  # noqa: E402

CORPUS = ROOT / "dataset/bypass-extended/v117-heldout-20261224"


def main():
    cases = r.load_corpus(CORPUS)
    env = os.environ.copy()
    port = r.loopback_port("web-app", 5000, env)
    offset = r.APP.stat().st_size if r.APP.exists() else 0
    tag = "v117-control-" + uuid.uuid4().hex[:8]
    responses = {}
    for c in cases:
        corr = f"{tag}-{c['id']}-direct"
        responses[c["id"]] = r.send(port, c["_wire_request"], corr)
    deadline = time.monotonic() + 20
    records = {}
    wanted = {f"{tag}-{c['id']}-direct" for c in cases}
    while time.monotonic() < deadline:
        records = {rec.get("case_id"): rec for rec in r.lines_since(r.APP, offset)
                   if rec.get("case_id") in wanted}
        if len(records) == len(wanted) or all(c["id"] in records for c in cases):
            break
        time.sleep(0.2)
    results = []
    for c in cases:
        cid = c["id"]
        corr = f"{tag}-{cid}-direct"
        expected = c["expected_app_effect"] == "executed"
        valid, evidence = r.control_check(records.get(corr), expected)
        response = responses[cid]
        results.append({
            "id": cid, "technique": c["technique"], "label": c["label"],
            "expected_effect": expected, "valid_control": valid,
            "http_status": response["status"], "error": response.get("error"),
            "app_record": bool(evidence),
            "semantic_effect": evidence.get("semantic_effect"),
            "sql_error": evidence.get("sql_error"),
            "row_ids": evidence.get("row_ids"),
            "reference_row_ids": evidence.get("reference_row_ids"),
            "parsed_pairs": evidence.get("parsed_pairs"),
            "form_pairs": evidence.get("form_pairs"),
            "raw_body": evidence.get("raw_body"),
        })
    out = json.loads(json.dumps(results, ensure_ascii=False))
    print(json.dumps({"total": len(out), "valid": sum(x["valid_control"] for x in out),
                      "invalid": [x for x in out if not x["valid_control"]][:20]},
                     ensure_ascii=False, indent=2))
    return 0 if all(x["valid_control"] for x in out) else 1


if __name__ == "__main__":
    sys.exit(main())
