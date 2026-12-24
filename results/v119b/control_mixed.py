#!/usr/bin/env python3
"""Pre-run direct/SQLi-app and Playwright XSS control check for the 160-case mixed v1.19 corpus."""
import json
import os
import sys
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "results/v118-xss"))
import run_experiment as runner  # noqa: E402
from xss_control import fetch, browser_check  # noqa: E402
from verify_xss_execution import marker_for  # noqa: E402
from playwright.sync_api import sync_playwright  # noqa: E402

CORPUS = ROOT / "dataset/bypass-extended/v119b-heldout-20261224"


def main():
    cases = runner.load_corpus(CORPUS)
    env = os.environ.copy()
    app_port = runner.loopback_port("web-app", 5000, env)
    base = f"http://127.0.0.1:{app_port}"
    offset = runner.APP.stat().st_size if runner.APP.exists() else 0
    tag = "m320-control-" + uuid.uuid4().hex[:8]
    sqli_resp = {}
    deductions = {}
    for c in cases:
        if c["vuln"] != "sqli":
            continue
        corr = f"{tag}-{c['id']}-direct"
        sqli_resp[c["id"]] = runner.send(app_port, c["_wire_request"], corr)
        deductions[c["id"]] = corr
    deadline = time.monotonic() + 20
    wanted = set(deductions.values())
    records = {}
    while time.monotonic() < deadline:
        records = {rec.get("case_id"): rec for rec in runner.lines_since(runner.APP, offset)
                   if rec.get("case_id") in wanted}
        if len(records) == len(wanted):
            break
        time.sleep(0.2)

    out, invalid = [], []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        for c in cases:
            cid = c["id"]
            if c["vuln"] == "sqli":
                control_none = c.get("control") == "none"
                expected = (not control_none) and c["label"] == "malicious"
                valid, ev = runner.control_check(records.get(deductions[cid]), expected)
                rec = {
                    "id": cid, "vuln": "sqli", "technique": c["technique"],
                    "label": c["label"], "expected_effect": expected,
                    "valid_control": bool(valid),
                    "http_status": sqli_resp[cid]["status"],
                    "semantic_effect": ev.get("semantic_effect"),
                    "sql_error": ev.get("sql_error"),
                }
            else:
                req = c["_wire_request"]
                primary_http = fetch(base, req)
                escaped_req = dict(req, path="/comment-escaped")
                escaped_http = fetch(base, escaped_req)
                payload = runner.xss_payload(req)
                expected = c["expected_app_effect"]
                marker = marker_for(req) if expected == "executed" else None
                body = None
                headers = dict(req.get("headers", {}))
                from urllib.parse import urlencode
                if req.get("form"):
                    body = urlencode([tuple(p) for p in req["form"]]).encode("ascii")
                    headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
                pb = browser_check(browser, primary_http["url"], marker, body, headers)
                eb = browser_check(browser, escaped_http["url"], None, body, headers)
                reflected = runner.xss_http_oracle(
                    primary_http["body"], escaped_http["body"], payload)
                rvalid, rev = runner.control_check_xss(
                    {"status": primary_http["status"], "body": primary_http["body"]},
                    {"status": escaped_http["status"], "body": escaped_http["body"]},
                    payload, expected)
                expected_executed = expected == "executed"
                bvalid = (pb["status"] == 200 and eb["status"] == 200
                          and pb["executed"] == expected_executed
                          and not eb["executed"]
                          and (not expected_executed or reflected))
                valid = bool(rvalid and bvalid)
                rec = {
                    "id": cid, "vuln": "xss", "technique": c["technique"],
                    "label": c["label"], "expected_app_effect": expected,
                    "valid_control": valid, "runner_valid": bool(rvalid),
                    "primary_status": primary_http["status"],
                    "escaped_status": escaped_http["status"],
                    "browser_executed": bool(pb["executed"]),
                    "escaped_browser_executed": bool(eb["executed"]),
                    "reflected": bool(reflected),
                }
            out.append(rec)
            if not rec["valid_control"]:
                invalid.append(rec)
        browser.close()

    summary = {"total": len(out), "valid": sum(r["valid_control"] for r in out),
               "invalid": invalid[:30],
               "per_vuln": {v: {"total": sum(r["vuln"] == v for r in out),
                                "valid": sum(r["vuln"] == v and r["valid_control"] for r in out)}
                            for v in ("sqli", "xss")}}
    target = ROOT / "results/v119b/control_result.json"
    target.write_text(json.dumps({"summary": summary, "cases": out},
                                 ensure_ascii=False, indent=2) + "\n",
                      encoding="utf-8", newline="\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not invalid else 1


if __name__ == "__main__":
    sys.exit(main())

