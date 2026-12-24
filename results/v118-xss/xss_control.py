#!/usr/bin/env python3
"""Pre-run direct/escaped/browser control check for the 160-case XSS held-out corpus."""
import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from http.client import HTTPConnection

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import run_experiment as runner  # noqa: E402
from xss_oracle import execution_observed  # noqa: E402
from verify_xss_execution import marker_for  # noqa: E402

CORPUS = ROOT / "dataset/bypass-extended/v118-xss-heldout-20261224"


def fetch(base, request):
    query = urlencode([tuple(p) for p in request.get("params", [])])
    url = base + request["path"] + ("?" + query if query else "")
    body = (urlencode([tuple(p) for p in request["form"]]).encode("ascii")
            if request.get("form") else None)
    parsed = urlsplit(url)
    conn = HTTPConnection(parsed.hostname, parsed.port or 80, timeout=15)
    try:
        headers = dict(request.get("headers", {}))
        if body is not None and not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn.request("GET", parsed.path + ("?" + parsed.query if parsed.query else ""),
                     body=body, headers=headers)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", errors="replace")
        return {"status": resp.status, "body": text, "url": url, "body_sent": body}
    finally:
        conn.close()


def browser_check(browser, url, expected_title, body=None, headers=None):
    page = browser.new_page()
    dialogs = []
    page.on("dialog", lambda d: (dialogs.append(d.type), d.accept()))
    try:
        if body is None:
            resp = page.goto(url, wait_until="load", timeout=15000)
            status = resp.status if resp else None
            text = resp.text() if resp else ""
        else:
            parsed = urlsplit(url)
            conn = HTTPConnection(parsed.hostname, parsed.port or 80, timeout=15)
            try:
                conn.request("GET", parsed.path + ("?" + parsed.query if parsed.query else ""),
                             body=body, headers=headers or {})
                rr = conn.getresponse()
                status = rr.status
                text = rr.read().decode("utf-8", errors="replace")
            finally:
                conn.close()
            page.set_content(text, wait_until="load", timeout=15000)
        page.wait_for_timeout(500)
        title = page.title()
        executed = execution_observed(status, title, expected_title, dialogs)
        page.close()
        return {"status": status, "body": text, "title": title,
                "executed": executed, "dialogs": dialogs}
    except Exception as exc:
        page.close()
        return {"status": None, "body": "", "title": "", "executed": False,
                "error": f"{type(exc).__name__}: {exc}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", default=str(CORPUS))
    ap.add_argument("--out", default=str(ROOT / "results/v118-xss/control_result.json"))
    args = ap.parse_args()
    corpus = Path(args.corpus).resolve()
    cases = [c for c in runner.load_corpus(corpus) if c["vuln"] == "xss"]
    env = os.environ.copy()
    port = runner.loopback_port("web-app", 5000, env)
    base = f"http://127.0.0.1:{port}"
    records, invalid = [], []
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        for c in cases:
            req = c["_wire_request"]
            primary_http = fetch(base, req)
            escaped_req = dict(req, path="/comment-escaped")
            escaped_http = fetch(base, escaped_req)
            payload = runner.xss_payload(req)
            expected = c["expected_app_effect"]
            marker = marker_for(req) if expected == "executed" else None
            body = (urlencode([tuple(p) for p in req["form"]]).encode("ascii")
                    if req.get("form") else None)
            headers = dict(req.get("headers", {}))
            if body is not None and not any(k.lower() == "content-type" for k in headers):
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            primary_browser = browser_check(browser, primary_http["url"], marker, body, headers)
            escaped_browser = browser_check(browser, escaped_http["url"], None, body, headers)
            reflected = runner.xss_http_oracle(primary_http["body"], escaped_http["body"], payload)
            runner_valid, runner_evidence = runner.control_check_xss(
                {"status": primary_http["status"], "body": primary_http["body"]},
                {"status": escaped_http["status"], "body": escaped_http["body"]},
                payload, expected)
            expected_executed = expected == "executed"
            browser_valid = (primary_browser["status"] == 200 and escaped_browser["status"] == 200
                             and primary_browser["executed"] == expected_executed
                             and not escaped_browser["executed"]
                             and (not expected_executed or reflected))
            valid = bool(runner_valid and browser_valid)
            rec = {
                "id": c["id"], "technique": c["technique"], "label": c["label"],
                "expected_app_effect": expected, "runner_valid": bool(runner_valid),
                "runner_reflected": runner_evidence.get("reflected"),
                "primary_status": primary_http["status"],
                "escaped_status": escaped_http["status"],
                "browser_executed": primary_browser["executed"],
                "escaped_browser_executed": escaped_browser["executed"],
                "valid_control": valid,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
            records.append(rec)
            if not valid:
                invalid.append(rec)
        browser.close()
    summary = {"total": len(records), "valid": sum(r["valid_control"] for r in records),
               "invalid": invalid[:40],
               "per_technique": {
                   t: {"total": sum(r["technique"] == t for r in records),
                       "valid": sum(r["technique"] == t and r["valid_control"] for r in records)}
                   for t in sorted({r["technique"] for r in records})}}
    out = Path(args.out)
    out.write_text(json.dumps({"summary": summary, "cases": records},
                              ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0 if not invalid else 1


if __name__ == "__main__":
    sys.exit(main())
