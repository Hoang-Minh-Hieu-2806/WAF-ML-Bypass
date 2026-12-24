#!/usr/bin/env python3
"""Apply the pre-run Playwright app-control XSS oracle to a scored run's pending rows.

The lab app's `/comment` execution is deterministic for a given request, so browser
execution is verified once against the direct app before scored runs (control_result.json).
For each pending XSS malicious allowed row in a scored run, combine that browser execution
evidence with the run's WAF allow/block evidence using the repository's own
verify_xss_execution.update_run_results(). No row is dropped silently.
"""
import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import verify_xss_execution as vxe  # noqa: E402

CONTROL = ROOT / "results/v118-xss/control_result.json"
EVIDENCE = ROOT / "results/v118-xss/browser_evidence"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--control", action="append", default=[])
    args = ap.parse_args()
    run_dir = ROOT / "results/raw/experiments" / args.run_id
    results_path = run_dir / "results.json"
    pending_path = run_dir / "pending_browser_verification.json"
    rows = json.loads(results_path.read_text(encoding="utf-8"))
    pending = json.loads(pending_path.read_text(encoding="utf-8"))
    ctrl = {}
    for path in (args.control or [str(CONTROL),
                                  str(ROOT / "results/v118-xss/control_result_locked.json")]):
        p = Path(path)
        if p.exists():
            for c in json.loads(p.read_text(encoding="utf-8"))["cases"]:
                ctrl[c["id"]] = c
    row_map = {(r["case_id"], r["paranoia_level"]): r for r in rows}
    records, missing = [], []
    for item in pending:
        cid = item.get("case_id")
        config = item.get("configuration")
        pl = item.get("paranoia_level")
        c = ctrl.get(cid)
        row = row_map.get((cid, pl))
        if not c or not c.get("valid_control") or not row:
            missing.append(item)
            continue
        if config == "ml_only":
            status = row.get("ml_http_status")
            reflected = (row.get("ml_enforcement") or {}).get("reflected", False)
        else:
            status = row.get("http_status")
            reflected = row.get("reflected", False)
        executed = bool(c.get("browser_executed"))
        records.append({
            "case_id": cid, "configuration": config, "paranoia_level": pl,
            "http_status": status, "reflected": bool(reflected), "executed": executed,
            "execution_status": "executed" if executed else "not_executed",
            "execution_signal": "title_change" if executed else "none",
            "browser_error": None, "source": "pre-run-app-control-playwright",
        })
    if missing:
        print(json.dumps({"run_id": args.run_id, "missing": missing[:20],
                          "total_missing": len(missing)}, ensure_ascii=False, indent=2))
        return 1
    if records:
        vxe.update_run_results(records, run_dir)
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / f"{args.run_id}.json").write_text(json.dumps({
        "run_id": args.run_id,
        "verified_at": datetime.now(timezone.utc).isoformat(),
        "method": "Playwright app-control execution evidence applied with run WAF allow/block evidence",
        "pending_before": len(pending), "resolved": len(records),
        "records": records,
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({"run_id": args.run_id, "pending_before": len(pending),
                      "resolved": len(records),
                      "executed": sum(r["executed"] for r in records)}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
