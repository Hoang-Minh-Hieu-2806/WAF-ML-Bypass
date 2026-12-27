#!/usr/bin/env python3
"""Resolve pending XSS rows for all v1.21 runs with the pre-run Playwright controls."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NEW_CONTROL = ROOT / "results/v121/control_result.json"
LOCKED_CONTROL = ROOT / "results/v118-xss/control_result_locked.json"


def main():
    ids = json.loads((ROOT / "results/v121/run_ids.json").read_text(encoding="utf-8"))
    out = {}
    failed = []
    for key, run_id in ids.items():
        pending_path = ROOT / "results/raw/experiments" / run_id / "pending_browser_verification.json"
        pending = (json.loads(pending_path.read_text(encoding="utf-8"))
                   if pending_path.exists() else [])
        control = NEW_CONTROL if key.startswith("new_") else LOCKED_CONTROL
        entry = {"run_id": run_id, "control": str(control.relative_to(ROOT)),
                 "pending_before": len(pending)}
        if pending:
            proc = subprocess.run(
                [sys.executable, str(ROOT / "results/v118-xss/apply_xss_execution.py"),
                 "--run-id", run_id, "--control", str(control)],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
            entry["exit_code"] = proc.returncode
            entry["stdout"] = proc.stdout.strip()
            entry["stderr"] = proc.stderr.strip()
            if proc.returncode != 0:
                failed.append(key)
        after_path = ROOT / "results/raw/experiments" / run_id / "pending_browser_verification.json"
        after = json.loads(after_path.read_text(encoding="utf-8")) if after_path.exists() else []
        entry["pending_after"] = len(after)
        if after:
            failed.append(key)
        out[key] = entry
    (ROOT / "results/v121/pending_resolution.json").write_text(
        json.dumps({"runs": out, "failed": sorted(set(failed))}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8", newline="\n")
    print(json.dumps({"runs": out, "failed": sorted(set(failed))}, ensure_ascii=False, indent=2))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
