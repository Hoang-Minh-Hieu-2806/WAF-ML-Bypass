"""Measure paired benign Vietnamese searches on an isolated copy of the SQLite CRS lab."""
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import time
import unicodedata
import uuid
from datetime import datetime, timezone

from run_baseline import COMPOSE, ROOT, audit_id, command, lines_since, send


CORPUS = Path(__file__).with_name("vietnamese-search.json")


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def load_pairs():
    pairs = json.loads(CORPUS.read_text(encoding="utf-8"))
    if len(pairs) != 10 or len({term for pair in pairs for term in pair}) != 20:
        raise ValueError("Expected ten distinct pairs")
    for plain, accented in pairs:
        decomposed = unicodedata.normalize("NFD", accented.replace("đ", "d"))
        stripped = "".join(c for c in decomposed if not unicodedata.combining(c))
        if (stripped != plain or not re.fullmatch("[a-z]+(?: [a-z]+)*", plain)
                or accented != unicodedata.normalize("NFC", accented)):
            raise ValueError(f"Invalid search pair: {plain!r}, {accented!r}")
    return pairs


def get_ports():
    with socket.socket() as backend, socket.socket() as waf:
        backend.bind(("127.0.0.1", 0))
        waf.bind(("127.0.0.1", 0))
        return backend.getsockname()[1], waf.getsockname()[1]


def backend_ok(record, case_id, term):
    return (record.get("case_id") == case_id and record.get("parsed_pairs") == [["q", term]]
            and record.get("semantic_effect") is False and record.get("sql_error") is None
            and isinstance(record.get("rows"), list))


def search(port, term, case_id):
    return send(port, {"method": "GET", "path": "/search", "params": [["q", term]]}, case_id)


def lookup(path, key, case_id, offset):
    deadline = time.monotonic() + 5
    while True:
        for record in lines_since(path, offset):
            if key(record) == case_id:
                return record
        if time.monotonic() >= deadline:
            return None
        time.sleep(0.1)


def check_level(compose, env, level, out):
    config = command(compose + ["exec", "-T", "waf-crs", "cat",
                                "/etc/modsecurity.d/owasp-crs/crs-setup.conf"], env)
    settings = {"blocking_paranoia_level": level, "detection_paranoia_level": level,
                "inbound_anomaly_score_threshold": 5}
    for name, value in settings.items():
        matches = re.findall(r"^\s*setvar:tx\." + name + r"=(\d+)\b", config, re.M)
        if matches != [str(value)]:
            raise RuntimeError(f"Effective {name}: expected {value}, found {matches}")
    (out / f"pl{level}-crs-setup.conf").write_text(config, encoding="utf-8")


def read_decision(response, transaction, app, case_id, term):
    messages = transaction.get("messages") or []
    rules, variables = [], []
    score = None
    for message in messages:
        details = message["details"]
        rule = str(details["ruleId"])
        rules.append(rule)
        variable = re.search(r"against variable `([^']+)'", details.get("match", ""))
        if variable:
            variables.append(f"{rule}={variable[1]}")
        if rule == "949110":
            total = re.search(r"Total Score:\s*(\d+)", message.get("message", ""))
            if total:
                score = int(total[1])
    status = response["status"]
    decision = "unverified"
    if transaction and int(transaction["response"]["http_code"]) == status:
        if status == 403 and "949110" in rules and app is None:
            decision = "blocked"
        elif status == 200 and app and backend_ok(app, case_id, term):
            decision = "allowed"
    return decision, "|".join(rules), "|".join(variables), score


def measure():
    pairs = load_pairs()
    run = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    out = ROOT / "results/raw/crs-vietnamese" / run
    audit_dir, app_dir = out / "waf", out / "backend"
    audit_dir.mkdir(parents=True)
    app_dir.mkdir()
    audit_log, app_log = audit_dir / "audit.log", app_dir / "app.jsonl"
    app_port, waf_port = get_ports()
    env = dict(os.environ, CRS_BACKEND_PORT=str(app_port), CRS_PORT=str(waf_port), CRS_PL="1")
    base = json.loads(command(COMPOSE + ["config", "--format", "json"], env))
    crs_image = base["services"]["crs-audit-init"]["image"]
    def mount(directory, target):
        return {"type": "bind", "source": str(directory), "target": target}
    override = out / "compose.override.json"
    save(override, {"services": {
        "crs-audit-init": {"volumes": [mount(audit_dir, "/evidence")]},
        "waf-crs": {"image": crs_image, "volumes": [mount(audit_dir, "/var/log/crs-lab")]},
        "crs-test-backend": {"volumes": [mount(app_dir, "/evidence")]},
    }})
    compose = COMPOSE + ["-f", str(override), "-p", "crs-vn-" + run.lower()]
    meta = {"run": run, "status": "running", "crs_image": crs_image,
            "corpus_sha256": hashlib.sha256(CORPUS.read_bytes()).hexdigest(),
            "compose_version": command(["docker", "compose", "version"]).strip(),
            "backend_port": app_port, "waf_port": waf_port, "levels_verified": []}
    save(out / "metadata.json", meta)
    print(f"Evidence: {out}", flush=True)
    try:
        # Build the SQLite fixture from this checkout under the run's own project name.
        command(compose + ["up", "-d", "--build", "--wait", "crs-test-backend"], env)
        controls = []
        for index, pair in enumerate(pairs, 1):
            for variant, term in zip(("plain", "accented"), pair):
                case_id = f"{run}-direct-{index}-{variant}"
                response = search(app_port, term, case_id)
                record = lookup(app_log, lambda r: r.get("case_id"), case_id, 0)
                ok = (response["status"] == 200 and record is not None
                      and backend_ok(record, case_id, term)
                      and backend_ok(json.loads(response["body"]), case_id, term))
                controls.append({"case_id": case_id, "term": term, "status": response["status"],
                                 "received": (record or {}).get("parsed_pairs"), "valid": ok})
        save(out / "controls.json", controls)
        if not all(c["valid"] for c in controls):
            raise RuntimeError("Invalid backend controls; see controls.json")
        print("Milestone 2: 20/20 backend controls verified", flush=True)
        rows = []
        for level in (1, 2, 3):
            env["CRS_PL"] = str(level)
            command(compose + ["up", "-d", "--no-build", "--wait", "--wait-timeout", "120"], env)
            check_level(compose, env, level, out)
            meta["levels_verified"].append(level)
            for index, pair in enumerate(pairs, 1):
                for variant, term in zip(("plain", "accented"), pair):
                    case_id = f"{run}-pl{level}-{index}-{variant}"
                    audit_offset, app_offset = audit_log.stat().st_size, app_log.stat().st_size
                    response = search(waf_port, term, case_id)
                    audit = lookup(audit_log, audit_id, case_id, audit_offset) or {}
                    transaction = audit.get("transaction", {})
                    app = next((r for r in lines_since(app_log, app_offset)
                                if r.get("case_id") == case_id), None)
                    decision, rules, variables, score = read_decision(response, transaction, app, case_id, term)
                    rows.append(dict(pl=level, pair=index, variant=variant, q=term, case_id=case_id,
                                     http=response["status"], decision=decision, rule_ids=rules,
                                     matched_variables=variables, anomaly_score=score, reached_app=app is not None))
                    if transaction:
                        meta["producer"] = transaction["producer"]
            save(out / "rows.json", rows)
            print(f"PL{level}: 20 observations saved", flush=True)
        with (out / "rows.csv").open("w", newline="", encoding="utf-8-sig") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
            writer.writeheader()
            writer.writerows(rows)
        if any(r["decision"] == "unverified" for r in rows):
            raise RuntimeError("Incomplete evidence; see rows.csv")
        summary = []
        for level in (1, 2, 3):
            subset = [r for r in rows if r["pl"] == level]
            blocked = {v: {r["pair"] for r in subset if r["variant"] == v and r["decision"] == "blocked"}
                       for v in ("plain", "accented")}
            summary.append(dict(pl=level, pairs=len(pairs), plain_blocked=sorted(blocked["plain"]),
                                accented_blocked=sorted(blocked["accented"]),
                                changed_pairs=sorted(blocked["plain"] ^ blocked["accented"])))
        save(out / "summary.json", summary)
        meta["status"] = "complete"
    except BaseException:
        meta["status"] = "incomplete"
        raise
    finally:
        save(out / "metadata.json", meta)
        command(compose + ["down", "--rmi", "local"], env)


if __name__ == "__main__":
    measure()
