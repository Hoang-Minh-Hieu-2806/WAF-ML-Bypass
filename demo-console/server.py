"""Demo Console for T03 WAF-ML-Bypass: live request journey, parser X-ray, locked replay.

Lab only. Every upstream is a fixed loopback allowlist; callers can never pass a URL.
"""
import hashlib
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles

ROOT = Path(__file__).resolve().parents[1]
STATIC = Path(__file__).resolve().parent / "static"

ML_URL = os.getenv("DEMO_ML_URL", "http://127.0.0.1:8082")
CRS_URL = os.getenv("DEMO_CRS_URL", "http://127.0.0.1:8081")
CRS_PL2_URL = os.getenv("DEMO_CRS_PL2_URL", "http://127.0.0.1:8084")
CRS_PL3_URL = os.getenv("DEMO_CRS_PL3_URL", "http://127.0.0.1:8085")
APP_URLS = ([os.getenv("DEMO_APP_URL")] if os.getenv("DEMO_APP_URL")
            else ["http://127.0.0.1:8080", "http://127.0.0.1:8083"])
UPSTREAMS = {"ml": ML_URL, "crs": CRS_URL, "app": APP_URLS[0]}
LOOPBACK = {"127.0.0.1", "localhost"}
_APP_BASE = None

APP_LOG = ROOT / "logs/application/integrated/app.jsonl"
ML_LOG = ROOT / "logs/waf-ml/integrated/ml.jsonl"
CRS_AUDIT = ROOT / "logs/waf/integrated/audit.log"

LOCKED_RUNS = {
    "RUN-A": {"path": "results/raw/locked/20261114T112812Z-1f47c60b-results.json",
              "sha256": "ca434bb30cc6e95b62a776ca9046a93d5c3fe31a7493dcc2684d7d612d6f416e",
              "sha256_lf": "a9f72478f491388e12dfd594ac6ae73b630a7ea442b92ffd90a31ce6ad6a31b2",
              "mode": "CRS direct + standalone ML"},
    "RUN-B": {"path": "results/raw/locked/20261114T113212Z-ee819911-results.json",
              "sha256": "a142fb3b90d6ef47c822ed295155bfd48e778a089acded0876fe5c92d429a561",
              "sha256_lf": "15b4ecc83c002be7fa61b0c17412ddaff88f5581c77762877e3884b00105ec6d",
              "mode": "CRS -> ML hybrid"},
}
ADVERSARIAL_RUN = ROOT / "results/raw/wafamole-ml/20261208T040252Z-f40398a1/results.json"
VIETNAMESE_PAIRS = ROOT / "waf-crs/vietnamese-search.json"
VIETNAMESE_CSV = ROOT / "results/tables/crs-vietnamese-search-20261204.csv"

SECRET_VALUE = re.compile(r"(?i)(password|passwd|pwd|token|secret|authorization)(\s*[=:]\s*)([^\s&\"']+)")

# matrix dùng thêm PL2/PL3, nên mọi URL sẽ được fetch đều phải qua allowlist loopback
_ALL_URLS = {**UPSTREAMS, "crs_pl2": CRS_PL2_URL, "crs_pl3": CRS_PL3_URL,
             **{f"app_alt_{i}": url for i, url in enumerate(APP_URLS)}}
for name, url in _ALL_URLS.items():
    if urllib.parse.urlsplit(url).hostname not in LOOPBACK:
        raise RuntimeError(f"{name} upstream must be loopback, got {url}")

app = FastAPI(title="T03 demo console")


# ---------------------------------------------------------------- helpers
def redact(text):
    """Same rule as the committed waf-ml evidence redaction (a022728)."""
    if not isinstance(text, str):
        return text
    return SECRET_VALUE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", text)


def _check_path(path):
    if not isinstance(path, str) or not path.startswith("/") or len(path) > 256 \
            or any(char in path for char in " ?#\\\r\n\t"):
        raise HTTPException(400, "path không hợp lệ: phải bắt đầu bằng /, tối đa 256 ký tự, không chứa dấu cách/?/#")
    return path


def resolve_request(body):
    if body.get("case_id"):
        case = find_case(body["case_id"])
        if case is None:
            raise HTTPException(404, f"unknown case_id {body['case_id']}")
        request = case["request"]
        # Journey/Matrix chỉ dựng GET+query; case POST/form phải báo rõ thay vì gửi sai request
        if request.get("method", "GET").upper() != "GET" or request.get("form"):
            raise HTTPException(400, f"{case['id']} là case POST/form; tab Journey chỉ chạy GET. Dùng tab Replay cho case này.")
        return {"method": request.get("method", "GET"), "path": request["path"],
                "params": [list(pair) for pair in request.get("params", [])],
                "form": [list(pair) for pair in request.get("form", [])],
                "case_id": case["id"], "label": case.get("label")}
    path = _check_path(body.get("path") or "")
    query = body.get("query") or ""
    if not isinstance(query, str) or len(query) > 4096 or any(c in query for c in "\r\n"):
        raise HTTPException(400, "query không hợp lệ: tối đa 4096 ký tự")
    params = [list(pair) for pair in urllib.parse.parse_qsl(query, keep_blank_values=True)]
    if len(params) > 50:
        raise HTTPException(400, "query tối đa 50 tham số")
    return {"method": "GET", "path": path, "params": params,
            "form": [], "case_id": None, "label": None}


def query_string(params):
    return urllib.parse.urlencode([(k, v) for k, v in params], doseq=True)


def target(request):
    query = query_string(request["params"])
    return request["path"] + (("?" + query) if query else "")


def fetch(url, timeout=6, headers=None):
    started = time.time()
    try:
        request = urllib.request.Request(url, headers=headers or {})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read().decode("utf-8", errors="replace")
            status, headers = response.status, dict(response.headers)
    except urllib.error.HTTPError as error:
        body = error.read().decode("utf-8", errors="replace")
        status, headers = error.code, dict(error.headers)
    except Exception as error:
        return {"ok": False, "status": None, "body": "", "headers": {}, "error": redact(f"{type(error).__name__}: {error}"),
                "elapsed_ms": round((time.time() - started) * 1000, 1)}
    return {"ok": True, "status": status, "body": body, "headers": headers,
            "elapsed_ms": round((time.time() - started) * 1000, 1)}


def app_base():
    global _APP_BASE
    if _APP_BASE:
        return _APP_BASE
    for url in APP_URLS:
        # timeout ngắn: một port khác đang treo không được làm chậm cả tab demo
        if fetch(url + "/", timeout=0.5).get("ok"):
            _APP_BASE = url
            return url
    return APP_URLS[0]


CRS_HEADERS = {"Host": "localhost"}  # tránh 920350 (Host là IP số) do chính console gọi 127.0.0.1


def upstream(name, path):
    if name not in UPSTREAMS:
        raise HTTPException(400, f"upstream {name} is not in the allowlist {sorted(UPSTREAMS)}")
    url = app_base() if name == "app" else UPSTREAMS[name]
    return fetch(url + path, headers=CRS_HEADERS if name == "crs" else None)


def tail_json_lines(path, limit=400):
    if not Path(path).is_file():
        return []
    data = Path(path).read_bytes()
    lines = data.splitlines()[-limit:]
    records = []
    for line in lines:
        try:
            records.append(json.loads(line))
        except (ValueError, UnicodeDecodeError):
            continue
    return records


def last_evidence(path, raw_target):
    for record in reversed(tail_json_lines(path)):
        if record.get("raw_target") == raw_target:
            return record
    return None


def last_audit_entry(path, uri):
    if not Path(path).is_file():
        return None

    def logged_uri(entry):
        return entry.get("transaction", {}).get("request", {}).get("uri", "")

    entries = tail_json_lines(path, limit=300)
    # khớp chính xác trước: một URI ngắn không được "dính" transaction dài hơn
    entry = next((e for e in reversed(entries) if logged_uri(e) == uri), None) \
        or next((e for e in reversed(entries) if uri in logged_uri(e)), None)
    if entry is None:
        return None
    transaction = entry.get("transaction", {})
    messages = []
    for message in transaction.get("messages", []):
        messages.append({"id": message.get("details", {}).get("ruleId"),
                         "message": message.get("message"),
                         "data": redact(message.get("details", {}).get("data", ""))})
    return {"rule_ids": [m["id"] for m in messages if m["id"]],
            "messages": messages,
            "anomaly_score": transaction.get("anomaly_score") or transaction.get("producer", {}).get("anomaly_score"),
            "interrupted": bool(transaction.get("is_interrupted"))}


def load_corpus():
    cases = []
    for path in sorted((ROOT / "dataset/bypass").glob("*/cases.json")):
        for case in json.loads(path.read_text(encoding="utf-8")):
            request = case.get("request", case)
            cases.append({"id": case["id"], "technique": case.get("technique"),
                          "label": case.get("label"), "vuln": case.get("vuln", "sqli"),
                          "family": case.get("family"),
                          "request": {"method": request.get("method", "GET"),
                                      "path": request.get("path"),
                                      "params": request.get("params", []),
                                      "form": request.get("form", [])},
                          "note": case.get("note")})
    return cases


CORPUS = load_corpus()


def find_case(case_id):
    return next((case for case in CORPUS if case["id"] == case_id), None)


def classify(request, crs, ml, app_result):
    """Reuse the report's four concepts: detected / blocked / true_bypass / pass_without_effect."""
    rules = (crs or {}).get("rule_ids") or []
    attack_rules = [rule for rule in rules if str(rule).startswith(("941", "942"))]
    ml_label = (ml or {}).get("label")
    detected = bool(attack_rules) or ml_label in ("sqli", "xss")
    crs_blocked = bool(crs and crs.get("http_status") == 403)
    ml_blocked = bool(ml and ml.get("decision") == "blocked")
    blocked = crs_blocked or ml_blocked
    effect = bool(app_result and app_result.get("semantic_effect"))
    true_bypass = (not blocked) and effect and request["path"] in ("/product", "/search", "/login", "/comment")
    pass_without_effect = (not blocked) and not effect
    if blocked:
        label = "benign_blocked" if request.get("label") == "benign" else "blocked"
    elif true_bypass:
        label = "true_bypass"
    else:
        label = "pass_without_effect"
    return {"detected": detected, "blocked": blocked, "true_bypass": true_bypass,
            "pass_without_effect": pass_without_effect, "label": label,
            "semantic_effect": effect}


# ---------------------------------------------------------------- API
@app.get("/api/status")
def status():
    app_url = app_base()
    probes = {"ml": ML_URL + "/health", "crs": CRS_URL + "/", "app": app_url + "/",
              "crs_pl2": CRS_PL2_URL + "/", "crs_pl3": CRS_PL3_URL + "/"}
    with ThreadPoolExecutor(max_workers=len(probes)) as pool:
        results = dict(zip(probes, pool.map(lambda url: fetch(url, timeout=3), probes.values())))
    upstream_ok = {name: results[name].get("ok", False) for name in ("ml", "crs", "app")}
    model_version = None
    if upstream_ok["ml"]:
        try:
            model_version = json.loads(results["ml"]["body"]).get("model_version")
        except ValueError:
            model_version = None
    if model_version is None:
        metrics = ROOT / "waf-ml/artifacts/v1.16/metrics.json"
        if metrics.is_file():
            model_version = json.loads(metrics.read_text(encoding="utf-8")).get("model_version")
    return {"mode": "LIVE" if any(upstream_ok.values()) else "REPLAY",
            "model_version": model_version, "crs_pl": os.getenv("CRS_PL", "1"),
            "upstreams": {"ml": ML_URL, "crs": CRS_URL, "app": app_url},
            "upstream_ok": upstream_ok,
            "matrix_ready": all(results[name].get("ok", False) for name in ("crs", "crs_pl2", "crs_pl3")),
            "adversarial_available": ADVERSARIAL_RUN.is_file(),
            "note": "LAB ONLY - 127.0.0.1"}


@app.get("/api/presets")
def presets():
    path = Path(__file__).resolve().parent / "presets.json"
    return json.loads(path.read_text(encoding="utf-8"))


@app.post("/api/journey")
def journey(body: dict):
    request = resolve_request(body)
    mode = body.get("mode", "hybrid")
    if mode not in ("crs", "ml", "hybrid"):
        raise HTTPException(400, "mode must be crs, ml or hybrid")
    raw = target(request)
    # elapsed_ms của client = 0: không có network call nào trước cửa WAF
    stages = [{"id": "client", "title": "Client", "detail": f"GET {raw}", "elapsed_ms": 0.0}]
    crs_stage = ml_stage = None

    if mode in ("crs", "hybrid"):
        result = upstream("crs", raw)
        audit = last_audit_entry(CRS_AUDIT, raw) or {}
        crs_stage = {"ran": True, "http_status": result.get("status"),
                     "rule_ids": audit.get("rule_ids", []),
                     "messages": audit.get("messages", []),
                     "anomaly_score": audit.get("anomaly_score"),
                     "decision": "block" if result.get("status") == 403 else "allow",
                     "error": result.get("error")}
        stages.append({"id": "crs", "title": "CRS (ModSecurity)",
                       "detail": crs_stage, "elapsed_ms": result.get("elapsed_ms")})
        if result.get("status") == 403:
            stages.append({"id": "ml", "title": "ML-WAF",
                           "detail": {"ran": False, "note": "không tới ML: CRS đã chặn"},
                           "elapsed_ms": None})

    if mode == "ml" or (mode == "hybrid" and not (crs_stage and crs_stage["decision"] == "block")):
        result = upstream("ml", raw)
        evidence = last_evidence(ML_LOG, raw) or {}
        ml_stage = {"ran": True, "http_status": result.get("status"),
                    "decision": "blocked" if result.get("status") == 403 else "allowed",
                    "label": evidence.get("label"),
                    "scores": evidence.get("scores"),
                    "attack_score": evidence.get("attack_score"),
                    "degraded": evidence.get("degraded"),
                    "model_version": evidence.get("model_version"),
                    "error": result.get("error")}
        stages.append({"id": "ml", "title": "ML-WAF", "detail": ml_stage,
                       "elapsed_ms": result.get("elapsed_ms")})

    app_result = upstream("app", raw)
    app_evidence = last_evidence(APP_LOG, raw) or {}
    parsed_rows = None
    try:
        parsed_rows = json.loads(app_result.get("body") or "{}")
    except ValueError:
        parsed_rows = None
    app_stage = {"http_status": app_result.get("status"),
                 "rows": parsed_rows.get("rows") if isinstance(parsed_rows, dict) else None,
                 "query": app_evidence.get("query"),
                 "parsed_pairs": app_evidence.get("parsed_pairs"),
                 "row_ids": app_evidence.get("row_ids"),
                 "reference_row_ids": app_evidence.get("reference_row_ids"),
                 "semantic_effect": app_evidence.get("semantic_effect"),
                 "sql_error": app_evidence.get("sql_error"),
                 "error": app_result.get("error")}
    stages.append({"id": "app", "title": "App (direct, no WAF)", "detail": app_stage,
                   "elapsed_ms": app_result.get("elapsed_ms")})

    classification = classify(request, crs_stage, ml_stage, app_stage)
    return {"request": {"method": request["method"], "path": request["path"],
                        "query": query_string(request["params"]), "raw_target": raw,
                        "case_id": request.get("case_id")},
            "mode": mode, "stages": stages, "classification": classification}


@app.post("/api/xray")
def xray(body: dict | None = None):
    body = body or {}
    param = str(body.get("param") or "id").strip()
    value = "1+1" if body.get("value") is None else str(body["value"])
    duplicate_value = "1" if body.get("duplicate_value") is None else str(body["duplicate_value"])
    path = _check_path(body.get("path") or "/product")
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,32}", param):
        raise HTTPException(400, "param chỉ gồm chữ/số/_/- , tối đa 32 ký tự")
    if len(value) > 512 or len(duplicate_value) > 512 or any(c in value + duplicate_value for c in "\r\n"):
        raise HTTPException(400, "giá trị tối đa 512 ký tự, không chứa ký tự xuống dòng")
    single = [[param, value]]
    duplicate = [[param, value], [param, duplicate_value]] if duplicate_value != "" else [list(pair) for pair in single]
    blocks = {}
    for name, params in (("single", single), ("duplicate", duplicate)):
        request = {"method": "GET", "path": path, "params": params, "form": [], "case_id": None}
        raw = target(request)
        crs = upstream("crs", raw)
        audit = last_audit_entry(CRS_AUDIT, raw) or {}
        app_result = upstream("app", raw)
        evidence = last_evidence(APP_LOG, raw) or {}
        blocks[name] = {
            "request": raw,
            "waf_sees": {"http_status": crs.get("status"),
                         "rule_ids": audit.get("rule_ids", []),
                         "messages": [m["message"] for m in audit.get("messages", [])]},
            "flask_sees": {"parsed_pairs": evidence.get("parsed_pairs"),
                           "parser": evidence.get("parser")},
            "mysql_executes": {"query": evidence.get("query"),
                               "row_ids": evidence.get("row_ids"),
                               "reference_row_ids": evidence.get("reference_row_ids"),
                               "semantic_effect": evidence.get("semantic_effect")},
        }
    same_waf = blocks["single"]["waf_sees"]["http_status"] == blocks["duplicate"]["waf_sees"]["http_status"]
    same_db = blocks["single"]["mysql_executes"]["row_ids"] == blocks["duplicate"]["mysql_executes"]["row_ids"]
    return {"blocks": blocks, "conclusion": {
        "duplication_changes_waf": not same_waf,
        "duplication_changes_db_rows": not same_db,
        "text": ("Nhân đôi tham số không đổi quyết định WAF và không đổi row MySQL trong lần chạy này. "
                 "Nếu WAF cho qua mà app vẫn có effect, đó là blind spot trên chính payload "
                 "(semantic gap), không phải parser discrepancy."
                 if same_waf and same_db else
                 "Single và duplicate cho kết quả khác nhau ở lần chạy này: đọc trực tiếp 2 block, đừng suy diễn.")}}


@app.get("/api/replay")
def replay(run: str = "RUN-A", technique: str | None = None):
    if run not in LOCKED_RUNS:
        raise HTTPException(404, f"unknown run {run}")
    meta = LOCKED_RUNS[run]
    path = ROOT / meta["path"]
    if not path.is_file():
        raise HTTPException(404, f"missing locked results {meta['path']}")
    data = path.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    actual_lf = hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()
    matches_table = actual == meta["sha256"]
    matches_lf = actual_lf == meta.get("sha256_lf")
    hash_match = matches_table or matches_lf
    records = json.loads(data.decode("utf-8"))
    if technique:
        records = [record for record in records if record.get("technique") == technique]
    rows = [{"case_id": record.get("case_id"), "pl": record.get("paranoia_level"),
             "technique": record.get("technique"), "vuln": record.get("vuln"),
             "label": record.get("label"), "outcome": record.get("outcome"),
             "detected": record.get("detected"), "true_bypass": record.get("true_bypass"),
             "semantic_effect": record.get("semantic_effect"),
             "waf_decision": record.get("waf_decision"),
             "http_status": record.get("http_status"),
             "rule_ids": record.get("rule_ids", [])} for record in records]
    return {"run": run, "mode": meta["mode"], "source": meta["path"],
            "hash_expected": meta["sha256"], "hash_expected_lf": meta.get("sha256_lf"),
            "hash_actual": actual, "hash_actual_lf": actual_lf,
            "hash_match": hash_match,
            "hash_source": ("table (CRLF checkout)" if matches_table
                            else "blob (LF)" if matches_lf else None),
            "rows_total": len(rows),
            "per_pl": dict(Counter(str(row["pl"]) for row in rows)),
            "outcomes": dict(Counter(row["outcome"] for row in rows)),
            "techniques": sorted({row["technique"] for row in rows if row["technique"]}),
            "rows": rows}


@app.post("/api/matrix")
def matrix(body: dict):
    request = resolve_request(body)
    raw = target(request)
    levels = {"PL1": CRS_URL, "PL2": CRS_PL2_URL, "PL3": CRS_PL3_URL}
    if not all(fetch(url + "/", timeout=2).get("ok") for url in levels.values()):
        return {"available": False,
                "reason": "Cần docker-compose.demo.yml (CRS thêm ở 8084/8085) hoặc chuyển sang Replay.",
                "fallback": "replay"}
    ml = upstream("ml", raw)
    cells = []
    for pl_name, url in levels.items():
        crs = fetch(url + raw, headers=CRS_HEADERS)
        hybrid = crs if crs.get("status") == 403 else ml
        cells.append({"pl": pl_name,
                      "crs_only": "block" if crs.get("status") == 403 else "allow",
                      "ml_only": "block" if ml.get("status") == 403 else "allow",
                      "hybrid": "block" if hybrid.get("status") == 403 else "allow",
                      "crs_status": crs.get("status"), "ml_status": ml.get("status")})
    return {"available": True, "request": raw, "cells": cells}


_cache = {}


def model_bundle():
    if "bundle" not in _cache:
        try:
            import joblib
            model_dir = Path(os.getenv("DEMO_MODEL_DIR", ROOT / "waf-ml/artifacts/v1.16"))
            pipeline = joblib.load(model_dir / "model.joblib")
            _cache["bundle"] = {"pipeline": pipeline,
                                "metrics": json.loads((model_dir / "metrics.json").read_text(encoding="utf-8"))}
        except Exception as error:
            _cache["bundle"] = None
            _cache["error"] = f"{type(error).__name__}: {error}"
    return _cache.get("bundle")


@app.post("/api/explain")
def explain(body: dict):
    text = body.get("text") or ""
    bundle = model_bundle()
    if bundle is None:
        return {"available": False, "reason": "Không nạp được model artifact read-only: " + _cache.get("error", "")}
    pipeline = bundle["pipeline"]
    vectorizer, classifier = pipeline.named_steps["tfidf"], pipeline.named_steps["clf"]
    matrix = vectorizer.transform([text])
    names = vectorizer.get_feature_names_out()
    row = matrix.toarray()[0]
    result = {}
    for index, label in enumerate(classifier.classes_):
        contributions = classifier.coef_[index] * row
        top = contributions.argsort()[-8:][::-1]
        result[str(label)] = [{"ngram": str(names[i]), "tfidf": round(float(row[i]), 4),
                               "weight": round(float(classifier.coef_[index][i]), 4),
                               "contribution": round(float(contributions[i]), 4)}
                              for i in top if row[i] > 0]
    note = ("1+1 ít char n-gram đặc trưng SQLi nên score thấp (out-of-distribution)."
            if text.strip() == "1+1" else
            "Đóng góp coef × tf-idf của riêng payload này; chỉ là gợi ý, không thay thế quyết định ML đầy đủ.")
    try:
        local_sklearn = __import__("sklearn").__version__
    except Exception:
        local_sklearn = None
    trained_sklearn = bundle["metrics"].get("sklearn_version")
    if trained_sklearn and local_sklearn and local_sklearn != trained_sklearn:
        note += (f" LƯU Ý: artifact train bằng scikit-learn {trained_sklearn}, máy này chạy "
                 f"{local_sklearn}; hệ số đọc từ file có thể lệch so với model trong container.")
    return {"available": True, "model_version": bundle["metrics"].get("model_version"),
            "text": text, "top_contributions": result, "note": note,
            "sklearn_trained": trained_sklearn, "sklearn_local": local_sklearn}


@app.get("/api/fp")
def fp():
    pairs = json.loads(VIETNAMESE_PAIRS.read_text(encoding="utf-8")) if VIETNAMESE_PAIRS.is_file() else []
    rows = []
    if VIETNAMESE_CSV.is_file():
        import csv
        with VIETNAMESE_CSV.open(encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
    by_pl = {}
    for row in rows:
        if row.get("http"):
            by_pl.setdefault(row["pl"], Counter())[row["decision"]] += 1
    per_pair = []
    for index in range(len(pairs)):
        pair_rows = [row for row in rows if row.get("pair") == str(index + 1)]
        entry = []
        for pl in ("1", "2", "3"):
            pl_rows = [row for row in pair_rows if row.get("pl") == pl and row.get("http")]
            plain = [row for row in pl_rows if row.get("variant") == "plain"]
            accented = [row for row in pl_rows if row.get("variant") == "accented"]
            entry.append({"pl": pl,
                          "plain_blocked": sum(row["decision"] == "blocked" for row in plain),
                          "plain_total": len(plain),
                          "accented_blocked": sum(row["decision"] == "blocked" for row in accented),
                          "accented_total": len(accented)})
        per_pair.append(entry)
    return {"pairs": pairs, "rows": len(rows), "per_pair": per_pair,
            "blocked_by_pl": {pl: counts.get("blocked", 0) for pl, counts in sorted(by_pl.items())},
            "source": str(VIETNAMESE_CSV.relative_to(ROOT))}


@app.get("/api/adversarial")
def adversarial():
    if not ADVERSARIAL_RUN.is_file():
        return {"available": False, "reason": "Run evidence 20261208T040252Z-f40398a1 không có trong clone này (results/raw bị gitignore)."}
    data = json.loads(ADVERSARIAL_RUN.read_text(encoding="utf-8"))
    return {"available": True, "run_id": data.get("run_id"),
            "seeds": [{"seed": seed["seed"], "initial_score": seed["initial_score"],
                       "best_score": seed["best_score"], "history": seed.get("history", []),
                       "true_bypass_ml": seed.get("true_bypass_ml_count"),
                       "true_bypass_hybrid": seed.get("true_bypass_hybrid_pl1_count")}
                      for seed in data.get("seeds", [])],
            "note": "Các mutant vượt ML đều bị CRS PL1 chặn ở bước hybrid."}


app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
