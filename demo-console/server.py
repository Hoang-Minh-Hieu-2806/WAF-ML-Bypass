"""Demo Console for T03 WAF-ML-Bypass: live request journey, parser X-ray, locked replay.

Lab only. Every upstream is a fixed loopback allowlist; callers can never pass a URL.
"""
import hashlib
import json
import os
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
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
    "V1.16 RUN-A": {"path": "evidence/v1.16-37case-20261220/run-a/results.json",
                    "sha256": "60ca08a7299f55acfd74da893d3e6cf9a58e4c0febab8da08a20f12a1f856bc5",
                    "sha256_lf": "60ca08a7299f55acfd74da893d3e6cf9a58e4c0febab8da08a20f12a1f856bc5",
                    "mode": "v1.16 CRS direct + standalone ML probe"},
    "V1.16 RUN-B": {"path": "evidence/v1.16-37case-20261220/run-b/results.json",
                    "sha256": "eaaae9fef2a877c97ce372426a3491251591f043badfd5976e8058a17aec0dde",
                    "sha256_lf": "eaaae9fef2a877c97ce372426a3491251591f043badfd5976e8058a17aec0dde",
                    "mode": "v1.16 CRS -> ML hybrid"},
    "V1.19B BASE-B": {"path": "evidence/v1.19b-320case-20261225/base-hybrid/results.json",
                      "sha256": "fe85a0541a2bff362053259fd125b548dbc9d8aa465a1d7ba9ad8dcbf254cf5d",
                      "sha256_lf": "ac500a39e67bca944f78ac5a6e5ede75d17a4ffa4ae9c62fce9cd2190018165a",
                      "mode": "v1.16 baseline CRS -> ML hybrid (320 mixed SQLi+XSS cases)"},
    "V1.19B CAND-A": {"path": "evidence/v1.19b-320case-20261225/cand-direct/results.json",
                      "sha256": "78d1e99bf6939479de1c2c528261e7a9a2f6dec67ac564ed5da89b74db229247",
                      "sha256_lf": "890e0d7c311f8f3a6fdf25b7e7a09260038d9ed7897d918375fcacbae1300f91",
                      "mode": "v1.19 CRS direct + standalone ML probe (320 mixed SQLi+XSS cases)"},
    "V1.19B CAND-B": {"path": "evidence/v1.19b-320case-20261225/cand-hybrid/results.json",
                      "sha256": "7a1208a295ec25542c07192bb5d5765364eb610b3ff1511037407c51c09a791d",
                      "sha256_lf": "3aa126a55f7e42026f77d4664479be708c06c097e6dd2075637f20e73d962d10",
                      "mode": "v1.19 CRS -> ML hybrid (320 mixed SQLi+XSS cases)"},
}
ADVERSARIAL_RUN = ROOT / "results/raw/wafamole-ml/20261208T040252Z-f40398a1/results.json"
VIETNAMESE_PAIRS = ROOT / "waf-crs/vietnamese-search.json"
VIETNAMESE_CSV = ROOT / "results/tables/crs-vietnamese-search-20261204.csv"

# One source of truth for the four endpoints that the report treats as effect-capable.
LAB_PATHS = {
    "/product": {"vuln": "sqli", "note": "numeric predicate interpolation"},
    "/search": {"vuln": "sqli", "note": "LIKE predicate interpolation"},
    "/login": {"vuln": "sqli", "note": "authentication predicate interpolation"},
    "/comment": {"vuln": "xss", "note": "raw HTML sink"},
}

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


REQUEST_ID_HEADER = "X-Lab-Request-Id"
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_BODY_BYTES = 64 * 1024
MAX_EXPLAIN_CHARS = 4096
MAX_REDACT_CHARS = 65536
DEFAULT_MODEL_DIR = ROOT / "waf-ml/artifacts/v1.19"
MODEL_SHA256 = os.getenv("DEMO_MODEL_SHA256", "04c8b7500500cdf37b42946ad5c0b02e7f47b12428c8bcfe291ba694a23c1838")
REDACTED = "[REDACTED]"

# Header/JSON/query keys that must never reach the browser or a log line.
SENSITIVE_KEY = re.compile(
    r"(?i)(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|authorization|cookie|set-cookie|session(?:id)?|auth)"
)
HEADER_LINE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*)(.*)$"
)
PAIR_VALUE = re.compile(r"(?P<prefix>^|[?&;])(?P<key>[^=&#;\s]+)=(?P<value>[^&#;]*)")
KEY_VALUE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|authorization|cookie|set-cookie|session(?:id)?|auth)\b"
    r"(\s*[:=]\s*)([^\s&\"'<>]+)"
)
BARE_PASSWORD = re.compile(r"(?i)\b(password|passwd|pwd)\b(\s+)([^\s&\"'<>]+)")
JSON_PAIR = re.compile(r'("(?P<key>(?:[^"\\]|\\.)*)"\s*:\s*)("(?:[^"\\]|\\.)*"|[^,}\s]+)')

# matrix dùng thêm PL2/PL3, nên mọi URL sẽ được fetch đều phải qua allowlist loopback
_ALL_URLS = {**UPSTREAMS, "crs_pl2": CRS_PL2_URL, "crs_pl3": CRS_PL3_URL,
             **{f"app_alt_{i}": url for i, url in enumerate(APP_URLS)}}
for name, url in _ALL_URLS.items():
    if urllib.parse.urlsplit(url).hostname not in LOOPBACK:
        raise RuntimeError(f"{name} upstream must be loopback, got {url}")


class LoopbackRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow redirects only while they stay on loopback (F-16)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urllib.parse.urlsplit(newurl).hostname not in LOOPBACK:
            raise urllib.error.URLError(f"redirect outside loopback: {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(LoopbackRedirectHandler())

app = FastAPI(title="T03 demo console")


# ---------------------------------------------------------------- redaction
def _sensitive_key(key):
    return bool(SENSITIVE_KEY.search(str(key)))


def _redact_json(text):
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return None

    def walk(node):
        if isinstance(node, dict):
            return {key: (REDACTED if _sensitive_key(key) else walk(value))
                    for key, value in node.items()}
        if isinstance(node, list):
            return [walk(value) for value in node]
        return node

    return json.dumps(walk(data), ensure_ascii=False, separators=(",", ":"))


def redact(text):
    """Redact headers, JSON, query/form pairs and key/value secrets (F-04)."""
    if not isinstance(text, str):
        return text
    if len(text) > MAX_REDACT_CHARS:
        text = text[:MAX_REDACT_CHARS] + "\n[TRUNCATED]"
    text = HEADER_LINE.sub(lambda match: match.group(1) + REDACTED, text)
    structured = _redact_json(text)
    if structured is not None:
        text = structured
    else:
        def json_repl(match):
            key = match.group("key")
            try:
                key = json.loads('"' + key + '"')
            except ValueError:
                pass
            return match.group(1) + '"' + REDACTED + '"' if _sensitive_key(key) else match.group(0)

        text = JSON_PAIR.sub(json_repl, text)

    def pair_repl(match):
        key = urllib.parse.unquote_plus(match.group("key"))
        if _sensitive_key(key):
            return match.group("prefix") + match.group("key") + "=" + REDACTED
        return match.group(0)

    text = PAIR_VALUE.sub(pair_repl, text)
    text = KEY_VALUE.sub(lambda match: match.group(1) + match.group(2) + REDACTED, text)
    text = BARE_PASSWORD.sub(lambda match: match.group(1) + match.group(2) + REDACTED, text)
    return text


def redact_value(value):
    """Redact strings and recurse into parsed pairs/lists before they reach JSON."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        redacted = []
        for item in value:
            if isinstance(item, (list, tuple)) and len(item) == 2 and _sensitive_key(item[0]):
                redacted.append([item[0], REDACTED])
            else:
                redacted.append(redact_value(item))
        return redacted
    if isinstance(value, dict):
        return {key: (REDACTED if _sensitive_key(key) else redact_value(item))
                for key, item in value.items()}
    return value


# ---------------------------------------------------------------- helpers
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


def _read_capped(stream):
    raw = stream.read(MAX_RESPONSE_BYTES + 1)
    return raw[:MAX_RESPONSE_BYTES], len(raw) > MAX_RESPONSE_BYTES


def fetch(url, timeout=6, headers=None):
    started = time.time()
    request = urllib.request.Request(url, headers=headers or {})
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            raw, truncated = _read_capped(response)
            status, response_headers = response.status, dict(response.headers)
    except urllib.error.HTTPError as error:
        raw, truncated = _read_capped(error)
        return {"ok": True, "status": error.code, "body": raw.decode("utf-8", errors="replace"),
                "headers": dict(error.headers or {}), "error": None, "truncated": truncated,
                "timeout": False, "elapsed_ms": round((time.time() - started) * 1000, 1)}
    except Exception as error:  # noqa: BLE001 - network boundary: map every failure to a state
        timed_out = isinstance(error, (TimeoutError, socket.timeout)) or \
            isinstance(getattr(error, "reason", None), (TimeoutError, socket.timeout))
        return {"ok": False, "status": None, "body": "", "headers": {},
                "error": redact(f"{type(error).__name__}: {error}"), "truncated": False,
                "timeout": timed_out, "elapsed_ms": round((time.time() - started) * 1000, 1)}
    body = raw.decode("utf-8", errors="replace")
    if truncated:
        return {"ok": False, "status": status, "body": body, "headers": response_headers,
                "error": f"response body exceeds {MAX_RESPONSE_BYTES} bytes", "truncated": True,
                "timeout": False, "elapsed_ms": round((time.time() - started) * 1000, 1)}
    return {"ok": True, "status": status, "body": body, "headers": response_headers,
            "error": None, "truncated": False, "timeout": False,
            "elapsed_ms": round((time.time() - started) * 1000, 1)}


def probe_ok(result):
    return bool(result.get("ok")) and isinstance(result.get("status"), int) \
        and 200 <= result["status"] < 300


def result_state(result):
    if not result:
        return "NOT_RUN"
    if result.get("timeout"):
        return "TIMEOUT"
    if not result.get("ok"):
        return "UPSTREAM_ERROR"
    status = result.get("status")
    if not isinstance(status, int):
        return "UPSTREAM_ERROR"
    if status == 403:
        return "BLOCK"
    if 200 <= status < 300:
        return "ALLOW"
    return "UPSTREAM_ERROR"


def app_state(result):
    if not result:
        return "NOT_RUN"
    if result.get("state") in ("OK", "TIMEOUT", "UPSTREAM_ERROR"):
        return result["state"]
    if result.get("timeout"):
        return "TIMEOUT"
    if not result.get("ok"):
        return "UPSTREAM_ERROR"
    return "OK" if result.get("status") == 200 else "UPSTREAM_ERROR"


def app_base():
    global _APP_BASE
    if _APP_BASE:
        return _APP_BASE
    for url in APP_URLS:
        # timeout ngắn: một port khác đang treo không được làm chậm cả tab demo
        if probe_ok(fetch(url + "/", timeout=0.5)):
            _APP_BASE = url
            return url
    return APP_URLS[0]


CRS_HEADERS = {"Host": "localhost", "Accept": "*/*"}  # 920350/920300 là artifact của probe, không phải payload


def upstream(name, path, headers=None):
    if name not in UPSTREAMS:
        raise HTTPException(400, f"upstream {name} is not in the allowlist {sorted(UPSTREAMS)}")
    url = app_base() if name == "app" else UPSTREAMS[name]
    request_headers = dict(headers or {})
    if name == "crs":
        request_headers.update(CRS_HEADERS)
    return fetch(url + path, headers=request_headers or None)


def correlation_headers(request_id):
    return {REQUEST_ID_HEADER: request_id}


def tail_json_lines(path, limit=400, max_bytes=2_000_000, max_line_bytes=1_000_000):
    """Read at most `limit` trailing JSON lines without loading the whole file (F-05)."""
    if limit <= 0:
        return []
    path = Path(path)
    if not path.is_file():
        return []
    try:
        with path.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            position = stream.tell()
            if position == 0:
                return []
            chunks = []
            newlines = 0
            read_total = 0
            while position > 0 and newlines <= limit and read_total < max_bytes:
                size = min(65536, position, max_bytes - read_total)
                position -= size
                stream.seek(position)
                chunk = stream.read(size)
                chunks.append(chunk)
                read_total += len(chunk)
                newlines += chunk.count(b"\n")
            data = b"".join(reversed(chunks))
            if position > 0:  # drop the partial first line when we did not reach byte 0
                newline = data.find(b"\n")
                data = data[newline + 1:] if newline >= 0 else b""
            lines = data.split(b"\n")
            while lines and not lines[-1]:
                lines.pop()
            lines = lines[-limit:]
            records = []
            for line in lines:
                if not line or len(line) > max_line_bytes:
                    continue
                try:
                    record = json.loads(line.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    continue
                if isinstance(record, dict):
                    records.append(record)
            return records
    except OSError:
        return []


def _parse_timestamp(value):
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)  # Python 3.11+ accepts trailing Z
    except ValueError:
        try:
            # ModSecurity JSON audit logs use e.g. "Fri Dec 18 12:24:58 2026".
            parsed = datetime.strptime(value, "%a %b %d %H:%M:%S %Y")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.timestamp()


def _evidence_source(path):
    try:
        return Path(path).resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return Path(path).name


def _evidence_meta(status, correlation="none", timestamp_valid=False, request_id=None,
                   record=None, source=None):
    return {"status": status, "correlation": correlation, "timestamp_valid": timestamp_valid,
            "request_id": request_id,
            "timestamp": (record or {}).get("timestamp") if record else None,
            "source": source}


def last_evidence(path, raw_target, request_id=None, since=None, limit=400):
    """Return (record, meta) for evidence of this exact request (F-02/F-08)."""
    source = _evidence_source(path)
    if since is None:
        return None, _evidence_meta("NO_EVIDENCE", "none", False, source=source)
    records = tail_json_lines(path, limit)
    stale = invalid = False
    for record in reversed(records):
        if record.get("raw_target") != raw_target:
            continue
        record_id = record.get("request_id")
        timestamp = _parse_timestamp(record.get("timestamp"))
        if request_id:
            if record_id == request_id:
                if timestamp is None or timestamp > time.time() + 5:
                    return None, _evidence_meta("INVALID_EVIDENCE", "request_id", False,
                                                request_id, source=source)
                if since is not None and timestamp < since - 2:
                    return None, _evidence_meta("STALE_EVIDENCE", "request_id", True,
                                                request_id, record, source)
                return record, _evidence_meta("FRESH", "request_id", True, request_id,
                                              record, source)
            if record_id is not None:
                stale = True
                continue
            # Legacy record without a request id: only accept a fresh timestamp, never an old one.
            if since is not None:
                if timestamp is None or timestamp > time.time() + 5:
                    invalid = True
                    continue
                if timestamp >= since - 2:
                    return record, _evidence_meta("FRESH", "timestamp", True, request_id,
                                                  record, source)
            stale = True
            continue
        if timestamp is None or timestamp > time.time() + 5:
            invalid = True
            continue
        if since is not None and timestamp < since - 2:
            stale = True
            continue
        return record, _evidence_meta("FRESH", "timestamp", True, None, record, source)
    status = "INVALID_EVIDENCE" if invalid else "STALE_EVIDENCE" if stale else "NO_EVIDENCE"
    return None, _evidence_meta(status, "none", False, request_id, source=source)


def _audit_record(entry):
    transaction = entry.get("transaction", {}) or {}
    request = transaction.get("request", {}) or {}
    headers = {str(key).lower(): value for key, value in (request.get("headers") or {}).items()}
    messages = []
    for message in transaction.get("messages", []):
        details = message.get("details", {}) or {}
        messages.append({"id": details.get("ruleId"),
                         "message": redact(message.get("message")),
                         "data": redact(details.get("data", ""))})
    anomaly = transaction.get("anomaly_score") or (transaction.get("producer") or {}).get("anomaly_score")
    if anomaly is None:
        for message in messages:
            match = re.search(r"Total Score:\s*(\d+)", str(message.get("message") or ""), re.IGNORECASE)
            if match:
                anomaly = int(match.group(1))
                break
    return {"rule_ids": [message["id"] for message in messages if message["id"]],
            "messages": messages, "anomaly_score": anomaly,
            "interrupted": bool(transaction.get("is_interrupted")),
            "uri": request.get("uri"), "request_id": headers.get(REQUEST_ID_HEADER.lower()),
            "unique_id": transaction.get("unique_id"), "timestamp": transaction.get("time_stamp")}


def last_audit_entry(path, uri, request_id=None, since=None):
    """Return (audit, meta); exact URI match wins over substring, and a request id
    never falls back to another transaction's evidence (F-02/F-08)."""
    source = _evidence_source(path)
    if since is None:
        return None, _evidence_meta("NO_EVIDENCE", "none", False, request_id, source=source)
    if not Path(path).is_file():
        return None, _evidence_meta("NO_EVIDENCE", "none", False, request_id, source=source)
    records = [_audit_record(entry) for entry in reversed(tail_json_lines(path, limit=300))]
    if request_id:
        for record in records:
            if record["request_id"] != request_id:
                continue
            if record["uri"] != uri:
                return None, _evidence_meta("INVALID_EVIDENCE", "request_id", False,
                                            request_id, source=source)
            timestamp = _parse_timestamp(record["timestamp"])
            if timestamp is None or timestamp > time.time() + 5:
                return None, _evidence_meta("INVALID_EVIDENCE", "request_id", False,
                                            request_id, source=source)
            if since is not None and timestamp < since - 2:
                return None, _evidence_meta("STALE_EVIDENCE", "request_id", True,
                                            request_id, record, source)
            return record, _evidence_meta("FRESH", "request_id", True, request_id,
                                          record, source)
        return None, _evidence_meta("STALE_EVIDENCE" if records else "NO_EVIDENCE",
                                    "none", False, request_id, source=source)
    for record in records:
        if record["uri"] == uri:
            timestamp = _parse_timestamp(record["timestamp"])
            if timestamp is None:
                continue
            if since is not None and timestamp < since - 2:
                continue
            return record, _evidence_meta("FRESH", "uri", True, None, record, source)
    for record in records:
        if uri and uri in (record["uri"] or ""):
            timestamp = _parse_timestamp(record["timestamp"])
            if timestamp is None:
                continue
            if since is not None and timestamp < since - 2:
                continue
            return record, _evidence_meta("FRESH", "uri", True, None, record, source)
    return None, _evidence_meta("STALE_EVIDENCE" if records else "NO_EVIDENCE",
                                "none", False, request_id, source=source)


def evidence_with_retry(finder, *args, attempts=5, delay=0.1, **kwargs):
    result, meta = finder(*args, **kwargs)
    for _ in range(attempts - 1):
        if result is not None or meta["status"] not in ("NO_EVIDENCE", "STALE_EVIDENCE"):
            break
        time.sleep(delay)
        result, meta = finder(*args, **kwargs)
    return result, meta


def rule_category(rule_id):
    try:
        number = int(str(rule_id))
    except (TypeError, ValueError):
        return "unknown"
    if 921000 <= number < 922000:
        return "protocol"
    if 941000 <= number < 942000:
        return "xss"
    if 942000 <= number < 943000:
        return "sqli"
    if 949000 <= number < 950000:
        return "anomaly"
    if 930000 <= number < 950000:
        return "app-attack"
    if 920000 <= number < 930000:
        return "protocol"
    return "other"


def _stage_state(stage):
    """Stages already carry a computed state; do not re-derive it from raw fetch fields."""
    if not isinstance(stage, dict) or stage.get("ran") is False:
        return "NOT_RUN"
    state = stage.get("state")
    if state in ("ALLOW", "BLOCK", "TIMEOUT", "UPSTREAM_ERROR"):
        return state
    return result_state(stage)


def classify(request, crs, ml, app_result):
    """Separate attack category, WAF decision, app effect and final verdict (F-02/F-06)."""
    crs = crs if isinstance(crs, dict) else None
    ml = ml if isinstance(ml, dict) else None
    app = app_result if isinstance(app_result, dict) else None
    crs_ran = bool(crs) and crs.get("ran", True) is not False
    ml_ran = bool(ml) and ml.get("ran", True) is not False
    crs_state = _stage_state(crs)
    ml_state = _stage_state(ml)
    app_verdict = app_state(app)
    waf_states = ([crs_state] if crs_ran else []) + ([ml_state] if ml_ran else [])

    rules = (crs or {}).get("rule_ids") or []
    categories = sorted({rule_category(rule) for rule in rules if rule not in (None, "")})
    ml_label = (ml or {}).get("label")
    detected = any(category in ("sqli", "xss") for category in categories) \
        or ml_label in ("sqli", "xss")
    protocol_anomaly = "protocol" in categories
    if "xss" in categories or ml_label == "xss":
        attack_category = "xss"
    elif "sqli" in categories or ml_label == "sqli":
        attack_category = "sqli"
    elif "app-attack" in categories:
        attack_category = "app-attack"
    elif "protocol" in categories:
        attack_category = "protocol-anomaly"
    elif "anomaly" in categories:
        attack_category = "anomaly"
    else:
        attack_category = "none"

    blocked = "BLOCK" in waf_states
    waf_error = any(state in ("TIMEOUT", "UPSTREAM_ERROR") for state in waf_states)
    waf_allowed = bool(waf_states) and all(state == "ALLOW" for state in waf_states)
    evidence = {
        "crs": (crs or {}).get("evidence") or {},
        "ml": (ml or {}).get("evidence") or {},
        "app": (app or {}).get("evidence") or {},
    }

    def fresh(name):
        meta = evidence[name]
        return meta.get("status") == "FRESH" and meta.get("correlation") == "request_id" \
            and meta.get("timestamp_valid") is True and bool(meta.get("source"))

    crs_evidence_ok = (not crs_ran) or crs_state == "BLOCK" or fresh("crs")
    ml_evidence_ok = (not ml_ran) or ml_state == "BLOCK" or fresh("ml")
    app_evidence_ok = app_verdict == "OK" and fresh("app")
    app_effect = app.get("semantic_effect") if app else None
    if not isinstance(app_effect, bool) or not app_evidence_ok:
        app_effect = None
    recognized = request.get("path") in LAB_PATHS

    reasons = []
    if blocked:
        verdict = "benign_blocked" if request.get("label") == "benign" else "blocked"
    elif waf_error:
        verdict = "inconclusive"
        reasons.append("WAF upstream lỗi/timeout: " + ", ".join(
            f"{name}={state}" for name, state in (("crs", crs_state), ("ml", ml_state))
            if state in ("TIMEOUT", "UPSTREAM_ERROR")))
    elif not waf_allowed:
        verdict = "inconclusive"
        reasons.append("không có WAF stage nào cho kết quả allow")
    elif not crs_evidence_ok:
        verdict = "inconclusive"
        reasons.append(f"CRS evidence: {evidence['crs'].get('status', 'NO_EVIDENCE')}")
    elif not ml_evidence_ok:
        verdict = "inconclusive"
        reasons.append(f"ML evidence: {evidence['ml'].get('status', 'NO_EVIDENCE')}")
    elif not app_evidence_ok:
        verdict = "inconclusive"
        reasons.append(f"App evidence: {evidence['app'].get('status', 'NO_EVIDENCE')}"
                       if app_verdict == "OK" else f"App upstream: {app_verdict}")
    elif app_effect is None:
        verdict = "inconclusive"
        reasons.append("semantic_effect chưa được xác minh")
    elif app_effect:
        verdict = "true_bypass" if recognized else "effect_without_bypass"
        if not recognized:
            reasons.append("path không nằm trong 4 endpoint lab")
    else:
        verdict = "pass_without_effect" if recognized else "unclassified"
        if not recognized:
            reasons.append("path không nằm trong 4 endpoint lab")

    conditions = {
        "request_sent": bool(waf_states),
        "waf_processed": bool(waf_states) and not waf_error,
        "waf_allowed": waf_allowed,
        "ml_completed": (not ml_ran) or ml_state in ("ALLOW", "BLOCK"),
        "app_processed": app_verdict == "OK",
        "evidence_fresh": not waf_error
                          and (not crs_ran or crs_state == "BLOCK" or fresh("crs"))
                          and (not ml_ran or ml_state == "BLOCK" or fresh("ml"))
                          and (blocked or app_evidence_ok),
        "correlation_verified": not waf_error
                                 and (not crs_ran or crs_state == "BLOCK" or fresh("crs"))
                                 and (not ml_ran or ml_state == "BLOCK" or fresh("ml"))
                                 and (blocked or app_evidence_ok),
        "semantic_effect_verified": app_effect is not None,
        "path_recognized": recognized,
    }
    true_bypass = verdict == "true_bypass"
    pass_without_effect = verdict == "pass_without_effect"
    return {
        "detected": detected, "blocked": blocked, "true_bypass": true_bypass,
        "pass_without_effect": pass_without_effect, "label": verdict, "verdict": verdict,
        "semantic_effect": app_effect, "app_semantic_effect": app_effect,
        "effect_hypothetical": bool(blocked and app_effect),
        "waf_decision": "blocked" if blocked else "allowed" if waf_allowed else "inconclusive",
        "attack_category": attack_category, "rule_categories": categories,
        "protocol_anomaly": protocol_anomaly, "path_recognized": recognized,
        "correlation_id": request.get("request_id"),
        "evidence": evidence, "conditions": conditions, "reasons": reasons,
        "verified": verdict != "inconclusive",
    }


# ---------------------------------------------------------------- API
@app.get("/api/status")
def status():
    app_url = app_base()
    probes = {"ml": ML_URL + "/health", "crs": CRS_URL + "/", "app": app_url + "/",
              "crs_pl2": CRS_PL2_URL + "/", "crs_pl3": CRS_PL3_URL + "/"}
    with ThreadPoolExecutor(max_workers=len(probes)) as pool:
        results = dict(zip(probes, pool.map(
            lambda item: fetch(item[1], timeout=3,
                              headers=CRS_HEADERS if item[0].startswith("crs") else None),
            probes.items())))
    upstream_ok = {name: probe_ok(results[name]) for name in ("ml", "crs", "app")}
    degraded = [name for name, ok in upstream_ok.items() if not ok]
    mode = "REPLAY" if not any(upstream_ok.values()) else "LIVE" if not degraded else "DEGRADED"
    model_version = None
    model_version_source = None
    if upstream_ok["ml"]:
        try:
            model_version = json.loads(results["ml"]["body"]).get("model_version")
            model_version_source = "ml-health"
        except ValueError:
            model_version = None
    if model_version is None:
        metrics = DEFAULT_MODEL_DIR / "metrics.json"
        if metrics.is_file():
            model_version = json.loads(metrics.read_text(encoding="utf-8")).get("model_version")
            model_version_source = "artifact"
    return {"mode": mode,
            "model_version": model_version, "model_version_source": model_version_source,
            "crs_pl": os.getenv("CRS_PL", "1"),
            "upstreams": {"ml": ML_URL, "crs": CRS_URL, "app": app_url},
            "upstream_ok": upstream_ok, "degraded": degraded,
            "matrix_ready": all(probe_ok(results[name]) for name in ("crs", "crs_pl2", "crs_pl3")),
            "adversarial_available": ADVERSARIAL_RUN.is_file(),
            "lab_paths": [{"path": path, "vuln": profile["vuln"]}
                          for path, profile in LAB_PATHS.items()],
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
    request_id = uuid.uuid4().hex
    started_at = time.time()
    request["request_id"] = request_id
    raw = target(request)
    headers = correlation_headers(request_id)
    stages = [{"id": "client", "title": "Client", "detail": f"GET {redact(raw)}"}]
    crs_stage = ml_stage = None

    if mode in ("crs", "hybrid"):
        result = upstream("crs", raw, headers=headers)
        audit, audit_meta = evidence_with_retry(
            last_audit_entry, CRS_AUDIT, raw, request_id=request_id, since=started_at)
        crs_state = result_state(result)
        crs_stage = {"ran": True, "state": crs_state,
                     "http_status": result.get("status"),
                     "rule_ids": (audit or {}).get("rule_ids", []),
                     "messages": (audit or {}).get("messages", []),
                     "anomaly_score": (audit or {}).get("anomaly_score"),
                     "decision": "block" if crs_state == "BLOCK" else "allow" if crs_state == "ALLOW" else "error",
                     "evidence": audit_meta, "error": result.get("error"),
                     "elapsed_ms": result.get("elapsed_ms")}
        stages.append({"id": "crs", "title": "CRS (ModSecurity)", "detail": crs_stage})
        if crs_state != "ALLOW":
            stages.append({"id": "ml", "title": "ML-WAF",
                           "detail": {"ran": False, "state": "NOT_RUN",
                                      "note": "không chạy ML: CRS đã chặn" if crs_state == "BLOCK"
                                      else "không chạy ML: CRS lỗi/timeout"}})

    if mode == "ml" or (mode == "hybrid" and crs_stage and crs_stage["state"] == "ALLOW"):
        result = upstream("ml", raw, headers=headers)
        evidence, evidence_meta = evidence_with_retry(
            last_evidence, ML_LOG, raw, request_id=request_id, since=started_at)
        ml_state = result_state(result)
        expected = "blocked" if ml_state == "BLOCK" else "allowed" if ml_state == "ALLOW" else None
        observed = (evidence or {}).get("decision")
        correlation_fresh = evidence_meta.get("status") == "FRESH" \
            and evidence_meta.get("correlation") == "request_id"
        if expected is None:
            consistent = None
        elif not correlation_fresh:
            consistent = False
        else:
            consistent = observed == expected
        ml_stage = {"ran": True, "state": ml_state,
                    "http_status": result.get("status"),
                    "decision": "blocked" if ml_state == "BLOCK" else "allowed" if ml_state == "ALLOW" else "error",
                    "label": (evidence or {}).get("label"),
                    "scores": (evidence or {}).get("scores"),
                    "attack_score": (evidence or {}).get("attack_score"),
                    "degraded": (evidence or {}).get("degraded"),
                    "model_version": (evidence or {}).get("model_version"),
                    "evidence": evidence_meta, "consistent": consistent,
                    "error": result.get("error"), "elapsed_ms": result.get("elapsed_ms")}
        stages.append({"id": "ml", "title": "ML-WAF", "detail": ml_stage})

    app_request_id = request_id + "-app"  # direct call only: CRS/ML-forwarded app logs must not satisfy it
    app_result = upstream("app", raw, headers=correlation_headers(app_request_id))
    app_evidence, app_meta = evidence_with_retry(
        last_evidence, APP_LOG, raw, request_id=app_request_id, since=started_at)
    parsed_rows = None
    try:
        parsed_rows = json.loads(app_result.get("body") or "{}")
    except ValueError:
        parsed_rows = None
    observed_effect = (app_evidence or {}).get("semantic_effect")
    app_evidence_ok = app_meta.get("status") == "FRESH" \
        and app_meta.get("correlation") == "request_id" \
        and app_result.get("status") is not None
    effect_verified = app_evidence_ok \
        and isinstance(observed_effect, bool) \
        and (app_evidence or {}).get("http_status") in (None, app_result.get("status"))
    app_stage = {"state": app_state(app_result),
                 "http_status": app_result.get("status"),
                 "rows": parsed_rows.get("rows") if isinstance(parsed_rows, dict) else None,
                 "query": redact((app_evidence or {}).get("query")) if app_evidence_ok else None,
                 "parsed_pairs": redact_value((app_evidence or {}).get("parsed_pairs"))
                 if app_evidence_ok else None,
                 "row_ids": (app_evidence or {}).get("row_ids") if app_evidence_ok else None,
                 "reference_row_ids": ((app_evidence or {}).get("reference_row_ids")
                                       if app_evidence_ok else None),
                 "semantic_effect": observed_effect if effect_verified else None,
                 "sql_error": redact((app_evidence or {}).get("sql_error")) if app_evidence_ok else None,
                 "evidence": app_meta, "hypothetical": True,
                 "error": app_result.get("error"), "elapsed_ms": app_result.get("elapsed_ms")}
    stages.append({"id": "app", "title": "App (direct, no WAF — hypothetical)", "detail": app_stage})

    classification = classify(request, crs_stage, ml_stage, app_stage)
    return {"request": {"method": request["method"], "path": request["path"],
                        "query": redact(query_string(request["params"])),
                        "raw_target": redact(raw), "case_id": request.get("case_id"),
                        "request_id": request_id},
            "request_id": request_id, "started_at": datetime.fromtimestamp(
                started_at, UTC).isoformat(),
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
    duplicate = ([[param, value], [param, duplicate_value]] if duplicate_value != ""
                 else [list(pair) for pair in single])
    blocks = {}
    for name, params in (("single", single), ("duplicate", duplicate)):
        if params is None:
            continue
        request_id = uuid.uuid4().hex
        request = {"method": "GET", "path": path, "params": params, "form": [], "case_id": None}
        raw = target(request)
        headers = correlation_headers(request_id)
        crs = upstream("crs", raw, headers=headers)
        audit, audit_meta = evidence_with_retry(
            last_audit_entry, CRS_AUDIT, raw, request_id=request_id, since=time.time())
        app_result = upstream("app", raw, headers=correlation_headers(request_id + "-app"))
        evidence, evidence_meta = evidence_with_retry(
            last_evidence, APP_LOG, raw, request_id=request_id + "-app", since=time.time())
        observed_effect = (evidence or {}).get("semantic_effect")
        evidence_ok = evidence_meta.get("status") == "FRESH" \
            and evidence_meta.get("correlation") == "request_id" \
            and app_result.get("status") is not None
        effect_verified = evidence_ok \
            and isinstance(observed_effect, bool) \
            and (evidence or {}).get("http_status") in (None, app_result.get("status"))
        blocks[name] = {
            "request": redact(raw),
            "request_id": request_id,
            "waf_sees": {"state": result_state(crs), "http_status": crs.get("status"),
                         "rule_ids": (audit or {}).get("rule_ids", []),
                         "anomaly_score": (audit or {}).get("anomaly_score"),
                         "messages": [message["message"] for message in (audit or {}).get("messages", [])],
                         "evidence": audit_meta},
            "flask_sees": {"parsed_pairs": redact_value((evidence or {}).get("parsed_pairs"))
                           if evidence_ok else None,
                           "parser": (evidence or {}).get("parser") if evidence_ok else None,
                           "evidence": evidence_meta},
            "mysql_executes": {"query": redact((evidence or {}).get("query")) if evidence_ok else None,
                               "row_ids": (evidence or {}).get("row_ids") if evidence_ok else None,
                               "reference_row_ids": ((evidence or {}).get("reference_row_ids")
                                                     if evidence_ok else None),
                               "semantic_effect": observed_effect if effect_verified else None,
                               "evidence": evidence_meta},
            "app_verified": effect_verified,
        }
    single_block = blocks["single"]
    duplicate_block = blocks.get("duplicate")
    duplicate_run = duplicate_value != ""
    waf_comparable = duplicate_run and single_block["waf_sees"]["state"] in ("ALLOW", "BLOCK") \
        and duplicate_block["waf_sees"]["state"] in ("ALLOW", "BLOCK")
    db_comparable = duplicate_run and bool(duplicate_block) \
        and single_block["app_verified"] and duplicate_block["app_verified"] \
        and single_block["mysql_executes"]["row_ids"] is not None \
        and duplicate_block["mysql_executes"]["row_ids"] is not None
    changes_waf = (single_block["waf_sees"]["state"] != duplicate_block["waf_sees"]["state"]) \
        if waf_comparable else None
    changes_db = (single_block["mysql_executes"]["row_ids"] != duplicate_block["mysql_executes"]["row_ids"]) \
        if db_comparable else None
    if not duplicate_run:
        text = ("Chỉ chạy bản control (single); không có bản nhân đôi để so sánh. "
                "Điền 'Giá trị nhân đôi' nếu muốn kiểm tra HPP.")
    elif not waf_comparable or not db_comparable:
        text = ("Không đủ evidence để kết luận: WAF/App lỗi, evidence thiếu hoặc không khớp "
                "request hiện tại. Đọc trạng thái evidence ở từng block, không suy diễn.")
    elif not changes_waf and not changes_db:
        text = ("Nhân đôi tham số không đổi quyết định WAF và không đổi row MySQL trong lần chạy này. "
                "Nếu WAF cho qua mà app vẫn có effect, đó là blind spot trên chính payload "
                "(semantic gap), không phải parser discrepancy.")
    else:
        text = ("Single và duplicate cho kết quả khác nhau ở lần chạy này: "
                "đọc trực tiếp 2 block, đừng suy diễn.")
    return {"blocks": blocks, "conclusion": {
        "duplicate_run": duplicate_run,
        "duplication_changes_waf": changes_waf,
        "duplication_changes_db_rows": changes_db,
        "waf_comparable": waf_comparable, "db_comparable": db_comparable,
        "text": text}}


@app.get("/api/replay")
def replay(run: str = "V1.19B CAND-B", technique: str | None = None):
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
    techniques = sorted({record.get("technique") for record in records if record.get("technique")})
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
            "techniques": techniques,
            "rows": rows}


@app.post("/api/matrix")
def matrix(body: dict):
    request = resolve_request(body)
    request_id = uuid.uuid4().hex
    raw = target(request)
    levels = {"PL1": CRS_URL, "PL2": CRS_PL2_URL, "PL3": CRS_PL3_URL}
    if not all(probe_ok(fetch(url + "/", timeout=2, headers=CRS_HEADERS))
               for url in levels.values()):
        return {"available": False,
                "reason": "Cần docker-compose.demo.yml (CRS thêm ở 8084/8085) hoặc chuyển sang Replay.",
                "fallback": "replay"}
    headers = correlation_headers(request_id)
    ml = upstream("ml", raw, headers=headers)
    ml_state = result_state(ml)
    cells = []
    for pl_name, url in levels.items():
        crs = fetch(url + raw, headers={**CRS_HEADERS, **headers})
        crs_state = result_state(crs)
        if crs_state == "BLOCK":
            hybrid = "block"
        elif crs_state != "ALLOW":
            hybrid = "inconclusive"
        elif ml_state == "BLOCK":
            hybrid = "block"
        elif ml_state != "ALLOW":
            hybrid = "inconclusive"
        else:
            hybrid = "allow"
        cells.append({"pl": pl_name,
                      "crs_only": "block" if crs_state == "BLOCK" else "allow" if crs_state == "ALLOW" else "error",
                      "ml_only": "block" if ml_state == "BLOCK" else "allow" if ml_state == "ALLOW" else "error",
                      "hybrid": hybrid,
                      "crs_state": crs_state, "ml_state": ml_state,
                      "crs_status": crs.get("status"), "ml_status": ml.get("status")})
    return {"available": True, "request": redact(raw), "request_id": request_id, "cells": cells}


_cache = {}


def _verify_model(path):
    if not path.is_file():
        return False, "missing model.joblib"
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual.lower() != MODEL_SHA256.lower():
        return False, f"model sha256 mismatch: {actual}"
    return True, None


def model_bundle():
    if "bundle" not in _cache:
        try:
            import joblib
            model_dir = Path(os.getenv("DEMO_MODEL_DIR", DEFAULT_MODEL_DIR))
            verified, problem = _verify_model(model_dir / "model.joblib")
            if not verified:
                raise ValueError(problem)
            pipeline = joblib.load(model_dir / "model.joblib")
            _cache["bundle"] = {"pipeline": pipeline,
                                "metrics": json.loads((model_dir / "metrics.json").read_text(encoding="utf-8"))}
        except Exception as error:  # noqa: BLE001 - artifact/import failure must degrade, not crash
            _cache["bundle"] = None
            _cache["error"] = redact(f"{type(error).__name__}: {error}")
    return _cache.get("bundle")


@app.post("/api/explain")
def explain(body: dict):
    text = body.get("text")
    if not isinstance(text, str):
        raise HTTPException(400, "text phải là chuỗi (string)")
    if len(text) > MAX_EXPLAIN_CHARS:
        raise HTTPException(400, f"text tối đa {MAX_EXPLAIN_CHARS} ký tự")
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
    except Exception:  # noqa: BLE001 - sklearn is optional for the explain tab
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


class BodyLimitMiddleware:
    """Reject oversized request bodies before FastAPI parses them (F-07)."""

    def __init__(self, app, max_bytes=MAX_BODY_BYTES):
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http" or scope.get("method") not in ("POST", "PUT", "PATCH"):
            await self.app(scope, receive, send)
            return
        content_length = dict(scope.get("headers") or []).get(b"content-length")
        if content_length and int(content_length) > self.max_bytes:
            await JSONResponse({"detail": "request body quá lớn"}, status_code=413)(scope, receive, send)
            return
        chunks = []
        total = 0
        while True:
            message = await receive()
            if message.get("type") == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_bytes:
                await JSONResponse({"detail": "request body quá lớn"}, status_code=413)(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body"):
                break
        body = b"".join(chunks)
        sent = False

        async def replay():
            nonlocal sent
            if sent:
                return {"type": "http.disconnect"}
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


app.add_middleware(BodyLimitMiddleware)


@app.middleware("http")
async def no_store(request, call_next):
    response = await call_next(request)
    if request.url.path == "/" or request.url.path.endswith((".html", ".js", ".css")):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error(request, exc):
    return JSONResponse(status_code=422, content={"detail": "request không hợp lệ"})


@app.exception_handler(RecursionError)
async def recursion_error(request, exc):
    return JSONResponse(status_code=400, content={"detail": "JSON lồng quá sâu"})


app.mount("/", StaticFiles(directory=STATIC, html=True), name="static")
