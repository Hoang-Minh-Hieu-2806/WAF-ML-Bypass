"""ML-WAF scoring API with v1.0 compatibility and 3-class P1 enforcement."""
import json
import logging
import os
import re
import threading
from datetime import datetime, timezone
from http.client import HTTPConnection
from pathlib import Path
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

MODEL_DIR = Path(os.getenv("ML_MODEL_DIR", "artifacts/v1.1"))
MODEL_VERSION = "stub-3cls"
ML_THRESHOLD = float(os.getenv("ML_THRESHOLD", "0.5"))
if not 0.0 <= ML_THRESHOLD <= 1.0:
    raise RuntimeError("ML_THRESHOLD must be between 0 and 1")
ML_BACKEND = os.getenv("ML_BACKEND", "http://web-app:5000")
ML_EVIDENCE_LOG = Path(os.getenv("ML_EVIDENCE_LOG", "/evidence/ml.jsonl"))
_pipeline = None
_class_indices = {}
_legacy_binary = False
_evidence_lock = threading.Lock()
HOP_BY_HOP_HEADERS = {
    "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailer", "transfer-encoding", "upgrade", "content-length", "host",
}

_ALLOW_DEGRADED = os.getenv("ML_ALLOW_DEGRADED") == "1"


def _load_model():
    if not (MODEL_DIR / "model.joblib").is_file():
        raise FileNotFoundError(f"missing model.joblib at {MODEL_DIR}")
    if not (MODEL_DIR / "metrics.json").is_file():
        raise FileNotFoundError(f"missing metrics.json at {MODEL_DIR}")
    import joblib
    pipeline = joblib.load(MODEL_DIR / "model.joblib")
    class_indices = {str(label): i for i, label in enumerate(pipeline.classes_)}
    meta = json.loads((MODEL_DIR / "metrics.json").read_text(encoding="utf-8"))
    legacy_binary = set(class_indices) == {"benign", "malicious"}
    if not legacy_binary and set(class_indices) != {"benign", "sqli", "xss"}:
        raise ValueError(f"Unsupported model classes: {sorted(class_indices)}")
    return pipeline, class_indices, meta.get("model_version", "unknown"), legacy_binary


try:
    _pipeline, _class_indices, MODEL_VERSION, _legacy_binary = _load_model()
except Exception as exc:
    if not _ALLOW_DEGRADED:
        raise RuntimeError(f"ML model load failed at {MODEL_DIR}: {exc}") from exc
    logging.getLogger("waf_ml.model").warning(
        "ML model load FAILED at %s; degraded 3-class regex stub is active",
        str(MODEL_DIR), exc_info=True)
    _pipeline = None
    _class_indices = {}
    _legacy_binary = False
    MODEL_VERSION = "stub-3cls"
MODEL_VERSION = os.getenv("ML_MODEL_VERSION", MODEL_VERSION)

SUSPICIOUS_SQLI = re.compile(
    r"(\bunion\b|\bselect\b|\bor\b\s+\d+\s*=\s*\d+|--|#|/\*|%27|%22|%3b)",
    re.IGNORECASE,
)
SUSPICIOUS_XSS = re.compile(r"(<\s*script|onerror\s*=|onload\s*=|javascript:)", re.IGNORECASE)
app = FastAPI(title="waf-ml", version=MODEL_VERSION)


def _predict(text: str):
    text = text or ""
    if _pipeline is not None:
        probabilities = _pipeline.predict_proba([text])[0]
        if _legacy_binary:
            probability = float(probabilities[_class_indices["malicious"]])
            label = "malicious" if probability >= ML_THRESHOLD else "benign"
            return label, round(probability, 4)
        scores = {name: float(probabilities[_class_indices[name]])
                  for name in ("benign", "sqli", "xss")}
        return max(scores, key=scores.get), scores
    if _legacy_binary:
        probability = 0.9 if SUSPICIOUS_SQLI.search(text) or SUSPICIOUS_XSS.search(text) else 0.1
        return ("malicious" if probability >= ML_THRESHOLD else "benign"), probability
    if SUSPICIOUS_XSS.search(text):
        scores = {"benign": 0.05, "sqli": 0.05, "xss": 0.90}
    elif SUSPICIOUS_SQLI.search(text):
        scores = {"benign": 0.05, "sqli": 0.90, "xss": 0.05}
    else:
        scores = {"benign": 0.90, "sqli": 0.05, "xss": 0.05}
    return max(scores, key=scores.get), scores


def _attack_score(score):
    if isinstance(score, dict):
        return float(score.get("sqli", 0.0)) + float(score.get("xss", 0.0))
    return float(score)


def _decision(label, score):
    return _attack_score(score) >= ML_THRESHOLD if isinstance(score, dict) else score >= ML_THRESHOLD


_SECRET_KEY = re.compile(r"password|passwd|pwd|token|secret|authorization", re.IGNORECASE)


def _score_fields(raw_query: bytes, body: bytes, content_type: str):
    fields = list(parse_qsl(raw_query.decode("utf-8", errors="replace"),
                            keep_blank_values=True))
    if body:
        decoded = body.decode("utf-8", errors="replace")
        if content_type.split(";", 1)[0].strip().lower() == "application/x-www-form-urlencoded":
            fields.extend(parse_qsl(decoded, keep_blank_values=True))
        else:
            fields.append((None, decoded))
    return fields


def _score_text(raw_query: bytes, body: bytes, content_type: str) -> str:
    return " ".join(f"{key}={value}" if key is not None else value
                    for key, value in _score_fields(raw_query, body, content_type))


def _evidence_text(raw_query: bytes, body: bytes, content_type: str) -> str:
    parts = []
    for key, value in _score_fields(raw_query, body, content_type):
        if key is None:
            parts.append("[REDACTED]" if _SECRET_KEY.search(value) else value)
        elif _SECRET_KEY.search(unquote_plus(key)):
            parts.append(f"{key}=[REDACTED]")
        else:
            parts.append(f"{key}={value}")
    return " ".join(parts)


def _redact_form_secrets(raw_body: str, content_type: str) -> str:
    if content_type.split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return raw_body

    def replace(match):
        key = match.group(1)
        return f"{key}=[REDACTED]" if _SECRET_KEY.search(unquote_plus(key)) else match.group(0)

    return re.sub(r"([^&=]+)=([^&]*)", replace, raw_body)


def _evidence_body(raw_body: str, content_type: str) -> str:
    if content_type.split(";", 1)[0].strip().lower() == "application/x-www-form-urlencoded":
        return _redact_form_secrets(raw_body, content_type)
    return "[REDACTED]" if _SECRET_KEY.search(raw_body) else raw_body


def _write_evidence(record):
    ML_EVIDENCE_LOG.parent.mkdir(parents=True, exist_ok=True)
    with _evidence_lock, ML_EVIDENCE_LOG.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, ensure_ascii=False) + "\n")


def _forward(method, raw_path, body, incoming_headers):
    backend = urlsplit(ML_BACKEND)
    if backend.scheme != "http" or not backend.hostname:
        raise RuntimeError("ML_BACKEND must be an http:// URL")
    target = backend.path.rstrip("/") + raw_path
    headers = {key: value for key, value in incoming_headers.items()
               if key.lower() not in HOP_BY_HOP_HEADERS}
    headers["Host"] = backend.netloc
    connection = HTTPConnection(backend.hostname, backend.port or 80, timeout=15)
    try:
        connection.request(method, target, body=body or None, headers=headers)
        response = connection.getresponse()
        response_body = response.read()
        response_headers = [(key, value) for key, value in response.getheaders()
                            if key.lower() not in HOP_BY_HOP_HEADERS]
        return response.status, response_body, response_headers
    finally:
        connection.close()


DEMO_HTML = """<!doctype html>
<html lang="vi"><head><meta charset="utf-8"><title>T03 WAF demo</title>
<style>
body{font:15px/1.5 system-ui,sans-serif;max-width:760px;margin:32px auto;padding:0 20px}
textarea{width:100%;height:70px;font:14px monospace}
button{margin:4px 6px 4px 0;padding:6px 12px;cursor:pointer}
pre{background:#f6f8fa;padding:12px;border-radius:6px;white-space:pre-wrap}
.bar{height:18px;background:#0969da;border-radius:4px;margin:2px 0}
</style></head><body>
<h1>T03 WAF demo</h1>
<p>Payload:</p>
<textarea id="p">1 OR 1=1</textarea>
<div>
<button onclick="preset('laptop bag')">Benign</button>
<button onclick="preset('1 OR 1=1')">SQLi</button>
<button onclick="preset('&lt;script&gt;alert(1)&lt;/script&gt;')">XSS</button>
<button onclick="score()">ML score</button>
<button onclick="send()">Send via ML proxy</button>
</div>
<pre id="out">Chọn payload rồi bấm nút.</pre>
<script>
const p = document.getElementById('p'), out = document.getElementById('out');
function preset(v){ p.value = v; }
async function score(){
  const r = await fetch('/score', {method:'POST', headers:{'Content-Type':'application/json'},
    body: JSON.stringify({text: p.value})});
  const d = await r.json();
  let s = 'HTTP ' + r.status + '\\n' + JSON.stringify(d, null, 2);
  if (d.score && typeof d.score === 'object') {
    for (const [k, v] of Object.entries(d.score)) s += '\\n' + k.padEnd(6) + ' ' + (v*100).toFixed(1) + '%';
  }
  out.textContent = s;
}
async function send(){
  const r = await fetch('/search?q=' + encodeURIComponent(p.value));
  const t = await r.text();
  out.textContent = 'HTTP ' + r.status + '\\nX-ML-Decision: ' + r.headers.get('x-ml-decision') +
    '\\nX-ML-Attack-Score: ' + r.headers.get('x-ml-attack-score') + '\\n\\n' + t.slice(0, 800);
}
</script></body></html>"""


@app.get("/demo", response_class=HTMLResponse)
def demo():
    return DEMO_HTML


@app.get("/health")
def health():
    body = {"status": "ok", "model_version": MODEL_VERSION}
    if _pipeline is None:
        return JSONResponse(status_code=503, content=body)
    return body


def _score_token_ok(token):
    expected = os.getenv("ML_SCORE_TOKEN")
    return not expected or token == expected


@app.post("/score")
def score(item: dict, request: Request):
    if not _score_token_ok(request.headers.get("x-ml-score-token")):
        return JSONResponse(status_code=401, content={"detail": "unauthorized"})
    label, scores = _predict(item.get("text") or "")
    if isinstance(scores, dict):
        return {"label": label, "score": scores, "model_version": MODEL_VERSION,
                "degraded": _pipeline is None}
    return {"label": label, "score": scores, "model_version": MODEL_VERSION}


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def enforce(path: str, request: Request):
    body = await request.body()
    raw_query = request.scope.get("query_string", b"")
    raw_path = "/" + path + (("?" + raw_query.decode("ascii", errors="replace")) if raw_query else "")
    content_type = request.headers.get("content-type", "")
    text = _score_text(raw_query, body, content_type)
    label, score_value = _predict(text)
    attack_score = _attack_score(score_value)
    blocked = _decision(label, score_value)
    attack_class = (max(("sqli", "xss"), key=lambda key: score_value.get(key, 0.0))
                    if blocked and isinstance(score_value, dict) else None)
    case_id = request.headers.get("x-lab-case-id")
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(), "case_id": case_id,
        "method": request.method, "raw_target": raw_path,
        "raw_body": _evidence_body(body.decode("utf-8", errors="replace"), content_type),
        "content_type": content_type,
        "transfer_encoding": request.headers.get("transfer-encoding"),
        "score_text": _evidence_text(raw_query, body, content_type), "label": label, "threshold": ML_THRESHOLD,
        "model_version": MODEL_VERSION, "decision": "blocked" if blocked else "allowed",
        "backend_status": None, "error": None, "degraded": _pipeline is None,
    }
    if isinstance(score_value, dict):
        record.update(scores=score_value, attack_score=attack_score)
        if attack_class:
            record["attack_class"] = attack_class
    else:
        record["score"] = score_value
    response_headers = {
        "X-ML-Decision": record["decision"], "X-ML-Score": str(attack_score),
        "X-ML-Model-Version": MODEL_VERSION,
    }
    if isinstance(score_value, dict):
        response_headers["X-ML-Attack-Score"] = str(attack_score)
    if case_id:
        response_headers["X-Lab-Case-ID"] = case_id
    if blocked:
        _write_evidence(record)
        content = {"detail": "blocked by ML-WAF", "label": label,
                   "score": score_value, "threshold": ML_THRESHOLD,
                   "model_version": MODEL_VERSION, "degraded": _pipeline is None}
        if isinstance(score_value, dict):
            content.update(attack_score=attack_score, attack_class=attack_class)
        return JSONResponse(status_code=403, content=content, headers=response_headers)
    try:
        status, response_body, backend_headers = _forward(
            request.method, raw_path, body, dict(request.headers))
        record["backend_status"] = status
        _write_evidence(record)
        combined = list(backend_headers) + list(response_headers.items())
        raw_headers = [(key.lower().encode("latin-1"), value.encode("latin-1"))
                       for key, value in combined]
        response = Response(content=response_body, status_code=status)
        raw_headers.extend(response.raw_headers)
        response.raw_headers = raw_headers
        return response
    except Exception as exc:
        record["decision"] = "error"
        record["error"] = f"{type(exc).__name__}: {exc}"
        _write_evidence(record)
        return JSONResponse(status_code=502,
                            content={"detail": "ML-WAF backend unavailable"},
                            headers=response_headers)
