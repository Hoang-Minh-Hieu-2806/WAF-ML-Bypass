import io
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))

import server

client = TestClient(server.app)
NOW = datetime.now(UTC).isoformat()
FRESH = {"status": "FRESH", "correlation": "request_id", "timestamp_valid": True,
         "source": "logs/application/integrated/app.jsonl"}


def fresh_meta():
    return dict(FRESH)


def test_upstream_urls_are_loopback():
    # matrix cũng fetch PL2/PL3, nên allowlist phải phủ mọi URL thực sự được gọi
    for name, url in server._ALL_URLS.items():
        assert urllib.parse.urlsplit(url).hostname in server.LOOPBACK, name
    assert {"crs_pl2", "crs_pl3"} <= set(server._ALL_URLS)


def test_crs_requests_override_host_header(monkeypatch):
    seen = {}

    def fake_fetch(url, timeout=6, headers=None):
        seen.update(url=url, headers=headers)
        return {"ok": True, "status": 200, "body": "", "headers": {}}

    monkeypatch.setattr(server, "fetch", fake_fetch)
    server.upstream("crs", "/product?id=1")
    assert seen["headers"] == {"Host": "localhost", "Accept": "*/*"}


def test_matrix_marks_pl3_block_with_crs_headers(monkeypatch):
    seen = []

    def fake_fetch(url, timeout=6, headers=None):
        seen.append((url, headers))
        if url.endswith("/"):
            return {"ok": True, "status": 200, "body": "", "headers": {}}
        status = 403 if url.startswith(server.CRS_PL3_URL) else 200
        return {"ok": True, "status": status, "body": "", "headers": {}}

    monkeypatch.setattr(server, "fetch", fake_fetch)
    monkeypatch.setattr(server, "upstream",
                        lambda name, path, headers=None: {"ok": True, "status": 200})
    data = client.post("/api/matrix", json={"case_id": "hpp-mal-004"}).json()
    assert data["available"] is True
    assert [cell["crs_only"] for cell in data["cells"]] == ["allow", "allow", "block"]
    assert all((headers or {}).get("Accept") == "*/*"
               for url, headers in seen if url.endswith("/"))


def test_status_probes_each_upstream_once(monkeypatch):
    calls = []

    def fake_fetch(url, timeout=6, headers=None):
        calls.append(url)
        return {"ok": True, "status": 200, "body": '{"model_version":"test-1.0"}', "headers": {}}

    monkeypatch.setattr(server, "fetch", fake_fetch)
    monkeypatch.setattr(server, "app_base", lambda: "http://127.0.0.1:8083")
    data = server.status()
    assert data["model_version"] == "test-1.0"
    assert len(calls) == 5  # ml, crs, app, pl2, pl3 — không probe trùng
    assert data["matrix_ready"] is True


def test_audit_lookup_prefers_exact_uri_match(tmp_path):
    audit = tmp_path / "audit.log"
    shorter = {"transaction": {"time_stamp": datetime.now(UTC).isoformat(),
                                "request": {"uri": "/product?id=1"},
                               "messages": [{"details": {"ruleId": 100}}]}}
    longer = {"transaction": {"time_stamp": datetime.now(UTC).isoformat(),
                               "request": {"uri": "/product?id=1&id=2"},
                              "messages": [{"details": {"ruleId": 200}}]}}
    audit.write_text("\n".join(json.dumps(entry) for entry in (longer, shorter)), encoding="utf-8")
    since = time.time() - 30
    assert server.last_audit_entry(audit, "/product?id=1", since=since)[0]["rule_ids"] == [100]
    assert server.last_audit_entry(audit, "/product?id=1&id=2", since=since)[0]["rule_ids"] == [200]


def test_audit_lookup_requires_matching_request_id(tmp_path):
    audit = tmp_path / "audit.log"
    entry = {"transaction": {
        "request": {"uri": "/product?id=1", "headers": {"X-Lab-Request-Id": "r1"}},
        "messages": [{"details": {"ruleId": 100}}], "time_stamp": datetime.now(UTC).isoformat()}}
    audit.write_text(json.dumps(entry), encoding="utf-8")
    since = time.time() - 30
    record, meta = server.last_audit_entry(audit, "/product?id=1", request_id="r1", since=since)
    assert record["rule_ids"] == [100] and meta["status"] == "FRESH"
    assert meta["source"] == "audit.log"
    record, meta = server.last_audit_entry(audit, "/product?id=1", request_id="r2", since=since)
    assert record is None and meta["status"] == "STALE_EVIDENCE"
    record, meta = server.last_audit_entry(audit, "/product?id=2", request_id="r1", since=since)
    assert record is None and meta["status"] == "INVALID_EVIDENCE"


@pytest.mark.parametrize("timestamp", [None, "not-a-timestamp"])
def test_audit_lookup_rejects_missing_or_invalid_timestamp(tmp_path, timestamp):
    audit = tmp_path / "audit.log"
    transaction = {"request": {"uri": "/product?id=1",
                                "headers": {"X-Lab-Request-Id": "r1"}}, "messages": []}
    if timestamp is not None:
        transaction["time_stamp"] = timestamp
    audit.write_text(json.dumps({"transaction": transaction}), encoding="utf-8")

    record, meta = server.last_audit_entry(
        audit, "/product?id=1", request_id="r1", since=time.time() - 30)

    assert record is None
    assert meta["status"] == "INVALID_EVIDENCE"
    assert meta["timestamp_valid"] is False


def test_audit_lookup_accepts_valid_modsecurity_timestamp(tmp_path):
    audit = tmp_path / "audit.log"
    entry = {"transaction": {
        "request": {"uri": "/product?id=1", "headers": {"X-Lab-Request-Id": "r1"}},
        "messages": [], "time_stamp": datetime.now(UTC).strftime("%a %b %d %H:%M:%S %Y")}}
    audit.write_text(json.dumps(entry), encoding="utf-8")

    record, meta = server.last_audit_entry(
        audit, "/product?id=1", request_id="r1", since=time.time() - 30)

    assert record is not None
    assert meta["status"] == "FRESH"
    assert meta["timestamp_valid"] is True


def test_audit_lookup_rejects_stale_timestamp_even_with_matching_request_id(tmp_path):
    audit = tmp_path / "audit.log"
    entry = {"transaction": {
        "request": {"uri": "/product?id=1", "headers": {"X-Lab-Request-Id": "r1"}},
        "messages": [], "time_stamp": "Tue Dec 15 08:54:15 2026"}}
    audit.write_text(json.dumps(entry), encoding="utf-8")

    record, meta = server.last_audit_entry(
        audit, "/product?id=1", request_id="r1", since=time.time())

    assert record is None
    assert meta["status"] == "STALE_EVIDENCE"
    assert meta["timestamp_valid"] is True


def test_classify_rejects_fresh_evidence_with_invalid_timestamp():
    invalid_time = {"status": "FRESH", "correlation": "request_id",
                    "timestamp_valid": False}
    fresh = {"status": "FRESH", "correlation": "request_id", "timestamp_valid": True}
    fresh["source"] = "app.jsonl"
    verdict = server.classify(
        {"path": "/product", "label": "malicious", "request_id": "r1"},
        {"ran": True, "state": "ALLOW", "rule_ids": [], "evidence": invalid_time},
        {"ran": False, "state": "NOT_RUN", "evidence": {}},
        {"state": "OK", "semantic_effect": True, "evidence": fresh})

    assert verdict["true_bypass"] is False
    assert verdict["label"] == "inconclusive"


def test_classify_requires_evidence_source():
    fresh_without_source = {"status": "FRESH", "correlation": "request_id",
                            "timestamp_valid": True}
    fresh_app = {**fresh_meta(), "request_id": "r1"}
    verdict = server.classify(
        {"path": "/product", "label": "malicious", "request_id": "r1"},
        {"ran": True, "state": "ALLOW", "rule_ids": [],
         "evidence": fresh_without_source},
        {"ran": False, "state": "NOT_RUN", "evidence": {}},
        {"state": "OK", "semantic_effect": True, "evidence": fresh_app})

    assert verdict["true_bypass"] is False
    assert verdict["label"] == "inconclusive"


def test_allowlist_rejects_unknown_upstream():
    with pytest.raises(server.HTTPException) as exc:
        server.upstream("evil", "/")
    assert exc.value.status_code == 400


def test_redaction_removes_secret_values():
    assert "hunter2" not in server.redact("password=hunter2&user=alice")
    assert "[REDACTED]" in server.redact("password=hunter2")
    assert server.redact("laptop bag") == "laptop bag"


def test_redaction_covers_headers_json_encoded_and_nested():
    header = server.redact("Authorization: Bearer abc123\nHost: localhost")
    assert "abc123" not in header and "Host: localhost" in header
    document = server.redact('{"user":"alice","password":"s3cret","nested":{"token":"t0k"}}')
    assert "s3cret" not in document and "t0k" not in document and "alice" in document
    assert "hunter2" not in server.redact("pass%77ord=hunter2")
    assert "abc" not in server.redact("https://example.com/?token=abc&x=1")
    assert server.redact_value([["password", "hunter2"], ["id", "1"]]) == [
        ["password", "[REDACTED]"], ["id", "1"]]


def test_tail_reads_only_complete_trailing_records(tmp_path):
    path = tmp_path / "big.jsonl"
    lines = [json.dumps({"id": index, "pad": "x" * 1000}) for index in range(200)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    records = server.tail_json_lines(path, limit=3, max_bytes=4096)
    assert [record["id"] for record in records] == [197, 198, 199]
    assert server.tail_json_lines(path, limit=0) == []


def test_tail_never_reads_more_than_max_bytes(tmp_path, monkeypatch):
    path = tmp_path / "huge.jsonl"
    path.write_bytes(b'{"pad": "' + b"x" * 5_000_000 + b'"}\n'
                     + json.dumps({"raw_target": "/product?id=1"}).encode() + b"\n")
    real_open = Path.open
    read_total = {"bytes": 0}

    class CountingStream:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stream.close()

        def seek(self, *args):
            return self.stream.seek(*args)

        def tell(self):
            return self.stream.tell()

        def read(self, size=-1):
            data = self.stream.read(size)
            read_total["bytes"] += len(data)
            return data

    def counting_open(self, *args, **kwargs):
        return CountingStream(real_open(self, *args, **kwargs))

    monkeypatch.setattr(Path, "open", counting_open)
    records = server.tail_json_lines(path, limit=10, max_bytes=1_000_000)
    assert records[-1]["raw_target"] == "/product?id=1"
    assert read_total["bytes"] <= 1_000_000


def test_presets_come_from_corpus():
    data = client.get("/api/presets").json()
    ids = [preset["case_id"] for preset in data]
    assert "hpp-mal-004" in ids
    for preset in data:
        case = server.find_case(preset["case_id"])
        assert case is not None
        assert preset["params"] == case["request"]["params"]


def test_static_demo_page_is_served():
    response = client.get("/")
    assert response.status_code == 200
    assert "T03 Demo Console" in response.text
    assert 'name="description"' in response.text
    assert 'aria-live="polite"' in response.text
    assert response.headers["cache-control"] == "no-store"


def test_static_assets_disable_browser_cache():
    for path in ("/app.js", "/style.css"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers["cache-control"] == "no-store"


def test_replay_locked_rows_and_hash():
    data = client.get("/api/replay?run=RUN-A").json()
    assert data["rows_total"] == 111
    assert data["per_pl"] == {"1": 37, "2": 37, "3": 37}
    assert data["hash_match"] is True


def test_replay_v119b_candidate_hybrid_evidence():
    data = client.get("/api/replay?run=V1.19B%20CAND-B").json()
    assert data["hash_match"] is True
    assert data["rows_total"] == 960
    assert data["per_pl"] == {"1": 320, "2": 320, "3": 320}
    assert data["outcomes"].get("true_bypass", 0) == 0
    assert set(data["techniques"]) == {"hpp", "parsing-discrepancy", "case-comment", "double-encoding"}


def test_replay_outcome_mapping_matches_summary():
    data = client.get("/api/replay?run=RUN-A").json()
    true_bypass = [row for row in data["rows"] if row["true_bypass"]]
    assert true_bypass
    assert {row["case_id"] for row in true_bypass} == {"hpp-mal-004"}
    for technique in ("case-comment", "double-encoding", "parsing-discrepancy"):
        assert not [row for row in data["rows"]
                    if row["technique"] == technique and row["true_bypass"]]


def test_replay_hash_mismatch_is_loud(monkeypatch):
    monkeypatch.setitem(server.LOCKED_RUNS["RUN-A"], "sha256", "0" * 64)
    monkeypatch.setitem(server.LOCKED_RUNS["RUN-A"], "sha256_lf", "0" * 64)
    data = client.get("/api/replay?run=RUN-A").json()
    assert data["hash_match"] is False
    assert data["hash_actual"] != data["hash_expected"]


def test_replay_hash_matches_lf_checkout(monkeypatch):
    import tempfile
    source = server.ROOT / server.LOCKED_RUNS["RUN-A"]["path"]
    with tempfile.TemporaryDirectory() as directory:
        lf_copy = Path(directory) / "run-a-lf.json"
        lf_copy.write_bytes(source.read_bytes().replace(b"\r\n", b"\n"))
        monkeypatch.setitem(server.LOCKED_RUNS["RUN-A"], "path", str(lf_copy))
        data = client.get("/api/replay?run=RUN-A").json()
        assert data["hash_match"] is True
        assert data["hash_source"] == "blob (LF)"


def test_resolve_custom_request_keeps_duplicate_params():
    # form-encoding: "+" là dấu cách, "%2B" mới là dấu cộng nguyên văn (cách preset điền sẵn vào ô Query)
    request = server.resolve_request({"path": "/product", "query": "id=2%2B2&id=2&q=a b"})
    assert request["case_id"] is None
    assert request["params"] == [["id", "2+2"], ["id", "2"], ["q", "a b"]]


@pytest.mark.parametrize("body", [
    {"path": "product", "query": "id=1"},
    {"path": "/product?x=1", "query": "id=1"},
    {"path": "/pro duct", "query": "id=1"},
    {"path": "/product", "query": "x=" + "a" * 5000},
    {"path": "/product", "query": "&".join(f"k{i}=v" for i in range(51))},
])
def test_resolve_rejects_bad_custom_request(body):
    with pytest.raises(server.HTTPException) as exc:
        server.resolve_request(body)
    assert exc.value.status_code == 400


def test_journey_accepts_custom_payload(monkeypatch):
    seen = {}

    def fake_upstream(name, path, headers=None):
        seen.setdefault("headers", []).append(headers or {})
        return {"ok": True, "status": 200, "body": '{"rows": []}', "headers": {}, "error": None}

    monkeypatch.setattr(server, "upstream", fake_upstream)
    response = client.post("/api/journey", json={"path": "/product",
                                                 "query": "id=987654+x&id=987654",
                                                 "mode": "hybrid"})
    assert response.status_code == 200
    data = response.json()
    assert data["request"]["case_id"] is None
    assert "id=987654" in data["request"]["raw_target"]
    assert data["classification"]["verdict"] == "inconclusive"  # no evidence for this run
    assert data["classification"]["true_bypass"] is False
    sent_ids = {headers.get(server.REQUEST_ID_HEADER) for headers in seen["headers"]}
    assert data["request_id"] in sent_ids
    assert data["request_id"] + "-app" in sent_ids


def _fake_error():
    return {"ok": False, "status": None, "body": "", "headers": {}, "error": "connection refused",
            "truncated": False, "timeout": False, "elapsed_ms": 1.0}


def _fake_ok(body='{"rows": []}'):
    return {"ok": True, "status": 200, "body": body, "headers": {}, "error": None,
            "truncated": False, "timeout": False, "elapsed_ms": 1.0}


def _patch_evidence(monkeypatch, app_record=None, app_meta=None, ml_record=None, ml_meta=None):
    audit_fresh = {"rule_ids": [], "messages": [], "anomaly_score": None}

    def fake_audit(path, uri, request_id=None, since=None):
        return dict(audit_fresh), fresh_meta()

    def fake_evidence(path, raw_target, request_id=None, since=None, limit=400):
        if path == server.ML_LOG:
            return ml_record, ml_meta or fresh_meta()
        return app_record, app_meta or fresh_meta()

    monkeypatch.setattr(server, "last_audit_entry", fake_audit)
    monkeypatch.setattr(server, "last_evidence", fake_evidence)


def _app_record(effect=True, status=200):
    return {"timestamp": NOW, "raw_target": "/product?id=1", "semantic_effect": effect,
            "http_status": status, "query": "SELECT 1", "row_ids": [2],
            "reference_row_ids": [1], "parsed_pairs": [["id", "1"]]}


def test_journey_fresh_verified_effect_is_true_bypass(monkeypatch):
    monkeypatch.setattr(server, "upstream", lambda name, path, headers=None: _fake_ok())
    _patch_evidence(monkeypatch, app_record=_app_record(),
                    ml_record={"decision": "allowed", "label": "benign"})
    data = client.post("/api/journey", json={"path": "/product", "query": "id=1",
                                             "mode": "hybrid"}).json()
    assert data["classification"]["verdict"] == "true_bypass"
    assert data["classification"]["true_bypass"] is True


def test_journey_ml_outage_is_inconclusive_not_bypass(monkeypatch):
    def fake_upstream(name, path, headers=None):
        return _fake_error() if name == "ml" else _fake_ok()

    monkeypatch.setattr(server, "upstream", fake_upstream)
    _patch_evidence(monkeypatch, app_record=_app_record(),
                    ml_record={"decision": "allowed", "label": "benign"})
    data = client.post("/api/journey", json={"path": "/product", "query": "id=1",
                                             "mode": "hybrid"}).json()
    assert data["classification"]["verdict"] == "inconclusive"
    assert data["classification"]["true_bypass"] is False
    assert data["classification"]["conditions"]["evidence_fresh"] is False
    assert data["classification"]["conditions"]["correlation_verified"] is False
    assert any("ml=UPSTREAM_ERROR" in reason for reason in data["classification"]["reasons"])


def test_journey_app_outage_cannot_reuse_old_evidence(monkeypatch):
    def fake_upstream(name, path, headers=None):
        return _fake_error() if name == "app" else _fake_ok()

    monkeypatch.setattr(server, "upstream", fake_upstream)
    # Even a record that looks fresh by id must not verify an effect when the direct
    # app call never reached the app or its status disagrees.
    _patch_evidence(monkeypatch, app_record=_app_record(status=200), app_meta=fresh_meta())
    data = client.post("/api/journey", json={"path": "/product", "query": "id=1",
                                             "mode": "hybrid"}).json()
    app_stage = next(stage for stage in data["stages"] if stage["id"] == "app")["detail"]
    assert app_stage["semantic_effect"] is None
    assert data["classification"]["verdict"] == "inconclusive"
    assert data["classification"]["true_bypass"] is False
    assert data["classification"]["conditions"]["evidence_fresh"] is False
    assert data["classification"]["conditions"]["correlation_verified"] is False


def test_journey_stale_ml_evidence_is_inconclusive(monkeypatch):
    monkeypatch.setattr(server, "upstream", lambda name, path, headers=None: _fake_ok())
    _patch_evidence(monkeypatch, app_record=_app_record(),
                    ml_record={"decision": "allowed", "label": "benign"},
                    ml_meta={"status": "STALE_EVIDENCE", "correlation": "none",
                             "timestamp_valid": False})
    data = client.post("/api/journey", json={"path": "/product", "query": "id=1",
                                             "mode": "hybrid"}).json()
    assert data["classification"]["verdict"] == "inconclusive"
    assert any("ML evidence" in reason for reason in data["classification"]["reasons"])


def test_journey_blocked_effect_is_hypothetical(monkeypatch):
    def fake_upstream(name, path, headers=None):
        if name == "crs":
            result = _fake_ok()
            result["status"] = 403
            return result
        return _fake_ok()

    monkeypatch.setattr(server, "upstream", fake_upstream)
    _patch_evidence(monkeypatch, app_record=_app_record())
    data = client.post("/api/journey", json={"path": "/product", "query": "id=1",
                                             "mode": "hybrid"}).json()
    classification = data["classification"]
    assert classification["verdict"] == "blocked"
    assert classification["true_bypass"] is False
    assert classification["effect_hypothetical"] is True


def test_xray_accepts_custom_param_and_value(monkeypatch):
    monkeypatch.setattr(server, "upstream", lambda name, path, headers=None: _fake_ok())

    def fake_audit(path, uri, request_id=None, since=None):
        return {"rule_ids": [], "messages": [], "anomaly_score": None}, fresh_meta()

    def fake_evidence(path, raw_target, request_id=None, since=None, limit=400):
        return {"timestamp": NOW, "semantic_effect": False, "http_status": 200,
                "row_ids": [1], "reference_row_ids": [1], "parsed_pairs": [["q", "2+2"]]}, fresh_meta()

    monkeypatch.setattr(server, "last_audit_entry", fake_audit)
    monkeypatch.setattr(server, "last_evidence", fake_evidence)
    data = client.post("/api/xray", json={"param": "q", "value": "2+2",
                                          "duplicate_value": "5"}).json()
    assert data["blocks"]["single"]["request"] == "/product?q=2%2B2"
    assert "q=5" in data["blocks"]["duplicate"]["request"]
    assert data["conclusion"]["duplicate_run"] is True
    no_duplicate = client.post("/api/xray", json={"param": "q", "value": "x",
                                                  "duplicate_value": ""}).json()
    assert no_duplicate["blocks"]["duplicate"]["request"] == no_duplicate["blocks"]["single"]["request"]
    assert no_duplicate["conclusion"]["duplicate_run"] is False
    assert no_duplicate["conclusion"]["waf_comparable"] is False
    assert no_duplicate["conclusion"]["db_comparable"] is False
    assert no_duplicate["conclusion"]["duplication_changes_waf"] is None
    assert no_duplicate["conclusion"]["duplication_changes_db_rows"] is None
    assert "Chỉ chạy bản control" in no_duplicate["conclusion"]["text"]


def test_xray_stale_evidence_never_concludes(monkeypatch):
    monkeypatch.setattr(server, "upstream", lambda name, path, headers=None: _fake_ok())
    stale = {"status": "STALE_EVIDENCE", "correlation": "none", "timestamp_valid": False}
    monkeypatch.setattr(server, "last_audit_entry",
                        lambda *args, **kwargs: ({"rule_ids": [], "messages": [],
                                                  "anomaly_score": None}, dict(stale)))
    monkeypatch.setattr(server, "last_evidence",
                        lambda *args, **kwargs: ({"semantic_effect": True, "row_ids": [2]}, dict(stale)))
    data = client.post("/api/xray", json={"param": "id", "value": "1+1",
                                          "duplicate_value": "1"}).json()
    assert data["blocks"]["single"]["app_verified"] is False
    assert data["blocks"]["single"]["mysql_executes"]["semantic_effect"] is None
    assert data["blocks"]["single"]["mysql_executes"]["row_ids"] is None
    assert data["conclusion"]["db_comparable"] is False
    assert "Không đủ evidence" in data["conclusion"]["text"]


def test_presenter_matrix_step_targets_malicious_preset():
    js = client.get("/app.js").text
    assert 'matrix: "hpp-mal-004"' in js


def test_post_form_case_is_rejected_loudly():
    # pd-mal-001 là login POST: gửi GET sẽ test sai request, nên phải báo lỗi rõ
    with pytest.raises(server.HTTPException) as exc:
        server.resolve_request({"case_id": "pd-mal-001"})
    assert exc.value.status_code == 400
    assert "POST" in exc.value.detail


def test_all_presets_are_get_so_demo_stays_valid():
    data = client.get("/api/presets").json()
    for preset in data:
        case = server.find_case(preset["case_id"])
        request = case["request"]
        assert request.get("method", "GET").upper() == "GET", preset["case_id"]
        assert not request.get("form"), preset["case_id"]
        server.resolve_request({"case_id": preset["case_id"]})  # không được raise


def test_presenter_guards_against_overlapping_runs():
    js = client.get("/app.js").text
    assert "presenterRun" in js
    assert "run !== presenterRun" in js


def test_explain_flags_sklearn_version_mismatch(monkeypatch):
    import sklearn
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    pipeline = Pipeline([("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(1, 2))),
                         ("clf", LogisticRegression(max_iter=200))])
    pipeline.fit(["1 or 1=1", "hello world", "<script>alert(1)</script>"],
                 ["sqli", "benign", "xss"])
    monkeypatch.setattr(server, "model_bundle", lambda: {
        "pipeline": pipeline,
        "metrics": {"model_version": "fake", "sklearn_version": "0.0.1"}})
    data = client.post("/api/explain", json={"text": "1 or 1=1"}).json()
    assert data["available"] is True
    assert data["sklearn_local"] == sklearn.__version__
    assert "LƯU Ý" in data["note"]


def test_explain_rejects_non_string_and_oversized_text():
    assert client.post("/api/explain", json={"text": ["1 OR 1=1"]}).status_code == 400
    assert client.post("/api/explain", json={"text": "a" * 5000}).status_code == 400


def test_request_body_limit_rejects_oversized_json():
    response = client.post("/api/explain", json={"text": "a" * 70000})
    assert response.status_code == 413


def test_redirect_handler_blocks_non_loopback():
    handler = server.LoopbackRedirectHandler()
    with pytest.raises(urllib.error.URLError):
        handler.redirect_request(None, None, 302, "", {}, "http://evil.example/")
    request = urllib.request.Request("http://127.0.0.1:8081/")
    assert handler.redirect_request(request, None, 302, "", {},
                                    "http://127.0.0.1:8081/") is not None


def test_response_reader_caps_body():
    data, truncated = server._read_capped(io.BytesIO(b"x" * (server.MAX_RESPONSE_BYTES + 10)))
    assert len(data) == server.MAX_RESPONSE_BYTES and truncated is True


def test_result_state_maps_fetch_outcomes():
    assert server.result_state({"ok": True, "status": 403}) == "BLOCK"
    assert server.result_state({"ok": True, "status": 200}) == "ALLOW"
    assert server.result_state({"ok": True, "status": 500}) == "UPSTREAM_ERROR"
    assert server.result_state({"ok": False, "status": None}) == "UPSTREAM_ERROR"
    assert server.result_state({"ok": False, "status": None, "timeout": True}) == "TIMEOUT"


def test_model_artifact_is_hash_gated(monkeypatch):
    path = server.DEFAULT_MODEL_DIR / "model.joblib"
    if not path.is_file():
        pytest.skip("model artifact not present in this clone")
    assert server._verify_model(path)[0] is True
    monkeypatch.setattr(server, "MODEL_SHA256", "0" * 64)
    verified, problem = server._verify_model(path)
    assert verified is False and "mismatch" in problem


def test_static_page_has_custom_payload_inputs():
    text = client.get("/").text
    for marker in ('id="journey-query"', 'id="matrix-query"', 'id="xray-value"', 'src="app.js"'):
        assert marker in text
    js = client.get("/app.js").text
    assert "Tuỳ chỉnh — tự nhập payload" in js
    assert js.index('value="custom"') < js.index("presets.map")  # Tuỳ chỉnh đứng đầu dropdown preset


def _stage(state, evidence=None, **extra):
    stage = {"ran": True, "state": state, "evidence": evidence or fresh_meta()}
    stage.update(extra)
    return stage


def _classify_app(effect=True, status=200, evidence=None):
    return {"state": "OK", "http_status": status, "semantic_effect": effect,
            "evidence": evidence or fresh_meta()}


def test_classify_requires_verified_app_effect():
    request = {"path": "/product", "label": "malicious"}
    allowed = _stage("ALLOW")
    ml_allowed = _stage("ALLOW", label="benign", decision="allowed")
    assert server.classify(request, allowed, ml_allowed,
                           _classify_app(effect=False))["label"] == "pass_without_effect"
    assert server.classify(request, allowed, ml_allowed,
                           _classify_app(effect=True))["true_bypass"] is True
    blocked = server.classify(request, _stage("BLOCK", rule_ids=[921180]),
                              None, _classify_app(effect=True))
    assert blocked["blocked"] is True and blocked["true_bypass"] is False


def test_classify_does_not_require_evidence_for_a_block():
    # A 403 is its own evidence; a missing log line must not turn a block into
    # "unclear" or, worse, an allow.
    request = {"path": "/product", "label": "malicious"}
    blocked = server.classify(request, _stage("BLOCK", evidence={"status": "STALE_EVIDENCE"}),
                              None, _classify_app(effect=None))
    assert blocked["verdict"] == "blocked"


def test_classify_keeps_stage_state_and_marks_stale_evidence():
    request = {"path": "/product", "label": "malicious"}
    stale = {"status": "STALE_EVIDENCE", "correlation": "none", "timestamp_valid": False}
    result = server.classify(request, _stage("ALLOW"),
                             _stage("ALLOW", evidence=stale),
                             _classify_app(effect=True))
    assert result["verdict"] == "inconclusive"
    assert "ML evidence" in " ".join(result["reasons"])


def test_classify_custom_path_effect_is_not_called_bypass():
    request = {"path": "/other", "label": "malicious"}
    result = server.classify(request, _stage("ALLOW"), _stage("ALLOW"),
                             _classify_app(effect=True))
    assert result["label"] == "effect_without_bypass"
    assert result["true_bypass"] is False
    assert result["semantic_effect"] is True


def test_classify_attack_category_and_detection():
    request = {"path": "/search", "label": "malicious"}
    sqli = server.classify(request, _stage("ALLOW", rule_ids=[942100]), None,
                           _classify_app(effect=False))
    assert sqli["attack_category"] == "sqli" and sqli["detected"] is True
    xss = server.classify(request, _stage("ALLOW", rule_ids=[941100]), None,
                          _classify_app(effect=False))
    assert xss["attack_category"] == "xss" and xss["detected"] is True
    hpp = server.classify(request, _stage("ALLOW", rule_ids=[921180]), None,
                          _classify_app(effect=False))
    assert hpp["attack_category"] == "protocol-anomaly" and hpp["detected"] is False


def test_audit_record_extracts_anomaly_score_from_949110():
    entry = {"transaction": {
        "request": {"uri": "/product?id=1", "headers": {}},
        "messages": [{"message": "Inbound Anomaly Score Exceeded (Total Score: 5)",
                      "details": {"ruleId": 949110}}]}}
    record = server._audit_record(entry)
    assert record["rule_ids"] == [949110]
    assert record["anomaly_score"] == 5


def test_last_evidence_never_falls_back_to_another_request_id(tmp_path):
    log = tmp_path / "app.jsonl"
    old = {"timestamp": datetime.now(UTC).isoformat(),
           "raw_target": "/product?id=1", "semantic_effect": True,
           "request_id": "old"}
    log.write_text(json.dumps(old) + "\n", encoding="utf-8")
    since = time.time() - 2
    record, meta = server.last_evidence(log, "/product?id=1", request_id="new", since=since)
    assert record is None and meta["status"] == "STALE_EVIDENCE"
    record, meta = server.last_evidence(log, "/product?id=1", request_id="old", since=since)
    assert record is not None and meta["status"] == "FRESH"
    assert meta["correlation"] == "request_id"
    assert meta["source"] == "app.jsonl"


def test_last_evidence_requires_timestamp_for_request_id(tmp_path):
    log = tmp_path / "app.jsonl"
    log.write_text(json.dumps({"raw_target": "/product?id=1", "request_id": "r1"}) + "\n",
                   encoding="utf-8")
    record, meta = server.last_evidence(
        log, "/product?id=1", request_id="r1", since=time.time() - 30)
    assert record is None and meta["status"] == "INVALID_EVIDENCE"
