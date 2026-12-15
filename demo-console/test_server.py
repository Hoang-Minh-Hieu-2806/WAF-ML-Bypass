import json
import sys
import urllib.parse
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))

import server  # noqa: E402

client = TestClient(server.app)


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
    assert seen["headers"] == {"Host": "localhost"}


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
    shorter = {"transaction": {"request": {"uri": "/product?id=1"},
                               "messages": [{"details": {"ruleId": 100}}]}}
    longer = {"transaction": {"request": {"uri": "/product?id=1&id=2"},
                              "messages": [{"details": {"ruleId": 200}}]}}
    audit.write_text("\n".join(json.dumps(entry) for entry in (longer, shorter)), encoding="utf-8")
    assert server.last_audit_entry(audit, "/product?id=1")["rule_ids"] == [100]
    assert server.last_audit_entry(audit, "/product?id=1&id=2")["rule_ids"] == [200]


def test_allowlist_rejects_unknown_upstream():
    with pytest.raises(server.HTTPException) as exc:
        server.upstream("evil", "/")
    assert exc.value.status_code == 400


def test_redaction_removes_secret_values():
    assert "hunter2" not in server.redact("password=hunter2&user=alice")
    assert "[REDACTED]" in server.redact("password=hunter2")
    assert server.redact("laptop bag") == "laptop bag"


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


def test_replay_locked_rows_and_hash():
    data = client.get("/api/replay?run=RUN-A").json()
    assert data["rows_total"] == 111
    assert data["per_pl"] == {"1": 37, "2": 37, "3": 37}
    assert data["hash_match"] is True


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


def _fake_upstream(name, path):
    return {"ok": True, "status": 200, "body": '{"rows": []}', "headers": {}, "error": None}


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


def test_journey_stages_expose_real_elapsed_ms(monkeypatch):
    def fake_upstream(name, path):
        status = 403 if name == "crs" else 200
        return {"ok": True, "status": status, "body": '{"rows": []}', "headers": {},
                "error": None, "elapsed_ms": {"crs": 12.5, "app": 7.5}.get(name)}

    monkeypatch.setattr(server, "upstream", fake_upstream)
    data = client.post("/api/journey", json={"case_id": "hpp-mal-004", "mode": "hybrid"}).json()
    stages = {stage["id"]: stage for stage in data["stages"]}
    assert stages["client"]["elapsed_ms"] == 0.0  # không có network call trước WAF
    assert stages["crs"]["elapsed_ms"] == 12.5
    assert stages["app"]["elapsed_ms"] == 7.5
    # CRS chặn nên ML stage tồn tại nhưng không chạy, không có thời gian để báo
    assert stages["ml"]["detail"]["ran"] is False
    assert stages["ml"]["elapsed_ms"] is None


def test_journey_accepts_custom_payload(monkeypatch):
    monkeypatch.setattr(server, "upstream", _fake_upstream)
    response = client.post("/api/journey", json={"path": "/product", "query": "id=987654+x&id=987654", "mode": "hybrid"})
    assert response.status_code == 200
    data = response.json()
    assert data["request"]["case_id"] is None
    assert "id=987654" in data["request"]["raw_target"]


def test_xray_accepts_custom_param_and_value(monkeypatch):
    monkeypatch.setattr(server, "upstream", _fake_upstream)
    data = client.post("/api/xray", json={"param": "q", "value": "2+2", "duplicate_value": "5"}).json()
    assert data["blocks"]["single"]["request"] == "/product?q=2%2B2"
    assert "q=5" in data["blocks"]["duplicate"]["request"]
    no_duplicate = client.post("/api/xray", json={"param": "q", "value": "x", "duplicate_value": ""}).json()
    assert no_duplicate["blocks"]["duplicate"]["request"] == no_duplicate["blocks"]["single"]["request"]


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
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    import sklearn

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


def test_glossary_covers_report_terms():
    js = client.get("/app.js").text
    for term in ("detected", "blocked", "true_bypass", "pass_without_effect",
                 "anomaly_score", "paranoia_level", "degraded", "semantic_effect"):
        assert f"{term}:" in js, term
    html = client.get("/").text
    assert 'id="glossary-panel"' in html
    assert 'data-term="true_bypass"' in html


def test_static_page_has_custom_payload_inputs():
    text = client.get("/").text
    for marker in ('id="journey-query"', 'id="matrix-query"', 'id="xray-value"', 'app.js?v='):
        assert marker in text
    js = client.get("/app.js").text
    assert "Tuỳ chỉnh — tự nhập payload" in js
    assert js.index('value="custom"') < js.index("presets.map")  # Tuỳ chỉnh đứng đầu dropdown preset


def test_classify_requires_verified_app_effect():
    request = {"path": "/product", "label": "malicious"}
    allowed = {"http_status": 200, "rule_ids": []}
    ml_allowed = {"decision": "allowed", "label": "benign"}
    assert server.classify(request, allowed, ml_allowed,
                           {"semantic_effect": False})["label"] == "pass_without_effect"
    assert server.classify(request, allowed, ml_allowed,
                           {"semantic_effect": True})["true_bypass"] is True
    blocked = server.classify(request, {"http_status": 403, "rule_ids": [921180]},
                              None, {"semantic_effect": True})
    assert blocked["blocked"] is True and blocked["true_bypass"] is False
