import sys
import urllib.parse
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent))

import server  # noqa: E402

client = TestClient(server.app)


def test_upstream_urls_are_loopback():
    for name, url in server.UPSTREAMS.items():
        assert urllib.parse.urlsplit(url).hostname in server.LOOPBACK, name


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
