"""Unit and live-contract tests for legacy and three-class ML-WAF models."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

import app as ml_app
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient
from train import _model_dir

BASE = "http://127.0.0.1:" + os.getenv("PORT", "5001")


def _http(method, path, payload=None):
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    request = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, response.read().decode("utf-8")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8")


class ScoreContract(unittest.TestCase):
    def test_health_and_score_contract(self):
        status, health_text = _http("GET", "/health")
        self.assertEqual(status, 200)
        health = json.loads(health_text)
        self.assertEqual(set(health), {"status", "model_version"})
        version = health["model_version"]
        for text in ("1 OR 1=1", "laptop bag", "admin' -- #", "<script>"):
            status, body_text = _http("POST", "/score", {"text": text})
            self.assertEqual(status, 200, text)
            body = json.loads(body_text)
            self.assertEqual(body["model_version"], version)
            if isinstance(body["score"], dict):
                self.assertEqual(set(body), {"label", "score", "model_version", "degraded"})
                self.assertIn(body["label"], {"benign", "sqli", "xss"})
                self.assertIsInstance(body["degraded"], bool)
                self.assertEqual(set(body["score"]), {"benign", "sqli", "xss"})
                self.assertAlmostEqual(sum(body["score"].values()), 1.0, places=4)
            else:
                self.assertEqual(set(body), {"label", "score", "model_version"})
                self.assertIn(body["label"], {"benign", "malicious"})
                self.assertGreaterEqual(body["score"], 0.0)
                self.assertLessEqual(body["score"], 1.0)

    def test_enforcement_allows_benign_and_blocks_sqli(self):
        with urllib.request.urlopen(BASE + "/search?q=laptop", timeout=10) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers["X-ML-Decision"], "allowed")
        with self.assertRaises(urllib.error.HTTPError) as blocked:
            urllib.request.urlopen(BASE + "/product?id=1%20OR%201%3D1", timeout=10)
        self.assertEqual(blocked.exception.code, 403)
        self.assertEqual(blocked.exception.headers["X-ML-Decision"], "blocked")


class PredictionAndPolicyTests(unittest.TestCase):
    def test_loaded_model_has_supported_class_schema(self):
        if ml_app._pipeline is None:
            self.skipTest("no local artifact loaded in this test process")
        classes = set(ml_app._pipeline.classes_)
        self.assertIn(classes, ({"benign", "malicious"}, {"benign", "sqli", "xss"}))
        self.assertEqual(ml_app._legacy_binary, classes == {"benign", "malicious"})

    def test_multiclass_attack_sum_policy(self):
        scores = {"benign": 0.48, "sqli": 0.27, "xss": 0.25}
        self.assertEqual(max(scores, key=scores.get), "benign")
        self.assertAlmostEqual(ml_app._attack_score(scores), 0.52)
        self.assertTrue(ml_app._decision("benign", scores))
        self.assertFalse(ml_app._decision("benign", {"benign": 0.51,
                                                       "sqli": 0.25, "xss": 0.24}))

    def test_legacy_binary_threshold_is_preserved(self):
        self.assertTrue(ml_app._decision("malicious", 0.5))
        self.assertFalse(ml_app._decision("benign", 0.499))

    def test_model_paths_are_separate_and_selectable(self):
        previous = os.environ.get("ML_MODEL_DIR")
        try:
            os.environ["ML_MODEL_DIR"] = "artifacts/v1.0"
            self.assertEqual(_model_dir(), Path("artifacts/v1.1"))
            os.environ["ML_MODEL_DIR"] = "artifacts/v1.1"
            self.assertEqual(_model_dir(), Path("artifacts/v1.1"))
        finally:
            if previous is None:
                os.environ.pop("ML_MODEL_DIR", None)
            else:
                os.environ["ML_MODEL_DIR"] = previous

    def test_three_class_fallback_labels_xss_and_sql(self):
        old_pipeline = ml_app._pipeline
        old_legacy = ml_app._legacy_binary
        try:
            ml_app._pipeline = None
            ml_app._legacy_binary = False
            xss_label, xss_scores = ml_app._predict("<script>alert(1)</script>")
            sql_label, sql_scores = ml_app._predict("1 UNION SELECT name")
            benign_label, benign_scores = ml_app._predict("price list laptop")
            self.assertEqual(xss_label, "xss")
            self.assertEqual(sql_label, "sqli")
            self.assertEqual(benign_label, "benign")
            self.assertTrue(all(abs(sum(scores.values()) - 1.0) < 1e-9
                                for scores in (xss_scores, sql_scores, benign_scores)))
        finally:
            ml_app._pipeline = old_pipeline
            ml_app._legacy_binary = old_legacy

    def test_score_text_preserves_duplicate_values_and_body(self):
        text = ml_app._score_text(b"id=1+OR+1%3D1&id=2",
                                  b"username=alice&password=lab-only",
                                  "application/x-www-form-urlencoded")
        self.assertEqual(text, "id=1 OR 1=1 id=2 username=alice password=lab-only")
        self.assertEqual(ml_app._score_text(b"", b'{"q":"x"}', "application/json"),
                         '{"q":"x"}')

    def test_evidence_text_and_body_redact_secrets(self):
        form = "application/x-www-form-urlencoded"
        self.assertIn("password=lab-only", ml_app._score_text(
            b"user=alice&password=lab-only", b"", form))
        self.assertIn("password=[REDACTED]", ml_app._evidence_text(
            b"user=alice&password=lab-only", b"", form))
        self.assertEqual(ml_app._evidence_body("password=lab-only", form),
                         "password=[REDACTED]")
        self.assertEqual(ml_app._evidence_text(b"", b'{"password":"lab-only"}',
                                               "application/json"), "[REDACTED]")
        self.assertEqual(ml_app._evidence_body('{"password":"lab-only"}',
                                              "application/json"), "[REDACTED]")


class FailClosedAndProxyTests(unittest.TestCase):
    def test_legacy_demo_page_is_removed(self):
        # F-03: the console replaces the old standalone ML page; no second demo surface.
        paths = {getattr(route, "path", None) for route in ml_app.app.routes}
        self.assertNotIn("/demo", paths)
        self.assertFalse(hasattr(ml_app, "DEMO_HTML"))

    def test_model_load_fails_closed_without_opt_in(self):
        cwd = str(Path(ml_app.__file__).resolve().parent)
        with tempfile.TemporaryDirectory() as directory:
            env = dict(os.environ, ML_MODEL_DIR=directory)
            env.pop("ML_ALLOW_DEGRADED", None)
            result = subprocess.run([sys.executable, "-c", "import app"], cwd=cwd, env=env,
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("RuntimeError", result.stderr)
            env["ML_ALLOW_DEGRADED"] = "1"
            result = subprocess.run([sys.executable, "-c", "import app"], cwd=cwd, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_health_degraded_is_503(self):
        original = ml_app._pipeline
        try:
            ml_app._pipeline = None
            response = ml_app.health()
            self.assertIsInstance(response, JSONResponse)
            self.assertEqual(response.status_code, 503)
            self.assertEqual(json.loads(response.body),
                             {"status": "ok", "model_version": ml_app.MODEL_VERSION})
        finally:
            ml_app._pipeline = original

    def test_health_loaded_is_200(self):
        if ml_app._pipeline is None:
            self.skipTest("no local artifact loaded in this test process")
        self.assertEqual(ml_app.health(),
                         {"status": "ok", "model_version": ml_app.MODEL_VERSION})

    def test_key_only_payload_scores_decoded_key(self):
        text = ml_app._score_text(b"%3Cscript%3Ealert(1)%3C%2Fscript%3E=x", b"", "")
        self.assertIn("<script>alert(1)</script>", text)
        self.assertTrue(text.endswith("=x"))

    def test_score_token_helper_is_exact_and_optional(self):
        previous = os.environ.get("ML_SCORE_TOKEN")
        try:
            os.environ.pop("ML_SCORE_TOKEN", None)
            self.assertTrue(ml_app._score_token_ok(None))
            os.environ["ML_SCORE_TOKEN"] = "s3cr3t"
            self.assertFalse(ml_app._score_token_ok(None))
            self.assertFalse(ml_app._score_token_ok("s3cr3t "))
            self.assertTrue(ml_app._score_token_ok("s3cr3t"))
        finally:
            if previous is None:
                os.environ.pop("ML_SCORE_TOKEN", None)
            else:
                os.environ["ML_SCORE_TOKEN"] = previous

    def test_score_token_enforced_over_http(self):
        previous = os.environ.get("ML_SCORE_TOKEN")
        with TestClient(ml_app.app) as client:
            try:
                os.environ.pop("ML_SCORE_TOKEN", None)
                self.assertEqual(client.post("/score", json={"text": "laptop"}).status_code, 200)
                os.environ["ML_SCORE_TOKEN"] = "s3cr3t"
                self.assertEqual(client.post("/score", json={"text": "laptop"}).status_code, 401)
                authorized = client.post("/score", json={"text": "laptop"},
                                         headers={"X-ML-Score-Token": "s3cr3t"})
                self.assertEqual(authorized.status_code, 200)
            finally:
                if previous is None:
                    os.environ.pop("ML_SCORE_TOKEN", None)
                else:
                    os.environ["ML_SCORE_TOKEN"] = previous

    def test_form_secret_values_are_redacted(self):
        body = "username=alice&password=hunter2&Token=abc&note=ok&pass%77ord=p"
        redacted = ml_app._redact_form_secrets(
            body, "application/x-www-form-urlencoded; charset=UTF-8")
        self.assertEqual(redacted, "username=alice&password=[REDACTED]&Token=[REDACTED]"
                                   "&note=ok&pass%77ord=[REDACTED]")
        self.assertEqual(ml_app._redact_form_secrets(body, "application/json"), body)

    def test_forward_preserves_duplicate_set_cookie_headers(self):
        originals = (ml_app._forward, ml_app._write_evidence, ml_app._predict)
        ml_app._write_evidence = lambda record: None
        ml_app._forward = lambda method, path, body, headers: (
            200, b"ok", [("Set-Cookie", "a=1"), ("Set-Cookie", "b=2"),
                         ("Content-Type", "text/plain")])
        ml_app._predict = lambda text: ("benign", {"benign": 0.9, "sqli": 0.05, "xss": 0.05})
        try:
            with TestClient(ml_app.app) as client:
                response = client.get("/probe")
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers.get_list("set-cookie"), ["a=1", "b=2"])
                self.assertEqual(response.headers["X-ML-Decision"], "allowed")
        finally:
            ml_app._forward, ml_app._write_evidence, ml_app._predict = originals


if __name__ == "__main__":
    unittest.main()
