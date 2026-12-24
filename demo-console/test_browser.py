"""Browser smoke tests for behaviours that source-string tests cannot catch (F-09/F-11/F-13/F-14/F-15).

Skipped when Playwright or its Chromium build is unavailable, so the no-Docker unit suite still runs anywhere.
"""
import json
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

import pytest

pytest.importorskip("playwright.sync_api")
from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent


def _free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@pytest.fixture(scope="module")
def base_url():
    port = _free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "server:app", "--host", "127.0.0.1",
         "--port", str(port), "--log-level", "error"],
        cwd=HERE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(100):
            try:
                urllib.request.urlopen(url + "/api/presets", timeout=0.5)
                break
            except OSError:
                time.sleep(0.1)
        else:
            pytest.skip("demo console did not start")
        yield url
    finally:
        proc.terminate()
        proc.wait(timeout=10)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=True)
        except Exception as exc:  # noqa: BLE001 - browser binary is optional locally/CI
            pytest.skip(f"chromium unavailable: {exc}")
        yield browser
        browser.close()


@pytest.fixture
def page(browser):
    page = browser.new_page()
    yield page
    page.close()


def journey_payload(blocked=False):
    verdict = "blocked" if blocked else "pass_without_effect"
    return {
        "request": {"method": "GET", "raw_target": "/search?q=laptop"},
        "stages": [
            {"id": "client", "title": "Client", "detail": "GET /search?q=laptop"},
            {"id": "crs", "title": "CRS", "detail": {
                "decision": "block" if blocked else "allow",
                "http_status": 403 if blocked else 200,
                "rule_ids": [942100] if blocked else [], "messages": [],
                "anomaly_score": 5 if blocked else None,
                "evidence": {"status": "FRESH", "correlation": "request_id",
                             "timestamp_valid": True, "source": "audit.log"}}},
            {"id": "app", "title": "App (direct, no WAF)", "detail": {
                "http_status": 200, "query": "SELECT id FROM users WHERE id = 1",
                "row_ids": [1, 2] if blocked else [1], "reference_row_ids": [1],
                "semantic_effect": blocked,
                "evidence": {"status": "FRESH", "correlation": "request_id",
                             "timestamp_valid": True, "source": "app.jsonl"}}},
        ],
        "classification": {
            "detected": blocked, "blocked": blocked, "true_bypass": False,
            "pass_without_effect": not blocked, "label": verdict, "verdict": verdict,
            "semantic_effect": blocked, "effect_hypothetical": blocked,
            "reasons": [], "conditions": {}},
    }


def replay_payload(url):
    technique = urllib.parse.parse_qs(urllib.parse.urlparse(url).query).get("technique", [""])[0]
    rows = [] if technique else [{
        "case_id": "hpp-mal-004", "pl": "1", "technique": "hpp", "label": "malicious",
        "outcome": "true_bypass", "detected": False, "true_bypass": True,
        "semantic_effect": True, "rule_ids": [921180]}]
    return {"rows_total": len(rows), "per_pl": {"1": len(rows)},
            "outcomes": {"true_bypass": len(rows)}, "techniques": ["hpp", "sqli"],
            "hash_match": True, "hash_source": "pinned", "source": "locked",
            "run": "RUN-A", "mode": "test", "rows": rows}


def test_presenter_first_step_runs_and_tabs_expose_aria(page, base_url):
    page.route("**/api/journey", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(journey_payload())))
    page.goto(base_url)
    page.wait_for_function("document.getElementById('mode-badge').textContent !== '…'")
    page.click("#tab-btn-presenter")
    page.wait_for_selector("#present-live .verdict")

    assert page.inner_text("#present-step") == "Bước 1/10"
    assert "1. Benign" in page.inner_text("#present-title")
    assert "pass_without_effect" in page.inner_text("#present-live")
    assert page.get_attribute("#tab-btn-presenter", "aria-selected") == "true"
    assert page.get_attribute("#tab-btn-journey", "aria-selected") == "false"
    assert page.get_attribute("#tab-presenter", "role") == "tabpanel"
    assert page.get_attribute("#journey-verdict", "aria-live") == "polite"
    assert page.eval_on_selector('meta[name="description"]', "el => el.content").startswith(
        "Local-only demo console")


def test_blocked_request_marks_direct_app_effect_hypothetical(page, base_url):
    page.route("**/api/journey", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(journey_payload(blocked=True))))
    page.goto(base_url)
    page.click("#tab-btn-journey")
    page.wait_for_selector("#journey-verdict .verdict.block")
    assert "CHỈ LÀ GIẢ THUYẾT" in page.inner_text("#journey-stages [data-stage='app']")


def test_matrix_fallback_and_technique_filter_auto_load(page, base_url):
    def replay(route):
        route.fulfill(status=200, content_type="application/json",
                      body=json.dumps(replay_payload(route.request.url)))

    page.route("**/api/matrix", lambda route: route.fulfill(
        status=200, content_type="application/json",
        body=json.dumps({"available": False, "reason": "demo override chưa chạy"})))
    page.route("**/api/replay?**", replay)
    page.route("**/api/journey", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(journey_payload())))
    page.goto(base_url)
    page.wait_for_function("document.getElementById('mode-badge').textContent !== '…'")

    page.click("#tab-btn-matrix")
    page.click("#matrix-run")
    page.wait_for_selector("#matrix-to-replay")
    with page.expect_request("**/api/replay?**") as first:
        page.click("#matrix-to-replay")
    assert "run=V1.19B%20CAND-B" in first.value.url
    assert page.get_attribute("#tab-btn-replay", "aria-selected") == "true"
    page.wait_for_function("document.querySelectorAll('#replay-tech option').length > 1")

    with page.expect_request(lambda request: "technique=hpp" in request.url):
        page.select_option("#replay-tech", "hpp")

    page.click("#tab-btn-journey")
    with page.expect_request("**/api/replay?**"):
        page.click("#mode-toggle")
    assert page.get_attribute("#tab-btn-replay", "aria-selected") == "true"


def test_adversarial_chart_has_legend_and_non_colour_encoding(page, base_url):
    seeds = [{"seed": f"seed-{index}", "initial_score": 0.9, "best_score": 0.4,
              "history": [{"round": 0, "best_score": 0.9}, {"round": 1, "best_score": 0.4}],
              "true_bypass_ml": 0, "true_bypass_hybrid": 0} for index in range(3)]
    page.route("**/api/adversarial", lambda route: route.fulfill(
        status=200, content_type="application/json",
        body=json.dumps({"available": True, "run_id": "test", "note": "test", "seeds": seeds})))
    page.goto(base_url)
    page.wait_for_function("document.getElementById('mode-badge').textContent !== '…'")
    page.click("#tab-btn-adversarial")
    page.click("#adv-load")
    page.wait_for_selector("#adv-chart svg")

    assert page.locator("#adv-chart .chart-key").count() == 3
    assert "●" in page.inner_text("#adv-chart .legend")
    dashes = page.eval_on_selector_all("#adv-chart polyline",
                                       "els => els.map(el => el.getAttribute('stroke-dasharray'))")
    assert dashes == ["", "7 4", "2 3"]


def test_overview_cards_open_and_run_step(page, base_url):
    page.route("**/api/journey", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(journey_payload())))
    page.goto(base_url)
    assert page.locator(".overview-card").count() == 7
    with page.expect_request("**/api/journey"):
        page.click('.overview-card[data-step="0"]')
    page.wait_for_selector("#journey-verdict .verdict.pwe")
    assert page.get_attribute("#tab-btn-journey", "aria-selected") == "true"
    assert page.input_value("#journey-preset") == "hpp-ben-001"


def test_pipeline_inconclusive_has_no_allow_or_bypass_tone(page, base_url):
    payload = journey_payload()
    payload["classification"].update(verdict="inconclusive", label="inconclusive",
                                     true_bypass=False, pass_without_effect=False,
                                     reasons=["CRS evidence stale"])
    payload["stages"][1]["detail"].update(state="UPSTREAM_ERROR", decision="error",
                                             evidence={"status": "STALE_EVIDENCE"})
    page.route("**/api/journey", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(payload)))
    page.goto(base_url)
    page.click("#tab-btn-journey")
    page.wait_for_selector("#journey-pipeline .pipeline-node")
    assert page.locator("#journey-pipeline .tone-allow, #journey-pipeline .tone-bypass").count() == 0
    assert page.locator("#journey-pipeline .pipeline-warning").count() == 1
    assert "CRS evidence stale" in page.inner_text("#journey-pipeline")
    assert "\u004b\u0068\u00f4\u006e\u0067" in page.inner_text("#journey-verdict")


def test_glossary_keys_and_keyboard_close(page, base_url):
    page.goto(base_url)
    keys = page.evaluate("Object.keys(GLOSSARY)")
    assert {"detected", "blocked", "true_bypass", "pass_without_effect",
                "inconclusive", "anomaly_score", "paranoia_level", "degraded",
                "protocol-anomaly", "semantic_effect"} <= set(keys)
    page.click("#glossary-open")
    assert page.locator("#glossary-panel").evaluate("el => el.open") is True
    assert page.locator(".glossary-row").count() >= 10
    page.keyboard.press("Escape")
    assert page.locator("#glossary-panel").evaluate("el => el.open") is False
    assert page.evaluate("document.activeElement.id") == "glossary-open"


def test_compare_two_pipelines_and_inconclusive_path(page, base_url):
    calls = []
    def respond(route):
        body = json.loads(route.request.post_data)
        calls.append(body["mode"])
        payload = journey_payload()
        if body["mode"] == "hybrid":
            payload["classification"].update(verdict="inconclusive", label="inconclusive",
                                              pass_without_effect=False, reasons=["ML unavailable"])
        route.fulfill(status=200, content_type="application/json", body=json.dumps(payload))
    page.route("**/api/journey", respond)
    page.goto(base_url)
    page.click("#tab-btn-journey")
    with page.expect_response(lambda response: "/api/journey" in response.url):
        page.click("#journey-compare")
    page.wait_for_selector("#compare-hybrid .pipeline-node")
    assert calls[-2:] == ["crs", "hybrid"]
    assert page.locator("#compare-crs .pipeline-node").count() == 5
    assert page.locator("#compare-hybrid .tone-allow").count() == 0
    assert "Insufficient evidence" in page.inner_text("#compare-summary")


def test_presenter_notes_dots_and_rapid_step_changes(page, base_url):
    page.route("**/api/journey", lambda route: route.fulfill(
        status=200, content_type="application/json", body=json.dumps(journey_payload())))
    page.goto(base_url)
    page.click("#tab-btn-presenter")
    page.wait_for_selector("#present-live .verdict")
    assert page.locator("#present-dots button").count() == 10
    assert page.inner_text("#present-note").strip()
    page.locator("#present-dots button").nth(2).click()
    page.locator("#present-dots button").nth(3).click()
    page.wait_for_function("document.querySelector('#present-step').textContent.includes('4/10')")
    assert page.locator('#present-dots button[aria-current="step"]').count() == 1
    assert page.locator('#present-dots button[aria-current="step"]').inner_text() == "4"
    page.wait_for_selector("#present-live .verdict")


def test_untrusted_input_is_escaped_in_all_interactive_views(page, base_url):
    evil = "<img src=x onerror=window.__xss=1>"
    def respond(route):
        path = urllib.parse.urlparse(route.request.url).path
        if path == "/api/journey":
            data = journey_payload()
            data["request"]["raw_target"] = evil
            data["stages"][0]["detail"] = evil
            data["stages"][1]["detail"]["messages"] = [{"id": evil, "message": evil}]
            data["stages"][2]["detail"]["query"] = evil
        elif path == "/api/xray":
            block = {"request": evil, "waf_sees": {"state": "ALLOW", "http_status": 200,
                     "rule_ids": [], "messages": [evil], "evidence": {"status": "FRESH"}},
                     "flask_sees": {"parsed_pairs": [["id", evil]], "parser": evil,
                                    "evidence": {"status": "FRESH"}},
                     "mysql_executes": {"query": evil, "row_ids": [1], "reference_row_ids": [1],
                                        "semantic_effect": False}}
            data = {"blocks": {"single": block, "duplicate": block},
                    "conclusion": {"duplication_changes_waf": False,
                    "duplication_changes_db_rows": False, "text": evil}}
        elif path == "/api/matrix":
            data = {"available": True, "request": evil, "cells": [{"pl": "PL1",
                    "crs_only": "allow", "ml_only": "block", "hybrid": "block",
                    "crs_status": 200, "ml_status": 403}]}
        else:
            data = {"available": False, "reason": evil}
        route.fulfill(status=200, content_type="application/json", body=json.dumps(data))
    page.route("**/api/journey", respond)
    page.route("**/api/xray", respond)
    page.route("**/api/matrix", respond)
    page.route("**/api/explain", respond)
    page.goto(base_url)
    for tab, fields, button in (
        ("journey", ("journey-path", "journey-query"), "journey-run"),
        ("xray", ("xray-param", "xray-value", "xray-duplicate"), "xray-run"),
        ("matrix", ("matrix-path", "matrix-query"), "matrix-run"),
        ("explain", ("explain-text",), "explain-run")):
        page.click(f"#tab-btn-{tab}")
        for field in fields:
            page.fill(f"#{field}", evil)
        with page.expect_response(f"**/api/{tab}"):
            page.click(f"#{button}")
    assert page.evaluate("window.__xss") is None
    assert page.locator("img[src=x]").count() == 0
