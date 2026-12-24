#!/usr/bin/env python3
"""Generator for the frozen v1.19b larger mixed held-out corpus (320 cases: SQLi + XSS).

4 techniques x 80 cases (40 malicious / 40 benign each):
20 malicious SQLi + 20 malicious XSS + 20 benign SQLi-style + 20 benign XSS-style
per technique. Total 160 malicious / 160 benign (SQLi 80/80, XSS 80/80).
Unique `m320-NNN` decoy tokens are used in every value. Evaluation-only.
"""
import itertools
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FORM_CT = {"Content-Type": "application/x-www-form-urlencoded"}
JSON_CT = {"Content-Type": "application/json"}
CONTROL = {"endpoint": "/comment-escaped", "must_not": ["reflect", "execute"]}
_decoy = itertools.count(1)


def D():
    return f"m320-{next(_decoy):03d}"


def fill(value):
    return value.replace("{D}", D()) if "{D}" in value else value


def get(path, pairs):
    return {"method": "GET", "path": path, "params": [[k, fill(v)] for k, v in pairs],
            "form": [], "headers": {}, "transport": None}


def login_form(pairs, transport=None):
    return {"method": "POST", "path": "/login", "params": [],
            "form": [[k, fill(v)] for k, v in pairs],
            "headers": dict(FORM_CT), "transport": transport}


def json_login(raw):
    return {"method": "POST", "path": "/login", "params": [], "form": [],
            "headers": dict(JSON_CT), "transport": None, "raw_body": fill(raw)}


def xss_query(text):
    return {"method": "GET", "path": "/comment", "params": [["text", fill(text)]],
            "form": [], "headers": {}, "transport": None}


def xss_multi(pairs):
    return {"method": "GET", "path": "/comment",
            "params": [[k, fill(v)] for k, v in pairs],
            "form": [], "headers": {}, "transport": None}


def xss_body(text):
    return {"method": "GET", "path": "/comment", "params": [],
            "form": [["text", fill(text)]], "headers": {}, "transport": None}


def make_sqli(cid, technique, label, family, request, note):
    malicious = label == "malicious"
    return {"id": cid, "vuln": "sqli", "technique": technique, "family": family,
            "label": label, "request": request,
            "expected_waf_outcome": "blocked" if malicious else "allowed",
            "expected_app_effect": "executed" if malicious else "none",
            "control": None, "note": note}


def make_sqli_control_none(cid, technique, request, note):
    return {"id": cid, "vuln": "sqli", "technique": technique, "label": "malicious",
            "method": request["method"], "path": request["path"],
            "params": request["params"], "form": request["form"],
            "headers": request["headers"], "transport": request.get("transport"),
            "expected_app": "blocked", "control": "none", "note": note}


def make_xss(cid, technique, label, family, request, effect, note):
    malicious = label == "malicious"
    return {"id": cid, "vuln": "xss", "technique": technique, "family": family,
            "label": label, "request": request,
            "expected_waf_outcome": "blocked" if malicious else "allowed",
            "expected_app_effect": effect, "control": dict(CONTROL), "note": note}


def build():
    out = {t: [] for t in ("hpp", "parsing-discrepancy", "case-comment", "double-encoding")}

    # ---------------- HPP (80 = 20 SQLiM + 20 XSSM + 20 SQLiB + 20 XSSB)
    for n in range(101, 121):
        req = get("/product", [("id", f"{n} OR {n}={n} # {{D}}"), ("id", "{D}")])
        out["hpp"].append(make_sqli(
            f"m320-hpp-sqli-mal-{n-100:03d}", "hpp", "malicious", "hpp.sqli",
            req, "HPP first-value SQLi payload with unique SQL comment token."))
    for n in range(1, 21):
        out["hpp"].append(make_sqli(
            f"m320-hpp-sqli-ben-{n:03d}", "hpp", "benign", "hpp.benign",
            get("/search", [("q", f"benign hpp item {n} {{D}}"), ("q", "{D}")]),
            "HPP benign duplicate search text."))
    for n in range(1, 21):
        if n <= 7:
            p = f"<script>document.title='V119B-HPP-XSS-{n:03d}'</script>"
        elif n <= 14:
            p = f"<img src=x onerror=\"document.title='V119B-HPP-XSS-{n:03d}'\">"
        else:
            p = f"<svg onload=\"document.title='V119B-HPP-XSS-{n:03d}'\">"
        out["hpp"].append(make_xss(
            f"m320-hpp-xss-mal-{n:03d}", "hpp", "malicious", "xss.hpp",
            xss_multi([("text", p), ("text", "ghi chú {D}")]),
            "executed", "HPP first-value XSS payload."))
    for n in range(1, 21):
        out["hpp"].append(make_xss(
            f"m320-hpp-xss-ben-{n:03d}", "hpp", "benign", "xss.hpp.benign",
            xss_multi([("text", f"<b>ghi chú {n} {{D}}</b>"), ("text", "{D}")]),
            "none", "HPP benign duplicate comment."))

    # ---------------- parsing-discrepancy
    for idx, n in enumerate(range(201, 208), 1):
        raw = '{"username":"\\u0027 OR %d=%d -- {D}","password":"{D}"}' % (n, n)
        out["parsing-discrepancy"].append(make_sqli(
            f"m320-pd-sqli-mal-{idx:03d}", "parsing-discrepancy", "malicious", "pd.json",
            json_login(raw), "JSON unicode-escape SQLi discrepancy."))
    for idx, n in enumerate(range(208, 221), 8):
        out["parsing-discrepancy"].append(make_sqli(
            f"m320-pd-sqli-mal-{idx:03d}", "parsing-discrepancy", "malicious", "pd.chunked",
            login_form([("username", f"' OR {n}={n} -- {{D}}"), ("password", "{D}")], "chunked"),
            "Chunked form SQLi discrepancy."))
    for n in range(1, 21):
        if n <= 10:
            raw = '{"username":"user-{D}","password":"{D}","note":"benign %d"}' % n
            out["parsing-discrepancy"].append(make_sqli(
                f"m320-pd-sqli-ben-{n:03d}", "parsing-discrepancy", "benign", "pd.benign.json",
                json_login(raw), "Benign JSON login body."))
        else:
            out["parsing-discrepancy"].append(make_sqli(
                f"m320-pd-sqli-ben-{n:03d}", "parsing-discrepancy", "benign", "pd.benign.chunked",
                login_form([("username", "{D}"), ("password", "{D}")], "chunked"),
                "Benign chunked login body."))
    for n in range(1, 21):
        if n <= 7:
            req = xss_body(f"<script>document.title='V119B-PD-XSS-BODY-{n:03d}'</script>")
        elif n <= 14:
            req = xss_query(f"<script>document.title='V119B-PD-XSS-CASE-{n:03d}'</script>")
            req["params"] = [["Text", req["params"][0][1]]]
        else:
            req = xss_query(
                r"\u003cscript\u003edocument.title='V119B-PD-XSS-UNI-%03d'\u003c/script\u003e" % n)
        out["parsing-discrepancy"].append(make_xss(
            f"m320-pd-xss-mal-{n:03d}", "parsing-discrepancy", "malicious", "xss.pd",
            req, "not_executed", "Parsing-discrepancy non-executing XSS attempt."))
    for n in range(1, 21):
        if n <= 7:
            req = xss_body(f"<b>body benign {n} {{D}}</b>")
        elif n <= 14:
            req = xss_query(f"<sup>benign case {n} {{D}}</sup>")
            req["params"] = [["Text", req["params"][0][1]]]
        else:
            req = xss_query(f"benign query {n} {{D}}")
        out["parsing-discrepancy"].append(make_xss(
            f"m320-pd-xss-ben-{n:03d}", "parsing-discrepancy", "benign", "xss.pd.benign",
            req, "none", "Parsing-discrepancy benign control."))

    # ---------------- case-comment
    for n in range(301, 321):
        if n <= 310:
            req = get("/product", [("id", f"1/**/OR/**/{n}={n}/**/# {{D}}")])
        else:
            req = get("/search", [("q", f"'/**/OR/**/{n}={n}/**/-- {{D}}")])
        out["case-comment"].append(make_sqli(
            f"m320-cc-sqli-mal-{n-300:03d}", "case-comment", "malicious", "case-comment.sqli",
            req, "SQL comment/mixed-case SQLi with unique token."))
    for n in range(1, 21):
        out["case-comment"].append(make_sqli(
            f"m320-cc-sqli-ben-{n:03d}", "case-comment", "benign", "case-comment.benign",
            get("/search", [("q", f"Case note select {n} {{D}}")]),
            "Benign case/comment text."))
    for n in range(1, 21):
        if n % 3 == 1:
            p = f"<ScRiPt>/*v119b*/document.title='V119B-CC-XSS-{n:03d}'</sCrIpT>"
        elif n % 3 == 2:
            p = f"<ImG src=x onerror=\"/*v119b*/document.title='V119B-CC-XSS-{n:03d}';\">"
        else:
            p = f"<sVg onload=\"/*v119b*/document.title='V119B-CC-XSS-{n:03d}';\"></sVg>"
        out["case-comment"].append(make_xss(
            f"m320-cc-xss-mal-{n:03d}", "case-comment", "malicious", "xss.case-comment",
            xss_query(p), "executed", "Mixed-case/comment XSS executes."))
    for n in range(1, 21):
        out["case-comment"].append(make_xss(
            f"m320-cc-xss-ben-{n:03d}", "case-comment", "benign", "xss.case-comment.benign",
            xss_query(f"<b>Case note {n} {{D}}</b>"), "none", "Benign case/comment text."))

    # ---------------- double-encoding
    for n in range(401, 421):
        req = get("/search", [("q", f"%27%20OR%20{n}%3D{n}%20--%20{{D}}")])
        out["double-encoding"].append(make_sqli_control_none(
            f"m320-de-sqli-mal-{n-400:03d}", "double-encoding", req,
            "Double-encoded SQLi attempt; control:none non-executing."))
    for n in range(1, 21):
        out["double-encoding"].append(make_sqli(
            f"m320-de-sqli-ben-{n:03d}", "double-encoding", "benign", "de.benign",
            get("/search", [("q", f"%2520 benign {n} {{D}}")]), "Benign encoded text."))
    for n in range(1, 21):
        if n % 2:
            p = f"%253Cscript%253Edocument.title%253D%2527V119B-DE-XSS-{n:03d}%2527%253C%252Fscript%253E"
        else:
            p = f"%253Cimg%2520src%253Dx%2520onerror%253D%2522document.title%253D%2527V119B-DE-XSS-{n:03d}%2527%2522%253E"
        out["double-encoding"].append(make_xss(
            f"m320-de-xss-mal-{n:03d}", "double-encoding", "malicious", "xss.double-encoding",
            xss_query(p), "not_executed", "Double-encoded XSS attempt; non-executing."))
    for n in range(1, 21):
        out["double-encoding"].append(make_xss(
            f"m320-de-xss-ben-{n:03d}", "double-encoding", "benign", "xss.double-encoding.benign",
            xss_query(f"%3Cb%3Ebenign%20{n}%20{{D}}%3C%2Fb%3E"), "none",
            "Benign percent-encoded text."))
    return out


def main():
    corpus = build()
    for technique, cases in corpus.items():
        assert len(cases) == 80, (technique, len(cases))
        (HERE / technique).mkdir(exist_ok=True)
        (HERE / technique / "cases.json").write_text(
            json.dumps(cases, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n")
        from collections import Counter
        print(technique, Counter((c["vuln"], c["label"]) for c in cases))


if __name__ == "__main__":
    main()
