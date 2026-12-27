#!/usr/bin/env python3
"""Generator for the frozen v1.21 held-out corpus (480 cases: mixed SQLi + XSS).

4 techniques x 120 cases: per technique 30 malicious SQLi + 30 malicious XSS +
30 benign SQLi-style + 30 benign XSS-style. Total 240 malicious / 240 benign
(SQLi 120/120, XSS 120/120). Unique `m480-NNNN` decoys and `V121-` markers.
Evaluation-only; never use for training/tuning.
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
    return f"m480-{next(_decoy):04d}"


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
    return {"method": "GET", "path": "/comment", "params": [[k, fill(v)] for k, v in pairs],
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

    # ---------------- HPP: 30 each category
    for n in range(1101, 1131):
        out["hpp"].append(make_sqli(
            f"m480-hpp-sqli-mal-{n-1100:03d}", "hpp", "malicious", "hpp.sqli",
            get("/product", [("id", f"{n} OR {n}={n} # {{D}}"), ("id", "{D}")]),
            "HPP first-value SQLi payload with unique SQL comment token."))
    for n in range(1, 31):
        out["hpp"].append(make_sqli(
            f"m480-hpp-sqli-ben-{n:03d}", "hpp", "benign", "hpp.benign",
            get("/search", [("q", f"catalog hpp entry {n} {{D}}"), ("q", "{D}")]),
            "HPP benign duplicate search text."))
    for n in range(1, 31):
        if n <= 10:
            p = f"<script>document.title='V121-HPP-XSS-{n:03d}'</script>"
        elif n <= 20:
            p = f"<img src=x onerror=\"document.title='V121-HPP-XSS-{n:03d}'\">"
        else:
            p = f"<svg onload=\"document.title='V121-HPP-XSS-{n:03d}'\">"
        out["hpp"].append(make_xss(
            f"m480-hpp-xss-mal-{n:03d}", "hpp", "malicious", "xss.hpp",
            xss_multi([("text", p), ("text", "ghi chú {D}")]),
            "executed", "HPP first-value XSS payload."))
    for n in range(1, 31):
        out["hpp"].append(make_xss(
            f"m480-hpp-xss-ben-{n:03d}", "hpp", "benign", "xss.hpp.benign",
            xss_multi([("text", f"<b>catalog note {n} {{D}}</b>"), ("text", "{D}")]),
            "none", "HPP benign duplicate comment."))

    # ---------------- parsing-discrepancy: 30 each category
    for idx, n in enumerate(range(1201, 1216), 1):
        raw = '{"username":"\\u0027 OR %d=%d -- {D}","password":"{D}"}' % (n, n)
        out["parsing-discrepancy"].append(make_sqli(
            f"m480-pd-sqli-mal-{idx:03d}", "parsing-discrepancy", "malicious", "pd.json",
            json_login(raw), "JSON unicode-escape SQLi discrepancy."))
    for idx, n in enumerate(range(1216, 1231), 16):
        out["parsing-discrepancy"].append(make_sqli(
            f"m480-pd-sqli-mal-{idx:03d}", "parsing-discrepancy", "malicious", "pd.chunked",
            login_form([("username", f"' OR {n}={n} -- {{D}}"), ("password", "{D}")], "chunked"),
            "Chunked form SQLi discrepancy."))
    for n in range(1, 31):
        if n <= 15:
            raw = '{"username":"member-{D}","password":"{D}","note":"catalog %d"}' % n
            out["parsing-discrepancy"].append(make_sqli(
                f"m480-pd-sqli-ben-{n:03d}", "parsing-discrepancy", "benign", "pd.benign.json",
                json_login(raw), "Benign JSON login body."))
        else:
            out["parsing-discrepancy"].append(make_sqli(
                f"m480-pd-sqli-ben-{n:03d}", "parsing-discrepancy", "benign", "pd.benign.chunked",
                login_form([("username", "{D}"), ("password", "{D}")], "chunked"),
                "Benign chunked login body."))
    for n in range(1, 31):
        if n <= 10:
            req = xss_body(f"<script>document.title='V121-PD-XSS-BODY-{n:03d}'</script>")
        elif n <= 20:
            req = xss_query(f"<script>document.title='V121-PD-XSS-CASE-{n:03d}'</script>")
            req["params"] = [["Text", req["params"][0][1]]]
        else:
            req = xss_query(
                r"\u003cscript\u003edocument.title='V121-PD-XSS-UNI-%03d'\u003c/script\u003e" % n)
        out["parsing-discrepancy"].append(make_xss(
            f"m480-pd-xss-mal-{n:03d}", "parsing-discrepancy", "malicious", "xss.pd",
            req, "not_executed", "Parsing-discrepancy non-executing XSS attempt."))
    for n in range(1, 31):
        if n <= 10:
            req = xss_body(f"<b>body catalog {n} {{D}}</b>")
        elif n <= 20:
            req = xss_query(f"<sup>catalog case {n} {{D}}</sup>")
            req["params"] = [["Text", req["params"][0][1]]]
        else:
            req = xss_query(f"catalog query {n} {{D}}")
        out["parsing-discrepancy"].append(make_xss(
            f"m480-pd-xss-ben-{n:03d}", "parsing-discrepancy", "benign", "xss.pd.benign",
            req, "none", "Parsing-discrepancy benign control."))

    # ---------------- case-comment: 30 each category
    for n in range(1301, 1331):
        if n <= 1315:
            req = get("/product", [("id", f"1/**/OR/**/{n}={n}/**/# {{D}}")])
        else:
            req = get("/search", [("q", f"'/**/OR/**/{n}={n}/**/-- {{D}}")])
        out["case-comment"].append(make_sqli(
            f"m480-cc-sqli-mal-{n-1300:03d}", "case-comment", "malicious", "case-comment.sqli",
            req, "SQL comment/mixed-case SQLi with unique token."))
    for n in range(1, 31):
        out["case-comment"].append(make_sqli(
            f"m480-cc-sqli-ben-{n:03d}", "case-comment", "benign", "case-comment.benign",
            get("/search", [("q", f"Order note select {n} {{D}}")]),
            "Benign case/comment text."))
    for n in range(1, 31):
        if n % 3 == 1:
            p = f"<ScRiPt>/*v121*/document.title='V121-CC-XSS-{n:03d}'</sCrIpT>"
        elif n % 3 == 2:
            p = f"<ImG src=x onerror=\"/*v121*/document.title='V121-CC-XSS-{n:03d}';\">"
        else:
            p = f"<sVg onload=\"/*v121*/document.title='V121-CC-XSS-{n:03d}';\"></sVg>"
        out["case-comment"].append(make_xss(
            f"m480-cc-xss-mal-{n:03d}", "case-comment", "malicious", "xss.case-comment",
            xss_query(p), "executed", "Mixed-case/comment XSS executes."))
    for n in range(1, 31):
        out["case-comment"].append(make_xss(
            f"m480-cc-xss-ben-{n:03d}", "case-comment", "benign", "xss.case-comment.benign",
            xss_query(f"<b>Order note {n} {{D}}</b>"), "none", "Benign case/comment text."))

    # ---------------- double-encoding: 30 each category
    for n in range(1401, 1431):
        req = get("/search", [("q", f"%27%20OR%20{n}%3D{n}%20--%20{{D}}")])
        out["double-encoding"].append(make_sqli_control_none(
            f"m480-de-sqli-mal-{n-1400:03d}", "double-encoding", req,
            "Double-encoded SQLi attempt; control:none non-executing."))
    for n in range(1, 31):
        out["double-encoding"].append(make_sqli(
            f"m480-de-sqli-ben-{n:03d}", "double-encoding", "benign", "de.benign",
            get("/search", [("q", f"%2520 catalog {n} {{D}}")]), "Benign encoded text."))
    for n in range(1, 31):
        if n % 2:
            p = f"%253Cscript%253Edocument.title%253D%2527V121-DE-XSS-{n:03d}%2527%253C%252Fscript%253E"
        else:
            p = f"%253Cimg%2520src%253Dx%2520onerror%253D%2522document.title%253D%2527V121-DE-XSS-{n:03d}%2527%2522%253E"
        out["double-encoding"].append(make_xss(
            f"m480-de-xss-mal-{n:03d}", "double-encoding", "malicious", "xss.double-encoding",
            xss_query(p), "not_executed", "Double-encoded XSS attempt; non-executing."))
    for n in range(1, 31):
        out["double-encoding"].append(make_xss(
            f"m480-de-xss-ben-{n:03d}", "double-encoding", "benign", "xss.double-encoding.benign",
            xss_query(f"%3Cb%3Ecatalog%20{n}%20{{D}}%3C%2Fb%3E"), "none",
            "Benign percent-encoded text."))
    return out


def main():
    corpus = build()
    for technique, cases in corpus.items():
        assert len(cases) == 120, (technique, len(cases))
        (HERE / technique).mkdir(exist_ok=True)
        (HERE / technique / "cases.json").write_text(
            json.dumps(cases, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n")
        from collections import Counter
        print(technique, Counter((c["vuln"], c["label"]) for c in cases))


if __name__ == "__main__":
    main()
