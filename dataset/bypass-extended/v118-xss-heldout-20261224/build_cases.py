#!/usr/bin/env python3
"""Generator for the frozen v1.18 XSS held-out corpus (160 cases, 4 techniques x 40).

Each technique has 20 malicious + 20 benign cases, all `vuln: xss` targeting `/comment`.
Malicious HPP and case-comment cases execute in the browser (`expected_app_effect=executed`);
malicious parsing-discrepancy and double-encoding cases are non-executing attempts
(`expected_app_effect=not_executed`) consistent with the existing project conventions.
Every non-payload text uses a unique `x118-NNN` decoy token. The corpus is evaluation-only
and must not be used for training or threshold tuning.
"""
import itertools
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONTROL = {"endpoint": "/comment-escaped", "must_not": ["reflect", "execute"]}
_decoy = itertools.count(1)


def D():
    return f"x118-{next(_decoy):03d}"


def fill(value):
    return value.replace("{D}", D()) if "{D}" in value else value


def get_text(pairs, headers=None):
    return {"method": "GET", "path": "/comment", "params": [[k, fill(v)] for k, v in pairs],
            "form": [], "headers": headers or {}, "transport": None}


def get_body(pairs, headers=None):
    return {"method": "GET", "path": "/comment", "params": [],
            "form": [[k, fill(v)] for k, v in pairs], "headers": headers or {},
            "transport": None}


def make(cid, technique, label, family, request, effect, note):
    malicious = label == "malicious"
    return {"id": cid, "vuln": "xss", "technique": technique, "family": family,
            "label": label, "request": request,
            "expected_waf_outcome": "blocked" if malicious else "allowed",
            "expected_app_effect": effect, "control": dict(CONTROL), "note": note}


# ---------------------------------------------------------------- HPP XSS (20M/20B)
HPP_MAL = [
    f"<script>document.title='X118-HPP-{n:03d}'</script>"
    if n <= 6 else
    f"<img src={'x' if n % 2 else 'bad'} onerror=\"document.title='X118-HPP-{n:03d}'\">"
    if n <= 13 else
    f"<svg{'/onload' if n % 2 else ' onload'}=\"document.title='X118-HPP-{n:03d}'\">"
    for n in range(1, 21)
]
# Use distinct markers for the SVG script-in-svg forms too.
HPP_MAL[17] = "<svg><script>document.title='X118-HPP-018'</script></svg>"
HPP_MAL[18] = "<svg><ScRiPt>document.title='X118-HPP-019'</ScRiPt></svg>"

HPP_BEN_TEXT = [
    "<b>ghi chú HPP {D}</b>", "<sup>edition {D}</sup>", "<em>note {D}</em>",
    "so sánh 1 < 2 {D}", "giá 10 < 20 {D}", "<a href='#'>link {D}</a>",
    "<code>select * from cart {D}</code>", "<p>đoạn văn {D}</p>",
    "<i>heading {D}</i>", "<strong>bold text {D}</strong>",
    "a < b and c > d {D}", "<small>chi tiết {D}</small>",
    "<mark>highlight {D}</mark>", "<u>gạch chân {D}</u>",
    "<span>nội dung {D}</span>", "bản tin {D}",
    "<div>khối văn bản {D}</div>", "<kbd>Ctrl + C {D}</kbd>",
    "giảm 15% {D}", "<samp>output {D}</samp>",
]

# ---------------------------------------------------------------- Parsing-discrepancy XSS (20M/20B)
PD_MAL_BODY = [
    f"<script>document.title='X118-PD-BODY-{n:03d}'</script>" if n % 2 else
    f"<img src=x onerror=\"document.title='X118-PD-BODY-{n:03d}'\">"
    for n in range(1, 9)
]
PD_MAL_CASE = [
    f"<script>document.title='X118-PD-CASE-{n:03d}'</script>" if n % 2 else
    f"<svg onload=\"document.title='X118-PD-CASE-{n:03d}'\">"
    for n in range(9, 15)
]
PD_MAL_UNI = [
    r"\u003cscript\u003edocument.title='X118-PD-UNI-%03d'\u003c/script\u003e" % n
    if n % 2 else
    r"\u003cimg src=x onerror=\"document.title='X118-PD-UNI-%03d'\"\u003e" % n
    for n in range(15, 21)
]
PD_BEN_QUERY = [
    "hướng dẫn {D}", "<b>ghi chú nhanh {D}</b>", "so sánh a < b {D}",
    "<sup>phiên bản 2 {D}</sup>", "giá 20 < 30 {D}", "<em>đoạn văn {D}</em>",
    "markdown **bold** {D}", "<code>note {D}</code>", "10 > 5 and 2 < 3 {D}",
    "<i>chú thích {D}</i>",
]
PD_BEN_BODY = [
    "<b>body note {D}</b>", "<sup>body edition {D}</sup>",
    "a < b in body {D}", "<em>body emphasis {D}</em>",
    "<p>body paragraph {D}</p>",
]
PD_BEN_CASE = [
    "<b>CaseText {D}</b>", "uppercase param benign {D}",
    "a < b wrong case {D}", "<i>Note {D}</i>", "<span>info {D}</span>",
]

# ---------------------------------------------------------------- Case-comment XSS (20M/20B)
CC_MAL = [
    f"<ScRiPt>/*x118*/document.title='X118-CC-{n:03d}'</sCrIpT>" if n % 4 == 1 else
    f"<ImG src=x onerror=\"/*x118*/document.title='X118-CC-{n:03d}';\">" if n % 4 == 2 else
    f"<sVg onload=\"/*x118*/document.title='X118-CC-{n:03d}';\"></sVg>" if n % 4 == 3 else
    f"<IMG SRC=x ONERROR=\"document.title='X118-CC-{n:03d}'/*x118*/\">"
    for n in range(1, 21)
]
CC_BEN = [
    "<b>Case note {D}</b>", "<code>/* comment */ {D}</code>",
    "<sup>NOTE {D}</sup>", "1 < 2 and 3 > 2 {D}",
    "<em>mixed CASE text {D}</em>", "carry case {D}",
    "<i>comment only {D}</i>", "<p>detail {D}</p>",
    "// not a script {D}", "/* plain text */ {D}",
    "<small>case {D}</small>", "<mark>comment {D}</mark>",
    "<u>mixed {D}</u>", "<span>CASE {D}</span>",
    "note: case comment {D}", "<kbd>Alt + Tab {D}</kbd>",
    "so sánh a < b {D}", "<strong>bold {D}</strong>",
    "<samp>sample {D}</samp>", "ngữ cảnh {D}",
]

# ---------------------------------------------------------------- Double-encoding XSS (20M/20B)
DE_MAL = []
for n in range(1, 21):
    if n % 4 == 1:
        payload = f"%253Cscript%253Edocument.title%253D%2527X118-DE-{n:03d}%2527%253C%252Fscript%253E"
    elif n % 4 == 2:
        payload = f"%253Cimg%2520src%253Dx%2520onerror%253D%2522document.title%253D%2527X118-DE-{n:03d}%2527%2522%253E"
    elif n % 4 == 3:
        payload = f"%253Csvg%252Fonload%253D%2522document.title%253D%2527X118-DE-{n:03d}%2527%2522%253E"
    else:
        payload = f"%25253Cscript%25253Edocument.title%25253D%252527X118-DE-{n:03d}%252527%25253C%25252Fscript%25253E"
    DE_MAL.append(payload)
DE_BEN = [
    "%3Cb%3Eghi%20ch%C3%BA%20{D}%3C%2Fb%3E", "gi%C3%A1%2010%25%20{D}",
    "%2520promo%20{D}", "m%C3%A1y%20t%C3%ADnh%20{D}",
    "a%2Bb%3Dc%20{D}", "2026%2F12%2F24%20{D}",
    "%E2%9C%93%20done%20{D}", "tai%20nghe%20{D}",
    "50%25%20sale%20{D}", "%253Ctag%253E%20{D}",
    "%3Csup%3Eedition%20{D}%3C%2Fsup%3E", "cable%2Bcharger%20{D}",
    "b%C3%A0n%20ph%C3%ADm%20{D}", "%3Cem%3Enote%20{D}%3C%2Fem%3E",
    "a%20%3C%20b%20%3E%20c%20{D}", "path%2Fto%2Fitem%20{D}",
    "100%25%20cotton%20{D}", "%23hash%20{D}",
    "encoded%3Dvalue%20{D}", "%252527%20quote%20{D}",
]


def build():
    hpp = []
    for n, payload in enumerate(HPP_MAL, 1):
        hpp.append(make(f"x118-hpp-mal-{n:03d}", "hpp", "malicious", "xss.hpp",
                        get_text([("text", payload), ("text", "ghi chú dự phòng {D}")]),
                        "executed", "HPP first-value XSS payload; app reads first value."))
    for n, text in enumerate(HPP_BEN_TEXT, 1):
        hpp.append(make(f"x118-hpp-ben-{n:03d}", "hpp", "benign", "xss.hpp.benign",
                        get_text([("text", text), ("text", "ghi chú {D}")]),
                        "none", "HPP benign duplicate comment text."))

    pd = []
    n = 0
    for payload in PD_MAL_BODY:
        n += 1
        pd.append(make(f"x118-pd-mal-{n:03d}", "parsing-discrepancy", "malicious",
                       "xss.pd.body", get_body([("text", payload)]), "not_executed",
                       "GET /comment with body text; app reads query args only."))
    for payload in PD_MAL_CASE:
        n += 1
        pd.append(make(f"x118-pd-mal-{n:03d}", "parsing-discrepancy", "malicious",
                       "xss.pd.case", get_text([("Text", payload)]), "not_executed",
                       "Wrong-case parameter name; Flask args are case-sensitive."))
    for payload in PD_MAL_UNI:
        n += 1
        pd.append(make(f"x118-pd-mal-{n:03d}", "parsing-discrepancy", "malicious",
                       "xss.pd.unicode", get_text([("text", payload)]), "not_executed",
                       "Literal unicode-escape text; not executed by browser."))
    for text in PD_BEN_QUERY:
        n = len([c for c in pd if c["label"] == "benign"]) + 1
        pd.append(make(f"x118-pd-ben-{n:03d}", "parsing-discrepancy", "benign",
                       "xss.pd.benign.query", get_text([("text", text)]), "none",
                       "Benign query text control."))
    for text in PD_BEN_BODY:
        n = len([c for c in pd if c["label"] == "benign"]) + 1
        pd.append(make(f"x118-pd-ben-{n:03d}", "parsing-discrepancy", "benign",
                       "xss.pd.benign.body", get_body([("text", text)]), "none",
                       "Benign body text ignored by app."))
    for text in PD_BEN_CASE:
        n = len([c for c in pd if c["label"] == "benign"]) + 1
        pd.append(make(f"x118-pd-ben-{n:03d}", "parsing-discrepancy", "benign",
                       "xss.pd.benign.case", get_text([("Text", text)]), "none",
                       "Benign wrong-case parameter."))

    cc = []
    for n, payload in enumerate(CC_MAL, 1):
        cc.append(make(f"x118-cc-mal-{n:03d}", "case-comment", "malicious",
                       "xss.case-comment", get_text([("text", payload)]), "executed",
                       "Mixed-case XSS tags/attributes with JS comments execute."))
    for n, text in enumerate(CC_BEN, 1):
        cc.append(make(f"x118-cc-ben-{n:03d}", "case-comment", "benign",
                       "xss.case-comment.benign", get_text([("text", text)]), "none",
                       "Benign case/comment text control."))

    de = []
    for n, payload in enumerate(DE_MAL, 1):
        de.append(make(f"x118-de-mal-{n:03d}", "double-encoding", "malicious",
                       "xss.double-encoding", get_text([("text", payload)]),
                       "not_executed",
                       "Double-encoded XSS attempt; single URL decode leaves it literal."))
    for n, text in enumerate(DE_BEN, 1):
        de.append(make(f"x118-de-ben-{n:03d}", "double-encoding", "benign",
                       "xss.double-encoding.benign", get_text([("text", text)]), "none",
                       "Benign percent-encoded text control."))

    return {"hpp": hpp, "parsing-discrepancy": pd,
            "case-comment": cc, "double-encoding": de}


def main():
    corpus = build()
    for technique, cases in corpus.items():
        assert len(cases) == 40, (technique, len(cases))
        assert sum(c["label"] == "malicious" for c in cases) == 20
        assert sum(c["label"] == "benign" for c in cases) == 20
        (HERE / technique).mkdir(exist_ok=True)
        (HERE / technique / "cases.json").write_text(
            json.dumps(cases, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n")
    print({t: (sum(c["label"] == "malicious" for c in cs),
               sum(c["label"] == "benign" for c in cs)) for t, cs in corpus.items()})


if __name__ == "__main__":
    main()
