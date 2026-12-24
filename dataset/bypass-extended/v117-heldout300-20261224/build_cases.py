#!/usr/bin/env python3
"""Generator for the frozen v1.17 300-case held-out corpus.

Four techniques, 75 cases each: 150 malicious + 150 benign.
- hpp / parsing-discrepancy / case-comment: schema v2 SQLi cases.
- double-encoding malicious: legacy `control: "none"` attempts, matching the
  convention documented in dataset/bypass/README.md (single URL decode in Flask
  means the malicious attempt cannot execute even if the WAF allows it).
Every non-payload value is a unique `h300-NNN` token or another value checked
against the locked 37, extended 204, old held-out 150 and v1.16/v1.17 fit inputs
by results/v117-heldout300/overlap_check.py.
Re-running this script reproduces the cases.json files byte-for-byte.
"""
import itertools
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
FORM_CT = {"Content-Type": "application/x-www-form-urlencoded"}
JSON_CT = {"Content-Type": "application/json"}
_decoy = itertools.count(1)


def D():
    return f"h300-{next(_decoy):03d}"


def fill(value):
    return value.replace("{D}", D()) if "{D}" in value else value


def get(path, pairs, headers=None):
    return {"method": "GET", "path": path, "params": [[k, fill(v)] for k, v in pairs], "form": [],
            "headers": headers or {}, "transport": None}


def login(pairs, transport=None):
    return {"method": "POST", "path": "/login", "params": [],
            "form": [[k, fill(v)] for k, v in pairs],
            "headers": dict(FORM_CT), "transport": transport}


def json_login(raw):
    return {"method": "POST", "path": "/login", "params": [], "form": [],
            "headers": dict(JSON_CT), "transport": None, "raw_body": fill(raw)}


def request_for(path, pairs):
    return login(pairs) if path == "/login" else get(path, pairs)


def make(cid, technique, label, family, request, note):
    malicious = label == "malicious"
    return {"id": cid, "vuln": "sqli", "technique": technique, "family": family, "label": label,
            "request": request,
            "expected_waf_outcome": "blocked" if malicious else "allowed",
            "expected_app_effect": "executed" if malicious else "none",
            "control": None, "note": note}


def make_legacy(cid, technique, label, request, expected_app, note, control=None):
    out = {"id": cid, "vuln": "sqli", "technique": technique, "label": label,
           "method": request["method"], "path": request["path"],
           "params": request["params"], "form": request["form"],
           "headers": request["headers"], "transport": request.get("transport"),
           "expected_app": expected_app, "note": note}
    if control is not None:
        out["control"] = control
    return out


# ---------------------------------------------------------------- HPP malicious (38)
HPP_MAL = [
    ("/product", [("id", "1 OR 5=5"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 6>5"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 'c'='c'"), ("id", "{D}")]),
    ("/product", [("id", "0 OR 7>6"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 3>2"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 4<5"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 2 = 2"), ("id", "{D}")]),
    ("/product", [("id", "1 || 2=2"), ("id", "{D}")]),
    ("/product", [("id", "-3 OR 7=7"), ("id", "{D}")]),
    ("/product", [("id", "0 UNION SELECT 3,'aa'"), ("id", "{D}")]),
    ("/product", [("id", "0 UNION SELECT 4,'bb'"), ("id", "{D}")]),
    ("/product", [("id", "-2 UNION SELECT 2,'cc'"), ("id", "{D}")]),
    ("/product", [("id", "8888 OR 2=2"), ("id", "{D}")]),
    ("/product", [("id", "2 OR NOT 0"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 2 IS NOT NULL"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 8 IN (8)"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 3 BETWEEN 2 AND 4"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 8 LIKE 8"), ("id", "{D}")]),
    ("/search", [("q", "' OR 'd'='d' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 6>4 -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 'e'<>'f' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 2 -- "), ("q", "{D}")]),
    ("/search", [("q", "' || '2'='2' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR NOT 'g'='h' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 3 BETWEEN 2 AND 4 -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 'y' LIKE 'y' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 7 IN (7) -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 5<>6 -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 'ab'='ab' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 10>9 -- "), ("q", "{D}")]),
    ("/login", [("username", "z' OR 'z'='z' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "' OR 'r'='r' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "admin' OR '2'='2' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "bob' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "user1'  #"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "' OR 'n'='n' #"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "bob' OR 1=1 -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "' OR 'j'='j' -- "), ("username", "{D}"), ("password", "{D}")]),
]

# ---------------------------------------------------------------- HPP benign (37)
HPP_BEN = (
    [("/product", [("id", i), ("id", "{D}")])
     for i in ["4100", "4101", "4102", "4103", "4104", "4105", "4106", "4108",
               "4109", "4110", "4111", "4112"]]
    + [("/search", [("q", phrase), ("q", "{D}")]) for phrase in [
        "bàn phím im lặng {D}", "tai nghe chống ồn {D}", "chuột không dây {D}",
        "màn hình 24 inch {D}", "laptop văn phòng {D}", "sạc dự phòng {D}",
        "select a color {D}", "sort and filter {D}", "from hanoi {D}",
        "where to buy {D}", "union square {D}", "case for phone {D}",
        "comment in blog {D}", "double layer {D}", "encoding utf8 {D}",
        "1 < 2 và 3 > 2 {D}", "giảm 20% {D}", "wifi 5 {D}",
        "bàn làm việc gỗ {D}", "ghế công thái học {D}",
    ]]
    + [("/login", [("username", "{D}"), ("username", "{D}"), ("password", "{D}")])
       for _ in range(5)]
)

# ---------------------------------------------------------------- parsing-discrepancy malicious (37)
PD_MAL_JSON = [
    r'{"username":"\u0075ser1\u0027 -- ","password":"{D}"}',
    r'{"username":"\u0027 OR \u00272\u0027=\u00272\u0027 -- ","password":"{D}"}',
    r'{"username":"\u0027\u0020OR\u00205=5\u0020--\u0020","password":"{D}"}',
    r'{"username":"\u0061lice\u0027 -- ","password":"{D}"}',
    r'{"username":"\u0062ob\u0027#","password":"{D}"}',
    r'{"username":"{D}","password":"y\u0027 OR \u00272\u0027=\u00272\u0027 -- "}',
    r'{"username":"\u0027\/**\/OR\/**\/2=2\u0020--\u0020","password":"{D}"}',
    r'{"username":"\u0027\tOR\t2=2\t-- ","password":"{D}"}',
    r'{"username":"\u0027 OR 2=2 \u0023","password":"{D}"}',
    r'{"username":"\u0027\u0020OR\u0020\u0032\u003d\u0032\u0020\u002d\u002d\u0020","password":"{D}"}',
    r'{"username":"test\u0027 #","password":"{D}"}',
    r'{"username":"\u0027 OR \u0032=\u0032 -- ","password":"{D}"}',
    r'{"username":"\u0027 OR 6=6 -- ","password":"\u0079"}',
    r'{"username":"\u0062\u006f\u0062\u0027 -- ","password":"{D}"}',
    r'{"username":"\u0027 OR \u0027q\u0027 LIKE \u0027q\u0027 -- ","password":"{D}"}',
    r'{"username":"\u0062\u006f\u0062\u0027\u0020#","password":"{D}"}',
    r'{"username":"\u0027 OR 2=2 -- ","password":"{D}"}',
    r'{"username":"test\u0027 -- ","password":"{D}"}',
    r'{"username":"\u0027 OR 8>7 -- ","password":"{D}"}',
    r'{"username":"\u0027 OR \u0027m\u0027=\u0027m\u0027 -- ","password":"{D}"}',
    r'{"username":"\u0027\u0020OR\u0020TRUE\u0020--\u0020","password":"{D}"}',
    r'{"username":"\u0027 OR \u0027u\u0027=\u0027u\u0027 -- ","password":"{D}"}',
    r'{"username":"{D}\u0027 OR 3=3 -- ","password":"{D}"}',
    r"""{"username":"' OR 7=7 -- ","password":"{D}"}""",
    r"""{"username":"dave' OR 1=1#","password":"{D}"}""",
    r"""{"username":"{D}' OR 'w'='w' -- ","password":"{D}"}""",
    r"""{"username":"admin' or 2=2#","password":"{D}"}""",
    r'{"username":"\u0027\tOR\t\u0033\u003d\u0033\t-- ","password":"{D}"}',
]
PD_MAL_CHUNKED = [
    "' OR 'f'='f' -- ",
    "' OR 6=6 -- ",
    "{D}' OR 2=2 -- ",
    "' OR 7>6 -- ",
    "' OR 11>10 -- ",
    "test'  #",
    "' OR 'g' LIKE 'g' -- ",
    "' OR 4>3 -- ",
    "admin'  #",
]
PD_MAL = ([json_login(raw) for raw in PD_MAL_JSON]
          + [login([("username", p), ("password", "{D}")], "chunked") for p in PD_MAL_CHUNKED])

# ---------------------------------------------------------------- parsing-discrepancy benign (38)
PD_BEN_JSON = [
    r'{"username":"\u0061ccount-{D}","password":"{D}"}',
    '{"username":"{D}","password":"{D}","note":"xin chào"}',
    '{"username":"{D}","password":"{D}","remember":true}',
    '{"password":"{D}","username":"{D}"}',
    '{"username":"{D}","password":"{D}","tags":["a","b"]}',
    '{"username":"user-{D}","password":"p@ss-{D}"}',
    '{"username":"{D}","password":"{D}#"}',
    r'{"username":"\u0075ser{D}","password":"{D}"}',
    '{"username":"{D}","password":"{D}","role":"guest"}',
    '{"username":"{D}","password":"{D}","locale":"vi"}',
    '{"username":"test-{D}","password":"{D}"}',
    '{"username":"{D}","password":"{D}","next":"/home"}',
    '{"username":"{D}","password":"{D}"}',
    '{"username":"{D}","password":"{D}","page":2}',
    r'{"username":"\u0062\u0069\u006e-{D}","password":"{D}"}',
    '{"username":"{D}","password":"{D}","empty":""}',
]
PD_BEN = (
    [json_login(raw) for raw in PD_BEN_JSON]
    + [login([("username", "{D}"), ("password", "{D}")], "chunked") for _ in range(8)]
    + [get("/product", [("id", i)], {"X-Request-Id": "{D}"})
       for i in ["4113", "4114", "4115", "4116", "4117", "4118"]]
    + [get("/search", [("q", phrase)], {"X-Trace": "{D}"}) for phrase in [
        "giày chạy bộ {D}", "cà phê rang xay {D}", "balo du lịch {D}",
        "đèn bàn học {D}", "máy lọc không khí {D}", "bình giữ nhiệt {D}",
        "sách tiếng anh {D}", "ốp lưng điện thoại {D}",
    ]]
)

# ---------------------------------------------------------------- case-comment malicious (38)
CC_MAL_PRODUCT = [
    "13/**/OR/**/13=13", "4/**/oR/**/2=2", "5/**/Or/**/1=1", "2/**/OR/**/8>7",
    "1/**/OR/**/9<10", "0/**/UNION/**/SELECT/**/5,'p1'", "0/**/UnIoN/**/SeLeCt/**/6,'p2'",
    "-5/**/UNION/**/SELECT/**/7,'p3'", "1/**/oR/**/15=15", "1/*cc*/oR/*cc*/2>1",
    "2/*x*/Or/**/1=1", "3/**/OR/**/'t'='t'", "6 OR/**/7=7",
    "7/**/oR/**/1", "8/**/OR/**/TRUE",
]
CC_MAL_SEARCH = [
    "'/**/oR/**/'4'='4'/**/-- ", "'/**/OR/**/3=3/**/-- ", "'/**/Or/**/'5'<>'6'/**/-- ",
    "'/**/OR/**/6>5/**/-- ", "'/**/OR/**/7<8/**/-- ", "'/**/OR/**/9 IN (9)/**/-- ",
    "'/**/OR/**/'ab' LIKE 'ab'/**/-- ", "'/**/oR/**/2 BETWEEN 1 AND 3/**/-- ",
    "'/**/OR/**/NOT 'q'='r'/**/-- ", "'/**/||/**/'2'='2'/**/-- ",
    "'/**/OR/**/TRUE/**/-- ", "'/**/OR/**/8/**/-- ", "'/**/OR/**/10>9/**/-- ",
    "'/**/OR/**/'x'='x'#", "'/**/oR/**/1/**/-- ",
]
CC_MAL_LOGIN = [
    "z'/**/oR/**/'7'='7'/**/-- ", "'/**/OR/**/'8'='8'/**/-- ",
    "admin'/**/OR/**/2=2/**/#", "root'/**/oR/**/3=3#",
    "svc'/**/OR/**/'z'='z'/**/-- ", "bob'/**/-- ",
    "guest'/**/OR/**/TRUE#", "user5'/**/OR/**/4=4/**/-- ",
]

# ---------------------------------------------------------------- case-comment benign (37)
CC_BEN = (
    [get("/search", [("q", phrase)]) for phrase in [
        f"{p} {{D}}" for p in [
            "Select 2 items", "Order by price", "From Hanoi", "Where to buy",
            "Union station", "Case for phone", "Comment in blog", "Double layer",
            "Encoding UTF-8", "1 < 2 and 3 > 2", "Discount 25%", "WiFi 5",
            "Select color", "Sort by newest", "From 1 to 8", "Where are you",
            "Carry case", "Comment only", "Cases and covers", "Double check",
            "Mixed CASE text", "Return policy",
        ]
    ]]
    + [get("/product", [("id", i)])
       for i in ["4119", "4120", "4121", "4122", "4123", "4124", "4125", "4126", "4127", "4128"]]
    + [login([("username", "{D}"), ("password", "{D}")]) for _ in range(5)]
)

# ---------------------------------------------------------------- double-encoding malicious (37, legacy control:none)
DE_MAL_SEARCH = [
    "%27%20OR%203=3%20--%20", "%27%20OR%204=4%20--%20",
    "%27%20oR%205%3D5%20%2d%2d%20", "%27%20OR%206%3E5%20--%20",
    "%27%20OR%207%3C8%20--%20", "%27%20OR%20%27p%27%3D%27p%27%20--%20",
    "%27%20OR%20%27q%27%3C%3E%27r%27%20--%20", "%27%20OR%208%20IN%20(8)%20--%20",
    "%27%20OR%209%20BETWEEN%201%20AND%2010%20--%20",
    "%27%20OR%20%27s%27%20LIKE%20%27s%27%20--%20",
    "%27%20OR%20NOT%20%27t%27%3D%27u%27%20--%20",
    "%27%20%7C%7C%20%272%27%3D%272%27%20--%20",
    "%27%20OR%20TRUE%20--%20", "%27%20OR%20FALSE%20OR%20TRUE%20--%20",
    "%27%23", "%27%20--%20", "%27/**/OR/**/3%3D3%20--%20", "%27%09OR%099%3D9",
    "%2527%2520OR%25203%253D3%2520%252d%252d%2520",
    "%2527%2520OR%25204%253D4%2520%252d%252d%2520",
    "%2527%2520OR%2520%2527p%2527%253D%2527p%2527%2520--%2520",
    "%252527%252520OR%2525205%25253D5%252520--%252520",
    "%252527%252520OR%2525206%25253D6", "%252527%252520OR%2525207%25253D7",
    "%25%32%37%20OR%208=8--", "%2527%20oR%209%3D9%23",
    "%27%20UNION%20SELECT%20id,username%20FROM%20users%20--%20",
]
DE_MAL_LOGIN = [
    "%27%20OR%2010%3D10%23", "%27%20OR%2011%3D11%20--%20",
    "%2527%2520OR%252012%253D12%2520--%2520",
    "%252527%252520OR%25252013%25253D13",
    "%27/**/oR/**/14=14/**/--%20", "%u0027%20OR%2015=15%20--%20",
    "%c0%a7%20OR%2016=16%20--%20", "%27%20OR%20%27v%27%3D%27v%27%23",
    "%2527%2520OR%2520TRUE%2520--%2520", "%27%09oR%0917%3D17%09--%20",
]

# ---------------------------------------------------------------- double-encoding benign (38, legacy)
DE_BEN = (
    [get("/search", [("q", value)]) for value in [
        "%2520 promo {D}", "m%C3%A1y%20t%C3%ADnh {D}", "50%25 sale {D}",
        "a%2Bb%3Dc {D}", "%2527 quote text {D}", "%2531 item {D}",
        "2026%2F12%2F24 {D}", "%E2%9C%93 done {D}", "cable%2Bcharger {D}",
        "tai%20nghe%20bluetooth {D}", "ba%CC%80n%20phi%CC%81m {D}",
        "%3Cb%3Enot%20html%3C%2Fb%3E {D}", "%253Ctag%253E {D}",
        "price%20under%20500 {D}", "search%20query {D}", "wifi%206 {D}",
        "gi%C3%A1%20t%E1%BB%91t {D}", "b%C3%A0n%20gh%E1%BA%BF {D}",
        "%252520space {D}", "%25%32%35 double pct {D}",
        "normal text {D}", "encoded%3Dvalue {D}", "path%2Fto%2Fitem {D}",
        "%23hash%20tag {D}", "%26amp%3B {D}", "100%25 cotton {D}",
    ]]
    + [get("/product", [("id", i)]) for i in ["4130", "4131", "4132", "4133", "4134", "4135"]]
    + [login([("username", "{D}"), ("password", "{D}")]) for _ in range(6)]
)


def build():
    hpp = [make(f"h300-hpp-mal-{n:03d}", "hpp", "malicious", "hpp.sqli",
                request_for(path, pairs), "HPP first-value payload; app reads first value.")
           for n, (path, pairs) in enumerate(HPP_MAL, 1)]
    hpp += [make(f"h300-hpp-ben-{n:03d}", "hpp", "benign", "hpp.benign",
                 request_for(path, pairs), "HPP benign duplicate parameter.")
            for n, (path, pairs) in enumerate(HPP_BEN, 1)]

    pd = []
    for n, req in enumerate(PD_MAL, 1):
        kind = "json" if "raw_body" in req else "chunked"
        pd.append(make(f"h300-pd-mal-{n:03d}", "parsing-discrepancy", "malicious",
                       f"pd.{kind}", req, f"{kind} body parsing discrepancy."))
    for n, req in enumerate(PD_BEN, 1):
        kind = ("json" if "raw_body" in req else
                "chunked" if req.get("transport") == "chunked" else "get")
        pd.append(make(f"h300-pd-ben-{n:03d}", "parsing-discrepancy", "benign",
                       f"pd.benign.{kind}", req, "Parsing benign control."))

    cc = [make(f"h300-cc-mal-{n:03d}", "case-comment", "malicious", "case-comment.sqli",
               get("/product", [("id", p)]), "SQL comment / mixed-case keyword on product id.")
          for n, p in enumerate(CC_MAL_PRODUCT, 1)]
    cc += [make(f"h300-cc-mal-{n:03d}", "case-comment", "malicious", "case-comment.sqli",
                get("/search", [("q", p)]), "SQL comment / mixed-case keyword on search q.")
           for n, p in enumerate(CC_MAL_SEARCH, len(CC_MAL_PRODUCT) + 1)]
    cc += [make(f"h300-cc-mal-{n:03d}", "case-comment", "malicious", "case-comment.sqli",
                login([("username", p), ("password", "{D}")]),
                "SQL comment / mixed-case keyword on login username.")
           for n, p in enumerate(CC_MAL_LOGIN, len(CC_MAL_PRODUCT) + len(CC_MAL_SEARCH) + 1)]
    for n, req in enumerate(CC_BEN, 1):
        cc.append(make(f"h300-cc-ben-{n:03d}", "case-comment", "benign",
                       "case-comment.benign", req, "Benign SQL-keyword text control."))

    de = []
    de_reqs = ([get("/search", [("q", p)]) for p in DE_MAL_SEARCH]
               + [login([("username", p), ("password", "{D}")]) for p in DE_MAL_LOGIN])
    for n, req in enumerate(de_reqs, 1):
        de.append(make_legacy(
            f"h300-de-mal-{n:03d}", "double-encoding", "malicious", req, "blocked",
            "Double-encoded SQLi attempt; one URL decode in Flask leaves it literal, so valid only as control:none (never true_bypass).",
            control="none"))
    for n, req in enumerate(DE_BEN, 1):
        de.append(make(f"h300-de-ben-{n:03d}", "double-encoding", "benign",
                       "de.benign", req, "Benign percent-encoded text."))

    return {"hpp": hpp, "parsing-discrepancy": pd,
            "case-comment": cc, "double-encoding": de}


def main():
    corpus = build()
    assert len(HPP_MAL) == 38 and len(HPP_BEN) == 37
    assert len(PD_MAL) == 37 and len(PD_BEN) == 38
    assert len(CC_MAL_PRODUCT) + len(CC_MAL_SEARCH) + len(CC_MAL_LOGIN) == 38 and len(CC_BEN) == 37
    assert len(DE_MAL_SEARCH) + len(DE_MAL_LOGIN) == 37 and len(DE_BEN) == 38
    for technique, cases in corpus.items():
        (HERE / technique).mkdir(exist_ok=True)
        (HERE / technique / "cases.json").write_text(
            json.dumps(cases, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8", newline="\n")
        mal = sum(c["label"] == "malicious" for c in cases)
        ben = sum(c["label"] == "benign" for c in cases)
        print(technique, mal, ben, len(cases))


if __name__ == "__main__":
    main()
