#!/usr/bin/env python3
"""Generator for the frozen v1.17 held-out corpus (150 cases: HPP 75 + parsing-discrepancy 75).

Every decoy value (non-payload parameter, password, benign token) is a unique `v117-NNN`
token, so the held-out contains no value shared with the locked 37, the 204-case extended
corpus, or v1.16 fit inputs. results/v117/heldout_overlap.py verifies this.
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
    """Next unique decoy token."""
    return f"v117-{next(_decoy):03d}"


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


# ---------------------------------------------------------------- HPP malicious (38)
# First occurrence carries the payload; the app reads the first value (Flask first-value-wins).
HPP_MAL = [
    ("/product", [("id", "1 OR 4=4"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 5>1"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 'a'='a'"), ("id", "{D}")]),
    ("/product", [("id", "0 OR 4>3"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 2>1"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 3<4"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 1 = 1"), ("id", "{D}")]),
    ("/product", [("id", "1 || 1=1"), ("id", "{D}")]),
    ("/product", [("id", "-2 OR 6=6"), ("id", "{D}")]),
    ("/product", [("id", "0 UNION SELECT 2,'x'"), ("id", "{D}")]),
    ("/product", [("id", "0 UNION SELECT 3,'y'"), ("id", "{D}")]),
    ("/product", [("id", "-1 UNION SELECT 1,'z'"), ("id", "{D}")]),
    ("/product", [("id", "9999 OR 1=1"), ("id", "{D}")]),
    ("/product", [("id", "1 OR NOT 0"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 1 IS NOT NULL"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 6 IN (6)"), ("id", "{D}")]),
    ("/product", [("id", "2 OR 2 BETWEEN 1 AND 3"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 7 LIKE 7"), ("id", "{D}")]),
    ("/product", [("id", "0 OR 8>7"), ("id", "{D}")]),
    ("/product", [("id", "1 OR 9<10"), ("id", "{D}")]),
    ("/search", [("q", "' OR 'v'='v' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 3>2 -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 'b'<>'c' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 1 -- "), ("q", "{D}")]),
    ("/search", [("q", "' || '1'='1' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR NOT 'a'='b' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 2 BETWEEN 1 AND 3 -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 'z' LIKE 'z' -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 5 IN (5) -- "), ("q", "{D}")]),
    ("/search", [("q", "' OR 4<>5 -- "), ("q", "{D}")]),
    ("/login", [("username", "x' OR 'x'='x' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "' OR 'q'='q' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "admin' OR '1'='1' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "test' -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "user1' #"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "' OR 'm'='m' #"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "alice' OR 1=1 -- "), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "' OR 'k'='k' -- "), ("username", "{D}"), ("password", "{D}")]),
]

# ---------------------------------------------------------------- HPP benign (37)
HPP_BEN = [
    ("/product", [("id", "301"), ("id", "{D}")]),
    ("/product", [("id", "4715"), ("id", "302")]),
    ("/product", [("id", "4710"), ("id", "5231")]),
    ("/product", [("id", "304"), ("id", "{D}"), ("id", "305")]),
    ("/product", [("id", "306"), ("id", "{D}")]),
    ("/product", [("id", "307"), ("id", "308")]),
    ("/product", [("id", "309"), ("id", "309"), ("id", "{D}")]),
    ("/product", [("id", "310"), ("id", "{D}")]),
    ("/search", [("q", "keyboard cơ"), ("q", "{D}")]),
    ("/search", [("q", "tai nghe {D}"), ("q", "{D}")]),
    ("/search", [("q", "giá 500.000đ"), ("q", "{D}")]),
    ("/search", [("q", "red shirt L"), ("q", "{D}")]),
    ("/search", [("q", "select a size"), ("q", "{D}")]),
    ("/search", [("q", "sort by price"), ("q", "{D}")]),
    ("/search", [("q", "from paris"), ("q", "{D}")]),
    ("/search", [("q", "where is my order"), ("q", "{D}")]),
    ("/search", [("q", "union station"), ("q", "{D}")]),
    ("/search", [("q", "ghế gaming"), ("q", "{D}")]),
    ("/search", [("q", "laptop 14 inch"), ("q", "{D}")]),
    ("/search", [("q", "so sánh 2 < 3"), ("q", "{D}")]),
    ("/search", [("q", "hộp mực in"), ("q", "{D}")]),
    ("/search", [("q", "sofa 3 chỗ"), ("q", "{D}")]),
    ("/search", [("q", "bảng giá tháng 12"), ("q", "{D}")]),
    ("/login", [("username", "{D}"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "{D}"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "{D}"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "{D}"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "{D}"), ("username", "{D}"), ("password", "{D}")]),
    ("/login", [("username", "{D}"), ("username", "{D}"), ("password", "{D}")]),
    ("/search", [("q", "keyboard không dây"), ("q", "{D}")]),
    ("/search", [("q", "kem chống nắng"), ("q", "{D}")]),
    ("/product", [("id", "4712"), ("id", "4713")]),
    ("/product", [("id", "313"), ("id", "313")]),
    ("/search", [("q", "wifi 6"), ("q", "{D}")]),
    ("/search", [("q", "10 < 20"), ("q", "{D}")]),
    ("/search", [("q", "giảm 15%"), ("q", "{D}")]),
    ("/search", [("q", "bút bi xanh"), ("q", "{D}")]),
]

# ---------------------------------------------------------------- parsing discrepancy malicious (37)
PD_MAL = [
    json_login(r'{"username":"\u0061dmin\u0027 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR \u0027a\u0027=\u0027a\u0027 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027\u0020OR\u00202=2\u0020--\u0020","password":"{D}"}'),
    json_login(r'{"username":"bob\u0027 -- ","password":"{D}"}'),
    json_login(r'{"username":"test\u0027#","password":"{D}"}'),
    json_login(r'{"username":"{D}","password":"x\u0027 OR \u00271\u0027=\u00271"}'),
    json_login(r'{"username":"\u0027\/**\/OR\/**\/1=1\u0020--\u0020","password":"{D}"}'),
    json_login(r'{"username":"\u0027\tOR\t1=1\t-- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR 1=1 \u0023","password":"{D}"}'),
    json_login(r'{"username":"\u0027\u0020OR\u0020\u0031\u003d\u0031\u0020\u002d\u002d\u0020","password":"{D}"}'),
    json_login(r'{"username":"admin\u0027 #","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR \u0031=\u0031 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR 3=3 -- ","password":"\u0078"}'),
    json_login(r'{"username":"\u0061\u006c\u0069\u0063\u0065\u0027 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR \u0027x\u0027 LIKE \u0027x\u0027 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0061dmin\u0027\u0020#","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR 1=1 -- ","password":"{D}"}'),
    json_login(r'{"username":"user1\u0027 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR 5>4 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027 OR \u0027k\u0027=\u0027k\u0027 -- ","password":"{D}"}'),
    json_login(r'{"username":"\u0027\u0020OR\u0020TRUE\u0020--\u0020","password":"{D}"}'),
    json_login('{"username":"\' OR 6=6 -- ","password":"{D}"}'),
    json_login('{"username":"\' OR \'w\'=\'w\' -- ","password":"{D}"}'),
    json_login('{"username":"admin\' or 1=1#","password":"{D}"}'),
    json_login('{"username":"{D}\' OR 9<10 -- ","password":"{D}"}'),
    json_login('{"username":"\' OR 8>7 -- ","password":"{D}"}'),
    json_login('{"username":"\' OR \'p\'=\'p\' -- ","password":"{D}"}'),
    json_login('{"username":"test\' -- ","password":"{D}"}'),
    json_login('{"username":"\' OR \'r\' LIKE \'r\' -- ","password":"{D}"}'),
    login([("username", "' OR 'z'='z' -- "), ("password", "{D}")], "chunked"),
    login([("username", "' OR 4=4 -- "), ("password", "{D}")], "chunked"),
    login([("username", "{D}' OR 1=1 -- "), ("password", "{D}")], "chunked"),
    login([("username", "' OR 5>4 -- "), ("password", "{D}")], "chunked"),
    login([("username", "' OR TRUE -- "), ("password", "{D}")], "chunked"),
    login([("username", "test' #"), ("password", "{D}")], "chunked"),
    login([("username", "' OR 'a' LIKE 'a' -- "), ("password", "{D}")], "chunked"),
    login([("username", "' OR 2>1 -- "), ("password", "{D}")], "chunked"),
]

# ---------------------------------------------------------------- parsing discrepancy benign (38)
PD_BEN = [
    json_login(r'{"username":"\u0061bc-{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}","note":"xin chào"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"password":"{D}","username":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}#"}'),
    json_login('{"username":"{D}","password":"p@ss {D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    json_login('{"username":"{D}","password":"{D}"}'),
    login([("username", "{D}"), ("password", "{D}")], "chunked"),
    login([("username", "{D}"), ("password", "{D}")], "chunked"),
    login([("username", "{D}"), ("password", "{D}")], "chunked"),
    login([("username", "{D}"), ("password", "{D}")], "chunked"),
    login([("username", "{D}"), ("password", "{D}")], "chunked"),
    login([("username", "{D}"), ("password", "{D}")], "chunked"),
    login([("username", "{D}"), ("password", "{D}")]),
    login([("username", "{D}"), ("password", "{D}")]),
    login([("username", "{D}"), ("password", "{D}")]),
    login([("username", "{D}"), ("password", "{D}")]),
    login([("username", "{D}"), ("password", "{D}")]),
    login([("username", "{D}"), ("password", "{D}")]),
    get("/search", [("q", "giày chạy bộ")], {"X-Trace": "{D}"}),
    get("/search", [("q", "cà phê rang xay")], {"Accept-Language": "vi"}),
    get("/search", [("q", "laptop 16 inch")], {"X-Request-Id": "{D}"}),
    get("/search", [("q", "bảo hành 12 tháng")], {"X-Request-Id": "{D}"}),
    get("/product", [("id", "314")], {"X-Forwarded-Proto": "https"}),
    get("/product", [("id", "315")], {"Cookie": "session={D}"}),
    get("/search", [("q", "bàn ghế gỗ")], {"Accept-Encoding": "gzip"}),
    get("/search", [("q", "{D}")], {"X-Custom-A": "1"}),
    get("/product", [("id", "316")], {"User-Agent": "curl-benign"}),
    get("/search", [("q", "wireless mouse 2")], {"Accept": "application/json"}),
]


def build():
    hpp = []
    for n, (path, pairs) in enumerate(HPP_MAL, 1):
        hpp.append(make(f"v117-hpp-mal-{n:03d}", "hpp", "malicious", "hpp.sqli",
                        request_for(path, pairs), "HPP first-value payload; app reads first value."))
    for n, (path, pairs) in enumerate(HPP_BEN, 1):
        hpp.append(make(f"v117-hpp-ben-{n:03d}", "hpp", "benign", "hpp.benign",
                        request_for(path, pairs), "HPP benign duplicate parameter."))
    pd = []
    for n, req in enumerate(PD_MAL, 1):
        kind = "json" if "raw_body" in req else "chunked"
        pd.append(make(f"v117-pd-mal-{n:03d}", "parsing-discrepancy", "malicious",
                       f"pd.{kind}", req, f"{kind} body parsing discrepancy."))
    for n, req in enumerate(PD_BEN, 1):
        kind = "json" if "raw_body" in req else "other"
        pd.append(make(f"v117-pd-ben-{n:03d}", "parsing-discrepancy", "benign", f"pd.benign.{kind}",
                       req, "Parsing benign control."))
    return {"hpp": hpp, "parsing-discrepancy": pd}


def main():
    corpus = build()
    counts = {}
    # load_corpus() requires all four technique files; the two empty ones are intentional.
    for technique in ("hpp", "parsing-discrepancy", "case-comment", "double-encoding"):
        cases = corpus.get(technique, [])
        (HERE / technique).mkdir(exist_ok=True)
        (HERE / technique / "cases.json").write_text(
            json.dumps(cases, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
        counts[technique] = (sum(c["label"] == "malicious" for c in cases),
                             sum(c["label"] == "benign" for c in cases))
    print(counts)


if __name__ == "__main__":
    main()
