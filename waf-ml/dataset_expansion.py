import hashlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECLISTS_DIR = ROOT / "dataset" / "raw" / "candidate-sources-20261204" / "seclists"

SOURCE_SELF = "T03-self-generated-v18"
SOURCE_SECLISTS = "SecLists@master (MIT)"
LICENSES = {
    SOURCE_SELF: "T03 internal synthetic generator; academic non-commercial use",
    SOURCE_SECLISTS: "MIT License, https://github.com/danielmiessler/SecLists/blob/master/LICENSE",
}

SECLISTS_FILES = [
    ("generic-sqli.txt", "sqli", "seclists.sqli.generic"),
    ("sqli-auth-bypass.txt", "sqli", "seclists.sqli.auth_bypass"),
    ("xss-jhaddix.txt", "xss", "seclists.xss.jhaddix"),
]

SQLI_TOKENS = ("or ", "and ", "union", "select", "sleep", "benchmark", "waitfor",
               "pg_sleep", "xp_", "1=1", "0=0", "'='", '"="')


def _self_rows():
    rows = []

    def add(text, label, family):
        text = text.strip()
        if len(text) >= 3:
            rows.append({"text": text, "label": label, "family": family, "source": SOURCE_SELF})

    for a in range(1, 13):
        for b in range(1, 7):
            add(f"{a}+{b}", "sqli", "self.sqli.arith18")
            add(f"{a} OR {a}={a} AND {b}<{b + 1}", "sqli", "self.sqli.poly18")
            add(f"{a}/**/OR/**/{a}={a}", "sqli", "self.sqli.comment18")
            add(f"-1 UNION SELECT {a},{b} FROM users -- ", "sqli", "self.sqli.union18")
    for a in range(1, 7):
        add(f"' OR '{a}'='{a}", "sqli", "self.sqli.quote18")
        add(f'" OR "{a}"="{a}', "sqli", "self.sqli.quote18")
        add(f"1 AND SLEEP({a}) -- ", "sqli", "self.sqli.time18")
    for n in range(1, 21):
        add(f"<script>alert({n})</script>", "xss", "self.xss.script18")
        add(f"<img src=x onerror=alert({n})>", "xss", "self.xss.img18")
        add(f"<svg onload=alert({n})>", "xss", "self.xss.svg18")
        add(f"<b onmouseover=alert({n})>x</b>", "xss", "self.xss.event18")
        add(f"%3Cscript%3Ealert({n})%3C%2Fscript%3E", "xss", "self.xss.enc18")
    for n in range(1000, 1061):
        add(str(n), "benign", "self.benign.numeric18")
        add(f"SKU-{n}", "benign", "self.benign.code18")
    for word in ("laptop", "mouse", "keyboard", "hub", "lamp", "bag", "mug", "stand"):
        for adj in ("black", "small", "new", "wireless", "pro", "mini"):
            add(f"{adj} {word} review", "benign", "self.benign.search18")
    for tag in ("sup", "b", "code", "i", "u"):
        for word in ("sale", "note", "label", "size", "color"):
            add(f"<{tag}>{word}</{tag}>", "benign", "self.benign.html18")
    for text in ("giá < 100 và stock > 0", "bàn phím cơ 2026", "hàng tồn kho 42",
                 "so sánh a < b < c", "màn hình 14 inch", "đơn hàng #108"):
        add(text, "benign", "self.benign.misc18")
    for verb in ("select", "where", "from", "join", "review", "order"):
        for noun in ("laptop", "menu", "story", "shipment", "invoice"):
            add(f"{verb} a good {noun}", "benign", "self.benign.sqlwords18")
            add(f"my {noun} where is it", "benign", "self.benign.sqlwords18")
    for text in ("giá 1=1 chỉ là khuyến mãi", "review 2=2 deal", "bài viết OR = 1 trong văn bản",
                 "bảng SELECT sản phẩm", "đơn hàng UNION đầy đủ",
                 "tìm kiếm sleep 5 giây trong tài liệu"):
        add(text, "benign", "self.benign.sqlwords18")
    for n in range(1, 21):
        add(f"<iframe src=x onload=alert({n})></iframe>", "xss", "self.xss.iframe18")
        add(f"<style>body{{background:url(javascript:alert({n}))}}</style>", "xss", "self.xss.css18")
        add(f"<svg><animate onbegin=alert({n})></animate></svg>", "xss", "self.xss.mixed18")
    for a in range(1, 9):
        add(f"1; SHOW TABLES; -- note{a}", "sqli", "self.sqli.stack18")
        add(f"%27%20OR%20{a}={a}%20--", "sqli", "self.sqli.enc18")
    for word in ("deal", "note", "review", "shipment", "menu"):
        add(f"OR 1=1 {word}", "benign", "self.benign.attackwords18")
        add(f"UNION {word} list", "benign", "self.benign.attackwords18")
        add(f"select * from {word}", "benign", "self.benign.attackwords18")
    for word in ("sale", "note", "label", "size", "color"):
        add(f'<div title="price < 10">{word}</div>', "benign", "self.benign.markup18")
        add(f"<!-- alert(1) {word} -->", "benign", "self.benign.markup18")
    for n in range(1, 21):
        add(f'" onload=alert({n}) x="', "xss", "self.xss.attribute18")
        add(f"' onfocus=alert({n}) x='", "xss", "self.xss.attribute18")
        add(f"jaVasCript:/*-/*`/*\\\"/*'/**///alert({n})//", "xss", "self.xss.polyglot18")
    return rows


def _load_seclists_file(name, label, family):
    path = SECLISTS_DIR / name
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        text = line.strip()
        if len(text) < 4 or len(text) > 2000:
            continue
        if name == "generic-sqli.txt":
            lowered = text.lower()
            if "__time__" in lowered or not any(token in lowered for token in SQLI_TOKENS):
                continue
        rows.append({"text": text, "label": label, "family": family,
                     "source": SOURCE_SECLISTS})
    return rows


def source_hashes():
    result = {}
    for name, _, _ in SECLISTS_FILES:
        path = SECLISTS_DIR / name
        if path.exists():
            result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def build_rows():
    rows = _self_rows()
    for name, label, family in SECLISTS_FILES:
        rows.extend(_load_seclists_file(name, label, family))
    unique, seen = [], set()
    for row in rows:
        key = row["text"].strip().lower()
        if key and key not in seen:
            seen.add(key)
            unique.append(row)
    return unique
