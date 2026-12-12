from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECLISTS_DIR = ROOT / "dataset" / "raw" / "candidate-sources-20261204" / "seclists"
SOURCE_SECLISTS = "SecLists@master (MIT)"

FILES = (
    ("generic-blind-sqli.txt", "sqli", "seclists.sqli.blind_fuzzdb"),
    ("mssql-sqli.txt", "sqli", "seclists.sqli.mssql_fuzzdb"),
    ("quick-sqli.txt", "sqli", "seclists.sqli.quick"),
    ("sqli-polyglots.txt", "sqli", "seclists.sqli.polyglots"),
    ("xss-brutelogic.txt", "xss", "seclists.xss.brutelogic"),
    ("xss-bypass-brutelogic.txt", "xss", "seclists.xss.bypass_brutelogic"),
    ("xss-somdev.txt", "xss", "seclists.xss.somdev"),
    ("xss-no-parens-portswigger.txt", "xss", "seclists.xss.no_parens_portswigger"),
)


def build_v113_rows():
    rows = []
    for name, label, family in FILES:
        for line in (SECLISTS_DIR / name).read_text(encoding="utf-8", errors="replace").splitlines():
            text = line.strip()
            if 4 <= len(text) <= 2000:
                rows.append({"text": text, "label": label, "family": family,
                             "source": SOURCE_SECLISTS})
    unique, seen = [], set()
    for row in rows:
        key = row["text"].strip().lower()
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def source_hashes():
    import hashlib
    return {name: hashlib.sha256((SECLISTS_DIR / name).read_bytes()).hexdigest()
            for name, _, _ in FILES}
