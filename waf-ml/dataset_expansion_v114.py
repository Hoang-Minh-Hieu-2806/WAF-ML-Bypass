import hashlib
from pathlib import Path

from dataset_expansion_v113 import FILES as V113_FILES, SECLISTS_DIR, SOURCE_SECLISTS

# shortcut: cap 300 rows/family keeps classes balanced; raise the cap when studying long-tail coverage.
CAP = 300

NEW_FILES = (
    ("xss-ende-evation.txt", "xss", "seclists.xss.ende_eva"),
    ("xss-ende-h4k.txt", "xss", "seclists.xss.ende_h4k"),
    ("xss-ende-mario.txt", "xss", "seclists.xss.ende_mario"),
    ("xss-ende-xssattacks.txt", "xss", "seclists.xss.ende_xssattacks"),
    ("xss-rsnake.txt", "xss", "seclists.xss.rsnake"),
    ("xss-vectors-mario.txt", "xss", "seclists.xss.vectors_mario"),
    ("xss-payloadbox.txt", "xss", "seclists.xss.payloadbox"),
    ("xss-fuzzing.txt", "xss", "seclists.xss.fuzzing"),
    ("xss-ofjaaah.txt", "xss", "seclists.xss.ofjaaah"),
    ("xss-portswigger.txt", "xss", "seclists.xss.portswigger"),
    ("oracle-sqli.txt", "sqli", "seclists.sqli.oracle_fuzzdb"),
    ("mysql-sqli.txt", "sqli", "seclists.sqli.mysql_fuzzdb"),
    ("nosql.txt", "sqli", "seclists.sqli.nosql"),
)

FILES = tuple(V113_FILES) + NEW_FILES


def build_v114_rows():
    rows = []
    for name, label, family in FILES:
        kept = 0
        for line in (SECLISTS_DIR / name).read_text(encoding="utf-8", errors="replace").splitlines():
            text = line.strip()
            if not 4 <= len(text) <= 2000:
                continue
            if kept >= CAP:
                break
            rows.append({"text": text, "label": label, "family": family,
                         "source": SOURCE_SECLISTS})
            kept += 1
    unique, seen = [], set()
    for row in rows:
        key = row["text"].strip().lower()
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def source_hashes():
    return {name: hashlib.sha256((SECLISTS_DIR / name).read_bytes()).hexdigest()
            for name, _, _ in FILES}
