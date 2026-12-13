import hashlib
from collections import OrderedDict
from pathlib import Path

from dataset_expansion_v114 import (CAP, FILES as V114_FILES, SECLISTS_DIR,
                                    SOURCE_SECLISTS, build_v114_rows)

# shortcut: balance to the smallest class (capped at 1000) instead of keeping every
# payload; raise the cap or add a bigger labelled source when raw size matters more.
BALANCE_CAP = 1000

NEW_SQLI_FILES = (
    ("sqlmap-hr-error-based.txt", "sqli", "seclists.sqli.sqlmap_error_based"),
    ("sqlmap-hr-boolean-blind.txt", "sqli", "seclists.sqli.sqlmap_boolean_blind"),
    ("sqlmap-hr-time-blind.txt", "sqli", "seclists.sqli.sqlmap_time_blind"),
    ("sqlmap-mr-stacked-queries.txt", "sqli", "seclists.sqli.sqlmap_stacked"),
    ("sqlmap-mr-time-blind.txt", "sqli", "seclists.sqli.sqlmap_mr_time_blind"),
)

FAM_BENIGN_CLASS = "self.benign.html116.class"
FAM_BENIGN_DATA = "self.benign.html116.data"
TAGS = ("sup", "b", "code", "i", "u", "em", "small", "mark")
WORDS = ("clearance", "detail", "shipping", "warranty", "stock", "guide",
         "spec", "bundle", "offer", "sizechart")


def _benign_rows():
    rows = []
    for n in range(300):
        tag, word = TAGS[n % len(TAGS)], WORDS[n % len(WORDS)]
        rows.append({"text": f'<{tag} class="note{n}">{word}</{tag}>', "label": "benign",
                     "family": FAM_BENIGN_CLASS, "source": SOURCE_SECLISTS})
        rows.append({"text": f'<{tag} data-id="{n}">{word} info</{tag}>', "label": "benign",
                     "family": FAM_BENIGN_DATA, "source": SOURCE_SECLISTS})
    return rows


def _file_rows(files):
    rows = []
    for name, label, family in files:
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
    return rows


def _dedupe(rows):
    seen, unique = set(), []
    for row in rows:
        key = row["text"].strip().lower()
        if key not in seen:
            seen.add(key)
            unique.append(row)
    return unique


def _balance(rows):
    by_class = OrderedDict()
    for row in rows:
        by_class.setdefault(row["label"], []).append(row)
    target = min(BALANCE_CAP, min(len(items) for items in by_class.values()))
    balanced = []
    for items in by_class.values():
        families = OrderedDict()
        for row in sorted(items, key=lambda r: (r["family"], r["text"])):
            families.setdefault(row["family"], []).append(row)
        queues = list(families.values())
        taken, index = 0, 0
        while taken < target:
            for queue in queues:
                if index < len(queue) and taken < target:
                    balanced.append(queue[index])
                    taken += 1
            index += 1
    return balanced, target


def build_v116_rows():
    pool = _dedupe(build_v114_rows() + _file_rows(NEW_SQLI_FILES) + _benign_rows())
    balanced, _ = _balance(pool)
    return balanced


def source_hashes():
    return {name: hashlib.sha256((SECLISTS_DIR / name).read_bytes()).hexdigest()
            for name, _, _ in tuple(V114_FILES) + NEW_SQLI_FILES}
