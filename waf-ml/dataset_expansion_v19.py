from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "T03-self-generated-v19"

FAM_NUMERIC = "self.benign.numeric18.v2"
FAM_HTML = "self.benign.html18.v2"
FAM_SQLWORDS = "self.benign.sqlwords18.v2"
FAM_ATTACKWORDS = "self.benign.attackwords18.v2"
FAM_UNICODE = "self.benign.unicode19"

TARGET_FAMILIES = (FAM_NUMERIC, FAM_HTML, FAM_SQLWORDS, FAM_ATTACKWORDS)


def build_v19_rows():
    rows = []

    def add(text, family):
        text = text.strip()
        if len(text) >= 3:
            rows.append({"text": text, "label": "benign", "family": family, "source": SOURCE})

    for n in range(1000, 1060):
        if n % 3 == 0:
            add(f"SKU-{n} available in stock", FAM_NUMERIC)
            add(f"invoice #{n} already paid", FAM_NUMERIC)
            add(f"price {n}.00 reviewed today", FAM_NUMERIC)
        elif n % 3 == 1:
            add(f"order {n} shipment note", FAM_NUMERIC)
            add(f"batch {n} quantity 12", FAM_NUMERIC)
            add(f"item {n} older catalog", FAM_NUMERIC)
        else:
            add(f"product {n}.5 on sale", FAM_NUMERIC)
            add(f"reference {n} / 2026", FAM_NUMERIC)
            add(f"quantity {n} units packed", FAM_NUMERIC)

    tags = ("sup", "b", "code", "i", "u", "em", "small", "mark", "kbd", "samp")
    words = ("clearance", "detail", "shipping", "warranty", "stock", "guide",
             "spec", "bundle", "offer", "sizechart")
    for tag in tags:
        for word in words:
            add(f"<{tag}>{word}</{tag}>", FAM_HTML)
    for tag in tags[:8]:
        for word in words:
            add(f'<{tag} title="{word}">detail</{tag}>', FAM_HTML)

    verbs = ("filter", "group", "count", "list", "review")
    nouns = ("laptop", "menu", "story", "shipment", "invoice", "catalog",
             "receipt", "ticket", "report", "cart", "order", "bundle")
    for verb in verbs:
        for noun in nouns:
            add(f"searching {noun}: {verb} results are shown", FAM_SQLWORDS)
            add(f"a {noun} guide can {verb} related items", FAM_SQLWORDS)
            add(f"team note — {verb} {noun} records", FAM_SQLWORDS)

    markers = ("OR 1=1", "or equals one equals one", "UNION ALL",
               "combine all rows", "SELECT star", "query every column",
               "one equals one", "zero equals zero", "delay five seconds",
               "tautology example", "set combination", "projection phrase",
               "truth expression", "stacked statement phrase",
               "comment fragment marker", "encoded quote marker",
               "numeric equality phrase", "boolean connector phrase")
    contexts = ("deal", "note", "review", "shipment", "menu", "invoice",
                "story", "cart", "guide", "update")
    templates = (
        "note {context}: {marker} appears only as a quoted string",
        "the {context} write-up mentions {marker} in plain prose",
        "example {context} note contains {marker} as literal text",
    )
    for mi, marker in enumerate(markers):
        for ci, context in enumerate(contexts):
            add(templates[(mi + ci) % len(templates)].format(context=context, marker=marker),
                FAM_ATTACKWORDS)

    vietnamese = ("laptop", "menu", "đơn hàng", "tồn kho", "màn hình", "bàn phím",
                  "hóa đơn", "giao hàng", "khuyến mãi", "hướng dẫn")
    variants = ("ghi chú", "xem chi tiết", "bản cập nhật", "trang 2", "mã cũ",
                "danh mục", "tài liệu", "thông tin", "kết quả", "mô tả")
    for word in vietnamese:
        for variant in variants:
            add(f"{word} — {variant} tiếng Việt", FAM_UNICODE)

    unique, seen = [], set()
    for row in rows:
        key = row["text"].strip().lower()
        if key and key not in seen:
            seen.add(key)
            unique.append(row)
    return unique
