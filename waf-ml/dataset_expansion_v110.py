from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "T03-self-generated-v110"
FAM_XSS_ADJACENT = "self.xss.html18-adjacent.v1"

TAGS = ("sup", "b", "code", "i", "u", "em", "small", "mark", "kbd", "samp")
WORDS = ("clearance", "detail", "shipping", "warranty", "stock", "guide",
         "spec", "bundle", "offer", "sizechart")


def build_v110_rows():
    rows = []
    for n, tag in enumerate(TAGS, start=1):
        for word in WORDS:
            rows.append({
                "text": f'<{tag} title="{word}" onmouseover="alert({n})">detail</{tag}>',
                "label": "xss",
                "family": FAM_XSS_ADJACENT,
                "source": SOURCE,
            })
    for n, (tag, word) in enumerate(
            ((tag, word) for tag in TAGS[:8] for word in WORDS), start=101):
        rows.append({
            "text": f'<{tag} title="{word}" onfocus="&#97;lert({n})" tabindex="0">{word}</{tag}>',
            "label": "xss",
            "family": FAM_XSS_ADJACENT,
            "source": SOURCE,
        })
    return rows
