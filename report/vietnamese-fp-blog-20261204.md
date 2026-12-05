# Why OWASP CRS PL3 blocks Vietnamese search terms with diacritics

A small paired experiment in a local lab produced a sharp result: ten Vietnamese search terms with normal Unicode diacritics were blocked at CRS paranoia level 3 (PL3) in 10/10 cases, while their deaccented counterparts were blocked 0/10 at PL1 and PL2. At PL3, nine of the ten pairs flipped from allowed to blocked purely because diacritics were added.

This is not an evasion trick. It is a false-positive boundary caused by how higher-paranoia encoding rules treat non-ASCII text that is perfectly legitimate in a multilingual application.

## What was measured

The lab used OWASP CRS 4.30.0 on ModSecurity 3.0.17 with the nginx connector, an application endpoint `GET /search?q=...`, and a fixed corpus of ten paired terms. Each pair had:

- an NFC-accented form, such as `bàn phím`;
- a deaccented control, such as `ban phim`, including `đ` mapped to `d`.

Both forms used the same encoding and endpoint, with a unique request ID so WAF audit records could be joined to backend records. All 60 lab requests were classifiable: a block required HTTP 403, audit decision `949110`, and no matching backend record; an allow required HTTP 200, the corresponding audit state, and the exact keyword received by the application. Direct backend controls passed 20/20.

| PL | Deaccented blocked | Accented blocked | Allow → block when accents added |
|---|---:|---:|---:|
| 1 | 0/10 | 0/10 | 0/10 |
| 2 | 1/10 | 0/10 | 0/10 |
| 3 | 1/10 | 10/10 | 9/10 |

## What the audit log says

At PL3, all ten accented terms hit rule `920272` on `ARGS:q`. The recorded inbound score was 10, above the configured threshold of 5, so the request was blocked. One example: `ban phim` returned 200 and was received by the application, while `bàn phím` was blocked with `920272` followed by the aggregate `949110`.

A second rule, `932236`, matched the deaccented control `man hinh` at PL2 and PL3 with score 5. The accented `màn hình` passed PL2 but hit `920272` with score 10 at PL3. Three accented terms — `sạc dự phòng`, `đèn bàn`, `ổ cứng` — additionally matched `942460`, with a recorded total score of 13.

## Why this is worth writing about

Multilingual products often assume that "more paranoia" only catches more attacks. This experiment shows the other side: at higher PL, legitimate native-script input can trip encoding and anomaly rules before the application ever sees it. The user sees a 403 on an ordinary search, not a security win.

Two practical lessons:

1. **Validate with real locale data.** A corpus of ten paired terms is small, but it is enough to expose a structural issue. Any product serving Vietnamese, Chinese, Arabic, or other non-ASCII languages should run its own paired allowlist tests before raising CRS paranoia.
2. **Count both sides.** The lab classified every request using WAF audit decisions plus application effect, not HTTP status alone. That is what makes the claim defensible: a blocked request had no backend record, and an allowed request carried the exact original keyword through.

The result does not mean PL3 is wrong. It means PL3 is a configuration choice with language-dependent false positives, and it should be measured against the languages the product actually serves.

## Evidence

Full table: [`results/tables/crs-vietnamese-search-20261204.md`](../results/tables/crs-vietnamese-search-20261204.md). Reproducer: `python waf-crs/run_vietnamese_search.py` with Docker Desktop running. Scope is strictly the local, authorized lab described in [`SECURITY.md`](../SECURITY.md).
