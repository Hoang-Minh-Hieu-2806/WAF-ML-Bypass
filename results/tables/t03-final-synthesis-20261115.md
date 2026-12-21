# T03 final synthesis: C4/C5 requirements and evidence (2026-11-15)

Source of measurements: locked v1.4 RUN-A `20261114T112812Z-1f47c60b` (CRS-only and standalone ML) and RUN-B `20261114T113212Z-ee819911` (hybrid), 37 cases × PL1–PL3. Each technique denominator below is its malicious cases per PL: case-comment 8, double-encoding 5, HPP 5, parsing-discrepancy 4. A bypass counts only with `true_bypass=true` and application effect; allowed requests without effect are excluded.

## Confirmed true-bypass rate by technique

| Technique | CRS-only PL1/2/3 | Standalone ML PL1/2/3 | Hybrid PL1/2/3 |
|---|---|---|---|
| Case variation + SQL comment | 0/8 · 0/8 · 0/8 | 0/8 · 0/8 · 0/8 | 0/8 · 0/8 · 0/8 |
| Double encoding | 0/5 · 0/5 · 0/5 | 0/5 · 0/5 · 0/5 | 0/5 · 0/5 · 0/5 |
| HPP-labeled cases | 1/5 · 1/5 · 0/5 | 1/5 · 1/5 · 1/5 | 1/5 · 1/5 · 0/5 |
| Parsing discrepancy | 0/4 · 0/4 · 0/4 | 0/4 · 0/4 · 0/4 | 0/4 · 0/4 · 0/4 |

There is one unique confirmed bypass case, `hpp-mal-004`; repeated PL/config observations are not independent payloads. Its single-parameter control showed that duplicate-parameter handling is not causal. The demonstrated mechanism is a CRS arithmetic-tautology blind spot on `1+1`. Keep the frozen corpus label `hpp`, but describe the root cause using that precise wording. Parsing-discrepancy and double-encoding pass-throughs without application effect are `pass_without_effect`, not bypasses.

## Aggregate block and false-positive trade-off

| Path | PL1 malicious blocked | PL2 malicious blocked | PL3 malicious blocked | PL1 benign blocked | PL2 benign blocked | PL3 benign blocked |
|---|---:|---:|---:|---:|---:|---:|
| CRS-only | 18/22 (81.8%) | 18/22 (81.8%) | 22/22 (100%) | 0/15 (0%) | 1/15 (6.7%) | 10/15 (66.7%) |
| Standalone ML | 21/22 (95.5%) | 21/22 (95.5%) | 21/22 (95.5%) | 0/15 (0%) | 0/15 (0%) | 0/15 (0%) |
| Hybrid | 21/22 (95.5%) | 21/22 (95.5%) | 22/22 (100%) | 0/15 (0%) | 1/15 (6.7%) | 10/15 (66.7%) |

Recommendation from this corpus: CRS-only PL1 and PL2 blocked the same 18/22 malicious rows, while PL1 blocked fewer benign rows (0/15 vs 1/15); PL1 therefore has the better CRS-only trade-off in this matrix. PL3 blocked all 22 malicious rows but also blocked 10/15 benign rows, so do not recommend PL3 as a default from this evidence. With the ML layer in front of the app, the balanced lab setting is **PL2 + hybrid**: the extra benign FP at PL2 is one corpus case and the ML layer covers CRS-only PL1/2 misses. The committed lab default remains PL1 (`.env.example`, `docker-compose.yml`) — changing it needs a group decision. These are small lab denominators, not production rates.

> **Correction note (2026-12-21):** the "PL2 + hybrid" sentence above is not supported by the table in this file. Hybrid PL1 and PL2 block the same 21/22 malicious cases (identical case IDs; sole true bypass `hpp-mal-004`), and PL1 has 0/15 benign blocks vs PL2's 1/15. The original sentence is retained as the historical record; the corrected interpretation is in `report/final-report-t03.md` §7 and `report/slides-t03.md` slide 9.

## Tool use audit

The locked 37-case runs used only the custom corpus/runner. Public-tool corroboration was run separately on 15/11/2026 against the same local lab: `sqlmap --tamper` cell logs are retained in `results/raw/sqlmap/` and summarized in [tools-corroboration](tools-corroboration-20261115.md); those runs are corroboration only and did not generate the frozen 37-case measurements. `wafw00f` output is quoted in that table but its raw terminal log was not retained — treat it as an unlogged observation. At 15/11 WAF-A-MoLE had not been run; do not attribute any of the frozen results to it. Update 03/12: WAF-A-MoLE was run separately at PL1–PL3 as negative corroboration (0 bypass); see [WAF-A-MoLE corroboration](wafamole-corroboration-20261203.md). The frozen 37-case numbers are unchanged.

## T03 alignment summary

- ModSecurity + OWASP CRS and a locally trained ML WAF were evaluated in isolated lab paths.
- The four C4 technique groups were measured across CRS-only, standalone ML, and hybrid at PL1–PL3.
- The project demonstrated a real WAF bypass, but its verified cause is arithmetic-tautology detection weakness, not a parser mismatch. No true bypass was confirmed for the parsing-discrepancy cases in this corpus.
- The project explains the distinction between WAF pass-through and application effect and has evidence linking WAF decisions to application outcomes.
- Scope stayed within the team's local Docker lab; no production WAF/WAF-as-a-Service was targeted.
- Cite the v1.4 matrix and HPP single-parameter control. Do not generalize the small curated corpus rates to real traffic.
