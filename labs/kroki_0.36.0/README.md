# Kroki 0.36.0 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162920 | PASS | 43 | evidence/CVE-2026-162920.pcap | poc/cve-2026-162920.py | REPORT-CVE-2026-162920.md | unauth POST http://127.0.0.1:32769/tikz/svg with TeX writing virtual font bchr7t.vf (nested ps: special) returned HTTP 200 and the Kroki container called back to the PoC listener GET /RV-7ca416a99ab38e39097536f1 via Ghostscript %pipe%; benign and top-level \special{ps:...} controls returned identical sanitized SVG with no callback |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
