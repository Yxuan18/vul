# engine.io 6.6.13 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160211 | PASS | 140 | evidence/CVE-2026-160211.pcap | poc/cve-2026-160211.py | REPORT-CVE-2026-160211.md | Engine.IO 6.6.13 handleUpgrade() async allowRequest window: WebSocket upgrade RST -> uncaught 'error' event (ECONNRESET) crashes Node process; /healthz down + no HTTP answer on fresh TCP; controls: 101+RST alive, non-eio RST alive, FIN alive, pid 1 alive through all controls then died; nonce=RV-e86e5245d5bba261991faef1 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
