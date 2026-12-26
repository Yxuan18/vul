# rpc-websockets 10.0.4 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159427 | PASS | 79 | evidence/CVE-2026-159427.pcap | poc/cve-2026-159427.py | REPORT-CVE-2026-159427.md | rpc-websockets 10.0.4 Server._runMethod uncaught TypeError crash: ws rpc.on params=123 -> no JSON-RPC reply, /healthz down + TCP port closed; controls: params=["chat"]=ok, params="chat"=-32600, params=["no_such_event"]=handled, pid 1 alive through all controls then died; nonce=RV-cbb9b2288e5476c562e2b927 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
