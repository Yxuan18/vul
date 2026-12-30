# Arkeep 0.5.2 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161178 | PASS | 288 | evidence/CVE-2026-161178.pcap | poc/cve-2026-161178.py | REPORT-CVE-2026-161178.md | non-admin role=user created policy whose sources[1] is '--password-command=/bin/sh -c ...'; scheduler ran it on agent within 44s; agent host wrote /proof/arkeep-rce-<nonce>.txt with uid=0(root) + nonce + hostname; control: non-admin hook_pre_backup -> HTTP 403 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
