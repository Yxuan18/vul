# LinkPi ENC1 20260930 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->

| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155911 | PASS | 76 | evidence/CVE-2026-155911.pcap | poc/cve-2026-155911.py | REPORT-CVE-2026-155911.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| CVE-2026-155912 | PASS | 88 | evidence/CVE-2026-155912.pcap | poc/cve-2026-155912.py | REPORT-CVE-2026-155912.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
