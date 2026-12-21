# Linksys MR6350 1.1.3.216943 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155989 | PASS | 38 | evidence/CVE-2026-155989.pcap | poc/cve-2026-155989.py | REPORT-CVE-2026-155989.md | unauthenticated TLS-SRP username on sct_server:58056 executed the injected wget callback GET /RV-202c6ccc78e2825e8d622070/uid=0_gid=0_groups=0 (nonce RV-202c6ccc78e2825e8d622070); benign SRP user produced no callback |
| CVE-2026-155992 | PASS | 33 | evidence/CVE-2026-155992.pcap | poc/cve-2026-155992.py | REPORT-CVE-2026-155992.md | SRP username injection on sct_server:58057 made smcdb_auth return a credential row for a nonexistent login: trigger username returned SRP parameters (nonce RV-b1a5fc49c92b3d4c6d68de6c), false-predicate control and plain nonexistent control returned alert 115 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
