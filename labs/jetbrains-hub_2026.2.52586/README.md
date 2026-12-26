# JetBrains Hub 2026.2.52586 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159714 | PASS | 249 | evidence/CVE-2026-159714.pcap | poc/cve-2026-159714.py | REPORT-CVE-2026-159714.md | Hub Google Admins mapped to Google group name 'Administrators' (idpGroupName='Administrators', idpGroupId=null); two distinct Workspace groups share display name 'Administrators' (gid-1001 legit admins, gid-1002 attacker-created with attacker as member); after the Google sync attacker was added to 'Google Admins' (groups=['Registered Users', 'Google Admins']) and user creation flipped 403 -> 200, bystander (Engineering only) stayed 403 and out of the group |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
