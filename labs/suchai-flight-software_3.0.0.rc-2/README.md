# 交付 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162122 | PASS | 84 | evidence/CVE-2026-162122.pcap | poc/cve-2026-162122.py | REPORT-CVE-2026-162122.md | SUCHAI-Flight-Software 3.0.0.rc-2 src/system/cmdOBC.c obc_system() calls system(params) on the remote TC parameter string: TC 'obc_system id; uname -s' -> uid=0(root) + Linux; 'obc_system echo $(cat /etc/suchai/obc-secret.txt)' -> SUCHAI-OBC-SECRET-a1b2c3d4; 'touch /tmp/suchai_pwned' marker confirmed; unknown TC rejected (found=false, rc=-2); restricted control blocks remote obc_system (blocked=true, rc=-3, no secret) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
