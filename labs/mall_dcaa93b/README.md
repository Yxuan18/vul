# mall dcaa93b 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162941 | PASS | 84 | evidence/CVE-2026-162941.pcap | poc/cve-2026-162941.py | REPORT-CVE-2026-162941.md | alg=none token (header={"alg":"none"}, empty sig) accepted by JwtTokenUtil.getPayloadFromToken: /admin/info code=200 username=admin roles=['超级管理员']; /brand/list code=200 total=12; impersonated user 'test'; controls: no-cred 401, HS256 wrong-key 401, alg=none non-empty-sig 401 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
