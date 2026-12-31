# LibreChat 0.8.9 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162891 | PASS | 125 | evidence/CVE-2026-162891.pcap | poc/cve-2026-162891.py | REPORT-CVE-2026-162891.md | OIDC login email_verified=false email=victim@example.com sub=attacker-oidc-sub-0001 accepted by LibreChat 0.8.9 -> session for pre-created victim ADMIN _id=67a0000000000000000000a1 (/api/user 200 role=ADMIN; /api/admin/verify 200; victim.openidId=attacker-oidc-sub-0001); controls: unauth /api/user 401; attacker-email login -> own USER _id=6b35d464bf4b510456e5fc60 admin-verify 403; nonce=RV-cf7058c7fe8c5c72086350b7 |
| CVE-2026-162898 | PASS | 128 | evidence/CVE-2026-162898.pcap | poc/cve-2026-162898.py | REPORT-CVE-2026-162898.md | authenticated USER attacker@evil.test posted /api/agents/chat/azureOpenAI with a user Azure key whose JSON sets azureOpenAIBasePath=http://w002-librechat-internal:9999/v1 and azureOpenAIApiInstanceName; LibreChat 0.8.9 sent the chat-completion request to the internal host (audit events +2) with administrator header x-admin-internal-secret=ADMIN-SECRET-REPRO-W002-7f3a9c and relayed the internal response body (INTERNAL-HOST-REACHED-OK admin_header=ADMIN-SECRET-REPRO-W002-7f3a9c) to the user; controls: unauth /api/agents/chat/azureOpenAI 401; standard user-provided openAI baseURL to the same internal host blocked by validateEndpointURL (invalid_base_url/restricted address, audit delta 0); nonce=RV-790f58836ca7d3b798ad550c |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
