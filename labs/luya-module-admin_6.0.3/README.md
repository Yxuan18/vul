# LUYA luya-module-admin 6.0.3 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163487 | PASS | 232 | evidence/CVE-2026-163487.pcap | poc/cve-2026-163487.py | REPORT-CVE-2026-163487.md | low-priv admin editor@luya.test read admin@luya.test user row from /admin/api-admin-timestamp (password_verification_token len=32, login_2fa_secret len=32, login_2fa_backup_key bcrypt), reset victim password via /admin/login/password-reset and passed 2FA with TOTP from the leaked seed; api-admin-user HTTP 200 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
