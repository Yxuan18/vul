# authorizer 2.5.3 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160897 | PASS | 312 | evidence/CVE-2026-160897.pcap | poc/cve-2026-160897.py | REPORT-CVE-2026-160897.md | attacker with victim mailbox+phone only: forgot_password(phone) seeded OTP row, resend_otp(email) gave challenge cookie + mailed OTP, verify_otp(email, otp) issued full access_token and profile readback shows victim-d9eadc50@lab.test/+1555047696 with enrolled_mfa_methods=['totp']; controls: password login withheld token (should_show_totp_screen=true), verify_otp without cookie=invalid session, wrong OTP=invalid otp, profile without token=rejected (nonce=RV-53ab378faffe1505eadbf310) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
