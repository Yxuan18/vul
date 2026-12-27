# SPIP 4.4.25 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-111796 | PASS | 196 | evidence/CVE-2026-111796.pcap | poc/cve-2026-111796.py | REPORT-CVE-2026-111796.md | SPIP 4.4.25 anonymous public-forum post stored url_site=javascript:alert(document.cookie) (title 'XSS RV-039daff35f9981ee75309804'); public article page and admin moderation page both render <a href='javascript:alert(document.cookie)'>Click here RV-039daff35f9981ee75309804</a>; benign https link rendered normally; patched 4.4.26 rejected the same payload (preview=rejected direct=rejected stored=False js_anchors=[]); nonce=RV-039daff35f9981ee75309804 |
| CVE-2026-122032 | PASS | 211 | evidence/CVE-2026-122032.pcap | poc/cve-2026-122032.py | REPORT-CVE-2026-122032.md | SPIP 4.4.25 back-office /ecrire/?exec=articles: authenticated POST with GET where=benign and POST where=0=1 (mismatch bypasses spip_sanitize_from_request/vide) makes the article list empty; POST where=1=1/id_article=1 lists it; GET-only where=0=1 stays sanitized; boolean-blind subqueries on spip_auteurs.pass (length, substr prefix) work as an oracle [len>10 true=>listed; len<10 false=>empty; prefix $2y$ true=>listed; prefix XXXX false=>empty; char1 $ true=>listed; char1 Z false=>empty]; unauthenticated request redirected to login; nonce=RV-6444636fe45109edc09a2c5a |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
