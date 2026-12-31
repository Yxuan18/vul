# Joomla Fabrik (Joomla extension, fabrikar.com) 4.5.4 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155580 | PASS | 75 | evidence/CVE-2026-155580.pcap | poc/cve-2026-155580.py | REPORT-CVE-2026-155580.md | unauthenticated POST list filter (condition=REGEXP) on public Fabrik list id=1: benign contains/REGEXP=Alpha return only 'Alpha project'; false SLEEP payload fast; value "' OR IF(1=1,SLEEP(2),0) OR 'x'='y" delays the response by ~6s (3 rows x SLEEP(2)) and the subquery variant IF((SELECT COUNT(*) FROM jos_users)>0,SLEEP(2),0) also delays ~6s while its inverse is fast; lone quote returns HTTP 500 'Fabrik has generated an incorrect query for the list Lab Items' |
| CVE-2026-155583 | PASS | 132 | evidence/CVE-2026-155583.pcap | poc/cve-2026-155583.py | REPORT-CVE-2026-155583.md | unauthenticated POST list filter (condition=in/not_in) on public Fabrik list id=1: benign in 'Alpha project,Beta project' -> 2 rows, quoted 'Alpha project' -> Alpha only, not_in 'Alpha project' -> Beta,Gamma; quote-enclosed value escapes safeQuoteOne and breaks out - in "'x' ) OR SLEEP(2) OR ('y'" delays ~6s (3 rows x SLEEP(2), SLEEP(0) control fast), subquery (SELECT COUNT(*) FROM jos_users)>0 AND SLEEP(2) delays ~6s ((=0) control fast), not_in "'Alpha project' ) OR SLEEP(2) OR ('y'" delays ~2s (SLEEP(0) control fast), unknown-table payload returns HTTP 500 'Fabrik has generated an incorrect query for the list Lab Items' |
| CVE-2026-156698 | PASS | 141 | evidence/CVE-2026-156698.pcap | poc/cve-2026-156698.py | REPORT-CVE-2026-156698.md | unauthenticated POST to public Fabrik form id=2 (fileupload element, upload_delete_image=yes): plain submission leaves sentinel files intact; fabrik_fileupload_deletedfile[2][]=images/../fabrik-delete-target.txt deletes /var/www/html/fabrik-delete-target.txt (HTTP 200->404, file gone) and ../../tmp/fabrik-delete-target-outside.txt deletes /tmp/fabrik-delete-target-outside.txt outside the webroot, both responses 'Record added/updated'; control files stayed intact |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
