# Libre Space Foundation upsat-ecss-services 616003e 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162635 | PASS | 38 | evidence/CVE-2026-162635.pcap | poc/cve-2026-162635.py | REPORT-CVE-2026-162635.md | ECSS TC frame ST[8]/PERFORM_FUNCTION SET_VAL ADCS_TLE (payload 160 bytes incl nonce) over TCP reached power_control_api -> AddressSanitizer stack-buffer-overflow WRITE of size 1 at platform/adcs/power_ctrl.c:83 in power_control_api, tle_string[145] at offset 241 past the 145-byte array; controls: SET_VAL/ADCS_SPIN handled with rc=6 and no ASan, same ADCS_TLE frame with bad checksum rejected at unpack_pkt (rc=2) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
