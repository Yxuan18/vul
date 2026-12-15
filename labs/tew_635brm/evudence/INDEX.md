# evidence/by-cve/INDEX.md

生成脚本 scripts/build-by-cve.sh，归属表只有一份: `evidence/by-cve/MAP.tsv`。
每个 CVE 的 pcap 由该 CVE 的 PoC 在独立 dumpcap 会话中抓取（lo, tcp port 18090 / 18083），
不是从别的包切出来的；批量包由 mergecap 合并下面所有存在且有帧的捕获。

| CVE | 结论 | 帧数 | 文件 | 说明 |
|---|---|---|---|---|
| CVE-2026-151115 | PASS | 132 | [`by-cve/CVE-2026-151115.pcap`](CVE-2026-151115.pcap) | vi_save -> cmd_agent_ap overwrite of /usr/www/blank.htm; nonce read back over HTTP |
| CVE-2026-151116 | PASS | 68 | [`by-cve/CVE-2026-151116.pcap`](CVE-2026-151116.pcap) | pre-auth long .htm path -> GOT[strspn]=system(); nonce file written to web root and read back |
| CVE-2026-151117 | PASS | 186 | [`by-cve/CVE-2026-151117.pcap`](CVE-2026-151117.pcap) | ping_test c4_IPAddr + vpn_connect/vpn_drop policy_name injections; 3 nonces read back |
| CVE-2026-15480 | PASS | 178 | [`by-cve/CVE-2026-15480.pcap`](CVE-2026-15480.pcap) | device_name overflow in rc start_httpd: quote-breakout cmd runs as root + ra=0x5a5a5a5a crash on serial console |
| CVE-2026-15481 | PASS | 340 | [`by-cve/CVE-2026-15481.pcap`](CVE-2026-15481.pcap) | ipoa_ipaddr reaches rc start_ipoa SYSTEM(); nonce read back over HTTP |
| CVE-2026-151118 | PASS | 186 | [`by-cve/CVE-2026-151118.pcap`](CVE-2026-151118.pcap) | (earlier delivery) pre-auth upnpd AddPortMapping/DeletePortMapping; 4 nonces read back |
| F5-upnpd-addportmapping-overflow | PASS | 50 | [`by-cve/F5-upnpd-addportmapping-overflow.pcap`](F5-upnpd-addportmapping-overflow.pcap) | (CVE-TBD) pre-auth upnpd AddPortMapping stack overflow: NewInternalClient offset 259 -> SIGSEGV epc=ra=0x5a5a5a5a, upnpd dead (DoS) |
| F6-setup.cgi-pcdb-overflow | PASS | 118 | [`by-cve/F6-setup.cgi-pcdb-overflow.pcap`](F6-setup.cgi-pcdb-overflow.pcap) | (CVE-TBD) setup.cgi mac_pc_dba overflow: add_apcdb offset 4420 + update_pcdb offset 4428 -> SIGSEGV epc=ra=0x5a5a5a5a |
| F7-edit-pcdb_list-injection | PASS | 136 | [`by-cve/F7-edit-pcdb_list-injection.pcap`](F7-edit-pcdb_list-injection.pcap) | (CVE-TBD) setup.cgi edit pcdb_list command injection: $() and quote-escape nonces read back over HTTP; ';' inside quotes literal |
| F7-edit-next_file-overflow | PASS | 54 | [`by-cve/F7-edit-next_file-overflow.pcap`](F7-edit-next_file-overflow.pcap) | (CVE-TBD) setup.cgi edit fw_rules.htm next_file offset 564 -> SIGSEGV epc=ra=0x5a5a5a5a (out_sel=1) |

批量包: `evidence/CVE-batch-tew635brm.pcap`（mergecap 合并）

## 校验

```sh
cd evidence/by-cve && sha256sum -c SHA256SUMS
```
