# LinkPi VGA1 20260930 漏洞复现交付

固件：`rootfs-vga1-20260930.zip`（234,660,420 字节，sha256 `e3914a821e56a468ccffafce7da6acae6bda90a7795881543c34b8511fe8b1e3`，
来源 `http://help.linkpi.cn:5735/upgrade/SS524/rootfs/rootfs-vga1-20260930.zip`，Last-Modified 2026-10-29 08:32:54 GMT），
镜像 `linkpi-vga1:20260930`（digest `sha256:77775c2195743913311279b8b7973c541536174d9eccbbc1b70bfa2b223ac6b2`）。
本机（SS524V100，ARM32 EABI5，glibc 2.29 armhf；厂商二进制经 qemu-arm-static 运行）与 ENC1 20260930 的
`/link/webflex`（499 文件）与 `/usr/nginx/conf`（24 文件）逐字节一致；`/link/shell` 仅 `cron.sh`、`init/chip.sh`
不同；`/link/bin` 含 `Monitor`（`/RPC6`→127.0.0.1:7020，只注册 `remote` 一个对象）与 `IT6630`；
BusyBox 为 v1.31.1（与 ENC1V3 相同：`uploadPatch.php` 的 tar symlink 被拒）。详见各报告 §3。
共 22 条 VULN 核验：22 PASS（实测，见下表）——20 条从 ENC1 迁移（均 PASS）+
2 条 VGA1 新发现（均 PASS）。其中 `VULN-relay-renamestorage-oldname-traversal`
为 ENC9 同源条目（同一 `root.php` `renameStorageFile()` 的 `oldName` 未校验；本固件 `/root/.ssh` 只有 `known_hosts`，
以 `/usr/local/etc/ssh_host_rsa_key` 作 root-only 读回证据）。`VULN-jsonrpc-null-deref-dos` 经 `/RPC6` 的
`/link/bin/Monitor` 复现（`libLinkBase.so.1.0.0` 同源 `JsonRPCServer::call` 空指针解引用，偏移按 VGA1 构建重新核对）。
两条新发现（同芯片 SS524V100 的 UVC2 / DP01 / REC1 20260930 同根因，本轮在 VGA1 实测 PASS）：
`VULN-relay-devmode-nginxconf-rce`（未认证 `root/createStorageFolder` → `uploadStorage.php` 落 `project.json` /
`hook.php` / `x.conf` 到 `/root/usb/<dir>/{w,n}` → `conf/updateDeveloperConf` 写 `developer.json`（`enable=false`
再 `enable=true`）→ `mk_nginx_dev.sh` 以 `current=../../../root/usb/<dir>` 路径穿越覆盖 `web.conf` → 注入 fastcgi
location 执行上传 PHP，root RCE，CVSS 9.8；容器复现时需用 `docker exec` 把同一 vendor nginx 原生重启使
`ps -eo comm`=nginx，见该报告 §3/§4）与 `VULN-jsonrpc-null-deref-netmanager-dos`（`/RPC2` 未登记 object →
`JsonRPCServer::call` NULL 解引用 → NetManager SIGSEGV，与 `/RPC6` Monitor 条目并列，CVSS 7.5）。
每份 `REPORT-VULN-*.md` 的 `## 关键步骤 HTTP 报文` 一节是从本次 PCAP 提取的原始请求/响应，可直接粘贴进 Burp Repeater 重放。
未复现 CVE-2026-155911 / CVE-2026-155912；除上述 2 条新发现外无其它新增确认漏洞。

## 复现状态（自动生成）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 330 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_82cef825.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 242 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_be2aee1d.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 106 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 25008->25132 kB (+124 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_c288ed3a.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.no_such_method -> HTTP 200; POST /RPC6 rpcz_1fc0c5e4.no_such_method -> HTTP 502; recheck /RPC6 remote.no_such_method -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_2d72b2819a0033e8d8710e78_e6e693c3.txt -> 'LPHAUTH_RV_2d72b2819a0033e8d8710e78_e6e693c3 uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 384 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_87e4cec4.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 164 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 35433 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_d46a2a0a.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_5eff7740.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_7120955f.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_60e13ff8.php?c=id -> 'FWPROBE_RV-d537d47d312232f5991ed06f_60e13ff8\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_60e13ff8.txt -> 'FWPROBE_RV-d537d47d312232f5991ed06f_60e1' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_e2262bfb.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_384e449a/x.php?c=id -> 'UPREN_RV_7ebfecb6285544515a9c15b4_384e449a\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 164 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_9f782bea.txt -> 'uid=0(root) gid=0(root) groups=0(root)\nnonce=RV-bb6573198ddc'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_bf35a316.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_024527d2.php -> 'DEVMODE_RV-2a8e612da3c1c43516fba2f1\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)' |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
