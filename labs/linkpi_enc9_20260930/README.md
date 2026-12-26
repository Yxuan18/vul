# LinkPi ENC9 20260930 漏洞复现交付

- 固件：`rootfs-enc9-20260930.zip` sha256 `362cfdb2ad10af2eacaa325f30bf19c2be4646ba7dccc25f3231bb6288825379`
  （75,118,323 B，与 HTTP `Content-Length` 一致）；解包 `rootfs.img` sha256
  `da42a896ea42d559af26af657b9f21b8cfc424b584b3d6ed11f3da002357bb36`
  （UBI/UBIFS，ubi_reader 展开 image_seq 1942890026；`fix_perms.py` 还原 inode 权限）。
- 镜像：`linkpi-enc9:20260930`，digest
  `sha256:a572156534f3592c827fc088c307444e556412af618bf33ae65fdb1bca201386`
  （vendor rootfs + qemu-arm-static + host busybox；`docker run -itdP` 只发布 80/tcp；
  `verify-image.sh`：`/login.php` 200、`/dashboard.php` 302 → `VERIFY_IMAGE: PASS`）。
- 范围：把 ENC1 20260930 的 20 条 `VULN-*` 在 ENC9 上逐条迁移核验，**20/20 PASS**；
  按要求不复现 `CVE-2026-155911` / `CVE-2026-155912`；另新增 1 条本轮新挖掘的
  `VULN-relay-renamestorage-oldname-traversal`（PASS）。
- 平台差异（影响迁移方式）：ENC9 的 rootfs 与 ENC2（同 SoC HI3531DV100、同 build 20260930）
  除 13 个配置数据文件外**逐字节相同**（3555 个文件、二进制/脚本/nginx/php/shell 全部一致）：
  `hardware.json`（`fac/model=ENC9`、9 路 HDMI-A..I、`chip HI3531DV100`、gpio `gpio15_0` 同）、
  `board.json`（9 路 HDMI 的 did/cid/mode）、`group.json`（type ENC9）、`config.json`
  （9 路输入，76734 B，ENC2 为 52618 B）、`netManager.json`（`ignore` 少 `eth1`）。
  因此 ENC1→ENC2 的迁移结论、daemon 集合（Encoder/NetManager/PortCtrl/mqtt/PTZ/OLED/Logger）与
  `/link/webflex`、`/usr/nginx/conf`、`/link/shell` 全部原样适用。
- 新挖掘（本轮）：`VULN-relay-renamestorage-oldname-traversal` —— `/link/relay.php` →
  `Link\Ctx\Root::renameStorageFile()` 的 `oldName` 未做路径校验（`dir`/`newName` 有校验），
  `../../` 把任意文件（实证 `/root/.ssh/id_rsa`）移入 `/root/usb`，再经 nginx 未认证
  `/files/` 读走（C:H/I:L，CVSS 8.2）。同源代码在 ENC1/ENC2 的 `root.php` 里字节相同
  （sha256 `b7dd64c49c2d69f2f4a664abe43a760bc244203b4d2869d189dbc8a0934bfc0f`），
  上一轮报告误判该组存储方法「都走 `resolveUsbPath()`」，本轮更正。
- 已知但未单列：同入口 `Link\Ctx\System::set_sys_date` 与 `VULN-monitor-api-auth-bypass-rce`
  同根因（同一 `monitor.php` 分发器、另一 sink）；`/link/webflex/link/upgrade.php` 的 `name`
  命令注入（CVE-2026-155912，按要求不复现）；`/link/webflex/link/ctx/root.php` 的
  `Root::delResFile`（CVE-2026-155911，按要求不复现）。
- 每条三件套：`poc/VULN-*.py` + `evidence/VULN-*.pcap`（含本次 nonce）+
  `REPORT-VULN-*.md`（含「关键步骤 HTTP 报文」原始报文块），清单见 `MANIFEST.json`。

## 复现状态（自动生成）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 298 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_89120c77.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 206 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_14217e2d.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 108 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 84 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 15364->15496 kB (+132 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_8f8d1ce7.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC2 net.no_such_fn -> HTTP 200; POST /RPC2 rpcz_3b01c1c3.no_such_method -> HTTP 502; recheck /RPC2 net.no_such_fn -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_26fe8fe23f5af4be6f02de43_b943d79a.txt -> 'LPHAUTH_RV_26fe8fe23f5af4be6f02de43_b943d79a uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 440 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_31ea81af.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 170 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 76734 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_fc8a1877.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_dac728e4.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_5614a2f3.php?c=id -> 'FWPROBE_RV-75a0a37cf8546921a4bdbf49_5614a2f3\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_5614a2f3.txt -> 'FWPROBE_RV-75a0a37cf8546921a4bdbf49_5614' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_520fc1aa.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_d12b72db/x.php?c=id -> 'UPREN_RV_a81f20d565c2b7b86498f7f9_d12b72db\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 164 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_44406af9.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadpatch-tar-symlink-rce | PASS | 50 | evidence/VULN-uploadpatch-tar-symlink-rce.pcap | poc/VULN-uploadpatch-tar-symlink-rce.py | REPORT-VULN-uploadpatch-tar-symlink-rce.md | GET /up_4566fd2f.php?c=id -> 'UPPATCH_RV-344bd6605d4337baa9f19c99_4566fd2f\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_376e8ecf.key -> '-----BEGIN RSA PRIVATE KEY----- ...' (Root::renameStorageFile oldName traversal) |

总计 21 条：PASS=21 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
