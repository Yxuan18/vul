# LinkPi ENCSH 20260930 漏洞复现交付

LinkPi ENCSH（HI3521DV100，ARM32）固件 build 20260930 的漏洞迁移核验与复现交付。
20 条 VULN-* 由 ENC1 20260930 的 20 条 VULN-* 逐条迁移核验；CVE-2026-155911 / CVE-2026-155912 按用户要求本轮不复现。另：本轮回填 `VULN-relay-renamestorage-oldname-traversal`（PASS，读回 `/usr/local/etc/ssh_host_rsa_key`，见其报告）。

- 固件：`rootfs-encsh-20260930.zip`（70,549,671 字节，sha256 `9b45e5eba7bb44c863fb6fd0531a0cf48f7640f98906feb50932f6f3a9221004`）
  - `rootfs.img`（UBI）sha256 `f8b107ea895dc92630fae13fc7b84715d28929e38af6e6c1561cfeb8aa5dd5c2`
  - UBIFS 卷 `476251872/ubifs`（`ubireader_extract_files` + `fix_perms.py` 还原 inode 权限）
- 镜像：`linkpi-encsh:20260930`（`FROM scratch`，厂商 rootfs 原样 + `qemu-arm-static` + arm64 busybox 入口）
  - digest `sha256:362e488dc7f3b71244d1c1f06135935d33e8d3219161a313ebf4d8db543b4f67`
  - `docker run -itdP <image>` 只发布 80/tcp；nginx/1.22.1 + nginx-http-flv-module 1.2.4、PHP/8.0.28（php-fpm `-R`）
- ENCSH 与 ENC1 20260930 的关系：`/link/webflex` 全部 PHP、`/link/shell/*` 脚本、`/usr/nginx/conf/*`、
  `/usr/php/etc/*` 与 `bin/busybox`、`usr/php/sbin/php-fpm`、`usr/nginx/sbin/nginx`、`/link/bin/*`
  的 sha256 与 ENC1 **完全一致**；差异只在 `/link/config` 硬件相关 JSON（board/hardware/gpio/group/config/
  videoBuffer/edid/fac）与少 4 个文件（`link/bin/PTZ`、`link/impt/openFont.ttf`、`ko/extdrv/8821cu.ko`、`8852bu.ko`）。
- ENCSH 平台差异导致的核验差异（详见各报告 §2/§3）：
  1. `/link/bin/Monitor` 仍存在且二进制一致，但 `app.sh` 的 `mk_mon_monitor()` 把 `HI3521DV100` 排除，
     出厂启动链不会自动拉起 Monitor（`/RPC6` 默认无后端）；`VULN-jsonrpc-null-deref-dos` 需手工启动后实测。
  2. ENCSH 的 Monitor 里 `gpio` object 未注册：`gpio.getState` 直接触发同一 NULL 解引用；
     `VULN-jsonrpc-null-deref-dos` 的 PoC 基线改用 `remote.getState`。
  3. 其余 19 条在 ENCSH 上行为与 ENC1 一致，逐条动态验证 PASS。
- 动态验证：每条由 `repro-verify.sh` 真实跑 PoC + `dumpcap` 抓包（iface `lo0`）+ nonce 绑定。
- 新漏洞挖掘（hunt）：按 ENCSH 平台差异（芯片 HI3521DV100、busybox、daemon 集合、shell 脚本、
  硬件配置 JSON）做了针对性的 ≥7.0 挖掘，**未发现独立于上述 20 条之外的新 ≥7.0 问题**（后续在 ENC9 上挖出 `VULN-relay-renamestorage-oldname-traversal`，同源 `root.php` 在 ENCSH 同样成立，已回填 PASS）；
  ENCSH 差异导致的行为差异已并入 `VULN-jsonrpc-null-deref-dos`。检视面与结论见下节，
  其中 `link/upgrade.php` 的 `wget` 拼串即 CVE-2026-155912（本轮按用户要求不复现）。

## 新漏洞挖掘（hunt）记录

针对 ENCSH 平台差异（芯片、busybox、daemon 集合、shell 脚本、硬件配置 JSON）做了一次有针对性的
≥7.0 挖掘，结论：未发现能独立于既有 20 条族、且在 ENCSH 实测可复现的新 ≥7.0 问题。

- 已检视面与结论：
  - `/link/webflex/**/*.php` 全部 `exec`/`shell_exec`/`file_put_contents` 汇点：每个汇点都落在 20 条
    的某个族里（`relay.php` 未鉴权派发 `Ctx` 任意方法 + 任意文件写、`monitor.php` 未鉴权 `Link\Api`
    派发、4 个上传端点、nginx `/config` alias）；`link/upgrade.php` 的 `wget` 拼串即 CVE-2026-155912；
    `link/timer/healConf.php` 由 cron 本地调用，无网络触发入口。
  - nginx 配置（`nginx.conf`/`web.conf`/`rtmp.conf`/`.htaccess`）：12 个 `location`、`/RPC*` 反代
    （6001/6002/6003/6004/7010/7020/7030/7040/7050）、alias、`.htaccess` include；可外部触达入口
    均已覆盖。`/RPC3/4/5/7/8/9` 反代到其它 daemon（Encoder/PortCtrl/OLED 等），同属 libLinkBase RPC 面，
    本轮未在 ENCSH 上复现出可复用的独立漏洞。
  - daemon 集合：`service.json`（telnet/ssh/php/nginx/crond/onvif/ndi/sls 全 true）、`init/service.sh`、
    `app.sh`、`init/chip.sh`、`update.sh`、`filesystem.sh`、`gpio.sh`、`hardware.sh`；`telnetd`/`sshd`
    只在设备侧监听、镜像契约只发布 80/tcp，不在本轮可复现面内；脚本可控数据源（`hardware.json`
    gpio.mux/gpio.dir、`config.json` onvif suffix、`rtty.json`、cron 字段）均已由既有 20 条覆盖。
  - busybox 1.20.2 与芯片差异（`app.sh` 型号分支、`init/chip.sh` `himm` 序列）无新增可达汇聚点。
- 边界：只在 80/tcp 发布面做动态验证；要把 `/RPC3/4/5/7/8/9` 或 telnetd/sshd 纳入范围需先扩镜像暴露端口。
- 宿主机限制（如实记录）：macOS（Darwin / bash 3.2），`preflight.sh` 的 `os` 与 `bash >= 4.4` 两项必然 FAIL，
  其余项（docker/dumpcap/tshark/capinfos/python3/config）通过；构建目录内放了 GNU `timeout` shim 供 capture 脚本调用。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 222 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_658950ce.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 196 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_3eec0fd9.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 104 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 17116->17248 kB (+132 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 134 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_798bb24c.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_<hex>.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after; ENCSH diff: gpio.getState itself SIGSEGVs (gpio object unregistered), Monitor not in app.sh default_programs for HI3521DV100 |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_f24ac7ccc43dafa3bfb4be8c_c070358a.txt -> 'LPHAUTH_RV_f24ac7ccc43dafa3bfb4be8c_c070358a uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 370 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_e173e09b.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 164 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 38867 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_a9437329.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_1935544e.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_05d02c4e.php?c=id -> 'FWPROBE_RV-3162ef5694dc8eba0ff098de_05d02c4e\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_05d02c4e.txt -> 'FWPROBE_RV-3162ef5694dc8eba0ff098de_05d0' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_3df2f9ca.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_e42d04c4/x.php?c=id -> 'UPREN_RV_f4ede12bfdf9edc8bcd3bfb0_e42d04c4\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 152 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_028633b1.txt -> 'uid=0(root) gid=0(root) groups=0(root)\nnonce=RV-07dd5eb59717'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-uploadpatch-tar-symlink-rce | PASS | 50 | evidence/VULN-uploadpatch-tar-symlink-rce.pcap | poc/VULN-uploadpatch-tar-symlink-rce.py | REPORT-VULN-uploadpatch-tar-symlink-rce.md | GET /up_72382faf.php?c=id -> 'UPPATCH_RV-4fd693dd7187533c67a74177_72382faf\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_49c676b3.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_fdac1b31.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
