# LinkPi ENC5 20260930 漏洞复现交付

LinkPi ENC5（HI3531DV100，ARM32）固件 build 20260930 的漏洞迁移核验与复现交付。
20 条 VULN-* 由 ENC1 20260930 的 20 条 VULN-* 逐条迁移核验（经最接近的 HI3531D 同族 ENCSH 20260930 交付对齐）；
CVE-2026-155911 / CVE-2026-155912 按用户要求本轮不复现。
另：本轮回填 `VULN-relay-renamestorage-oldname-traversal`（PASS，读回 `/root/.ssh/id_rsa`，见其报告）。

- 固件：`rootfs-enc5-20260930.zip`（75,119,340 字节，HTTP 200，Last-Modified 2026-10-10，
  `http://help.linkpi.cn:5735/upgrade/HI3531D/rootfs/rootfs-enc5-20260930.zip`）
  - zip sha256 `e6e85c9d25b34d9c07a8b958d239101d6195ae8f689abe4ceb257d446d473295`
  - `rootfs.img`（UBI，92,798,976 字节）sha256 `20f922bac6463bbb7c995a7cec4604d20a1b7d20ede59b808216fae198ea327f`
  - UBIFS 卷 `1423782055/ubifs`（`ubireader_extract_files` + `tools/fix_perms.py` 还原 inode 权限：
    dirs=311, files=1998, exec=872, links=1557）
- 镜像：`linkpi-enc5:20260930`（`FROM scratch`，厂商 rootfs 原样 + `qemu-arm-static` + arm64 busybox 入口）
  - digest `sha256:168be64ea80de34a8be325c6cf5fa339a5e261faeb1444d6ea456b2c4bee84b3`
  - `docker run -itdP <image>` 只发布 80/tcp；nginx/1.22.1 + nginx-http-flv-module 1.2.4、PHP/8.0.28（php-fpm `-R`）
  - `verify-image.sh` 实测 `/login.php` → 200
- ENC5 与 ENCSH 20260930 的关系（逐文件 sha256 对比，用于本次迁移核验）：
  - **相同**：`/link/webflex` 全部 PHP（499 个文件）、`/link/shell/*` 脚本（23 个中的 22 个，仅
    `link/shell/init/chip.sh` 因芯片不同）、`/usr/nginx/conf/*`、`/usr/php/etc/*`、`usr/nginx/sbin/nginx`、
    `usr/php/sbin/php-fpm` 与 ENCSH 逐字节一致；`/link/config/passwd.json` 相同
    （`admin` md5 `21232f29...`、`superadmin` md5 `8136684e...`）。
  - **不同**：
    1. 芯片 **HI3531DV100**（`/link/config/hardware.json`：`fac=enc5`、`model=ENC5`；5 路 HDMI 输入
       `HDMI-A..HDMI-E`）。vendor daemon（Encoder/NetManager/Logger/OLED/PortCtrl/mqtt/rtc/sls）与
       `usr/lib/libLinkBase.so.1.0.0` 等库为 HI3531DV100 对应构建，sha256 与 ENCSH 不同。
    2. ENCSH 的 `/link/bin/Monitor` 在 ENC5 **不存在**（`app.sh` 的 `mk_mon_monitor()` 也对 `3531DV100`
       返回空串），`/RPC6` → 127.0.0.1:7020 默认无后端。ENC5 `init.sh` 第 16 行默认拉起
       `/link/bin/NetManager &`（`/RPC2` → 6002）。
    3. ENC5 另带 `link/bin/PTZ`、`link/bin/dl_sdi_fw`（ENCSH 无）；`/link/bin/frpc` 与
       `/link/config/rproxy/{frpc.ini,ngrok.cfg,tailscale.json,webrtc.json}` 同族存在，`frpc` 仅当
       `config.json` 的 `frp==true` 才由 `app.sh` 的 `mk_frp_monitor()` 拉起。
    4. `bin/busybox` 同为 BusyBox v1.20.2 但构建日期不同（ENC5 2017-11-24，ENCSH 2018-05-30）。
    5. `/etc/group` 不同：ENC5 `root::0:` + `audio:x:1001:root`（`id` 输出 `uid=0(root) gid=0 groups=0,1001(audio)`），
       ENCSH 为 `audio:x:0:audio`（`uid=0(root) gid=0(audio) groups=0(audio)`）。
    6. ENC5 新增 `link/config/audio/*`、`link/config/rpc.json`（`server=192.168.1.129, port=7788`）、
       `etc/openvpn/*`、`root/.ssh/*`、`ko/hi3531d_*.ko`、`ko/extdrv/*`、`/link/fac/{enc5,enc9,sdi,dsh,enc2}/*`。
- ENC5 平台差异导致的核验差异（详见各报告 §2/§3）：
  1. `/link/bin/Monitor` 不存在 → `/RPC6` 默认无后端。`VULN-jsonrpc-null-deref-dos` 迁移为走
     `/RPC2`（NetManager 6002，默认由 `init.sh` 拉起），基线方法改用 `net.getState`；同一
     `libLinkBase.so.1.0.0` 的 `JsonRPCServer::call`（ENC5 偏移 0x2ff30，空指针解引用点 0x30150
     `ldr r0,[sp,#0x94]` / 0x30154 `ldr r3,[r0]`）在 ENC5 上实测 200 → 502 → 502（qemu SIGSEGV）。
  2. 其余 19 条在 ENC5 上行为与 ENC1/ENCSH 一致，逐条动态验证 PASS。
- 动态验证：每条由 `repro-verify.sh` 真实跑 PoC + `dumpcap` 抓包（iface `lo0`）+ nonce 绑定
  （nonce 取自本次 `repro-verify` 运行日志，`MANIFEST.json` 同名；pcap 原始字节含 `X-Repro-Nonce`）。

## 新漏洞挖掘（hunt）记录

针对 ENC5 平台差异（HI3531DV100 芯片、5 路编码器、busybox、daemon 集合、shell 脚本、硬件配置 JSON、
新增文件）做了一次有针对性的 ≥7.0 挖掘，结论：**未发现能独立于既有 20 条族、且在 ENC5 80/tcp
发布面实测可复现的新 ≥7.0 问题**。

- 已检视面与结论：
  - `/link/webflex/**/*.php` 全部 `exec`/`shell_exec`/`file_put_contents` 汇点（499 个文件与 ENCSH
    逐字节一致，已按 ENC1/ENCSH 的审计结论逐族归类）：每个汇点都落在 20 条中的某个族里；
    `link/upgrade.php` 的 `wget` 拼串即 CVE-2026-155912（按用户要求不复现）；
    `link/timer/healConf.php` 由 cron 本地调用，无网络触发入口。
  - nginx 配置（`nginx.conf`/`web.conf`/`rtmp.conf`/`.htaccess`）：`/RPC`…`/RPC9` 反代
    （6001 Encoder / 6002 NetManager / 6003 PortCtrl / 6004 mqtt / 7010 PTZ / 7020 无后端 / 7030 OLED /
    7040 Logger / 7050）、`/config` alias、`.htaccess` include；可外部触达入口均已覆盖。
  - daemon 集合：`init.sh`、`app.sh`、`init/chip.sh`、`update.sh`、`filesystem.sh`、`gpio.sh`、
    `hardware.sh`；`telnetd`/`sshd` 仅设备侧监听，镜像契约只发布 80/tcp，不在本轮可复现面内。
  - ENC5 特有面：
    - `link/bin/PTZ`（`/RPC5` → 7010）：属于 libLinkBase RPC 面；本轮未测其方法（不形成独立结论）。
    - `link/bin/dl_sdi_fw`：`app.sh` 仅在 `fac == sdi` 时调用，ENC5 (`fac=enc5`) 不调用；无外部触发入口。
    - `link/config/rproxy/frpc.ini` 等：`frpc` 仅在 `config.json` 的 `frp==true` 时由 `app.sh` 拉起；
      `frpc.ini` 由 `relay.php`→`Conf::saveConfigFile` 可写，但那是既有任意文件写族
      （`VULN-relay-saveconfigfile-filewrite-rce`）的利用面，不构成独立新漏洞。
    - `link/config/rpc.json`（`192.168.1.129:7788`）：在 `/link/shell` 与 nginx 配置中未找到引用；
      未发现可外部触发路径。
    - `etc/openvpn/client.ovpn`（`remote 120.78.2.184`）与私钥、`root/.ssh/id_rsa` / `authorized_keys`：
      固件内静态密钥/隧道配置，属设备资产问题；无网络可达的利用入口（80/tcp 发布面内），
      不构成 ≥7.0 可复现漏洞（未在报告中单列）。
    - `ko/hi3531d_*.ko` / `ko/extdrv/*`、`/link/fac/*`、`link/config/audio/*`：未发现新的网络可达 sink。
  - busybox v1.20.2 构建日期差异、`init/chip.sh` 的 `himm` 序列：无新增可达汇聚点。
- 边界：只在 80/tcp 发布面做动态验证；`/RPC`/`/RPC3`/`/RPC4`/`/RPC5`/`/RPC7`/`/RPC8`/`/RPC9`
  后端的各 daemon 方法与 telnetd/sshd 面未展开；要纳入范围需先做针对性验证。
- 宿主机限制（如实记录）：macOS（Darwin / bash 3.2），`preflight.sh` 的 `os` 与 `bash >= 4.4` 两项必然 FAIL，
  其余项（docker/dumpcap/tshark/capinfos/python3/config）通过；构建目录内放了 GNU `timeout` shim 供 capture 脚本调用。
- 镜像健康检查说明：`HEALTHCHECK` 沿用同族 ENCSH 的脚本（`busybox nc -w 5` 请求 `127.0.0.1/login.php`），
  该 busybox 1.35 的 `nc` 在 stdin EOF 后立即关连接、读不到响应，容器会被标 `unhealthy`；
  服务本身正常（容器内 `wget http://127.0.0.1/login.php` → 200，`verify-image.sh` PASS）。本轮未改镜像
  以保持 digest 与同族一致，如实记录。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 222 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_5f13a68c.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 182 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_3f667ad3.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 106 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 84 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 15356->15516 kB (+160 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 134 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_eb386c9f.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_9d858556.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_5d076f79d4f19eb61e242d62_c0439461.txt -> 'LPHAUTH_RV_5d076f79d4f19eb61e242d62_c0439461 uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 64 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 370 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_b78d9f1a.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 166 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 62954 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_d7ffa975.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_b0e66e34.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_1999255d.php?c=id -> 'FWPROBE_RV-6872f64c187cc9ad3e2657df_1999255d\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_1999255d.txt -> 'FWPROBE_RV-6872f64c187cc9ad3e2657df_1999' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_d615bf67.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 90 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_3e0b1524/x.php?c=id -> 'UPREN_RV_630d2a28d6ad9c162f76af41_3e0b1524\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 152 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_1d9b56a3.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadpatch-tar-symlink-rce | PASS | 50 | evidence/VULN-uploadpatch-tar-symlink-rce.pcap | poc/VULN-uploadpatch-tar-symlink-rce.py | REPORT-VULN-uploadpatch-tar-symlink-rce.md | GET /up_492fa8bc.php?c=id -> 'UPPATCH_RV-15584f7ee6250b83d46ba7ad_492fa8bc\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_1496d70d.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA3+zAQM59PJyh'; -----BEGIN RSA PRIVATE KEY----- |

总计 21 条：PASS=21 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
