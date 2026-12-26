# LinkPi ENCS1Pro（SS928V100）20260930 漏洞复现交付

LinkPi ENCS1Pro（SigmaStar **SS928V100**，ARM aarch64）固件 build 20260930 的可复现实验环境与漏洞复现交付。
本目录含 **23 条**漏洞的 PoC / PCAP / 报告与 `MANIFEST.json` 契约：

- **20 条既有 VULN-\* 迁移核验**：均 PASS（BusyBox v1.31.1 的 tar 拒绝 symlink 成员）；
- **2 条本轮要求核验的新条目**：`VULN-jsonrpc-null-deref-netmanager-dos`、`VULN-relay-devmode-nginxconf-rce`，均 PASS；
- **1 条额外在本机实测 PASS 的批次新条目**：`VULN-relay-developerconf-webroot-switch`
  （同批 ENC4 / ENC2V3 交付已发现、本机型此前未登记；本机 webflex 与其一致，本轮实测 PASS，详见该条报告）。

> 本机 SoC 为 SigmaStar SS928V100（ARM aarch64，glibc 2.29），与同批 ENC2V2（SS528V100）Web 层文件逐字节一致，
> 但 `/link/bin` 的 aarch64 二进制按 SS928 SDK 重编，`hardware.json`（fac=`ENCS1Pro`、chip=`SS928V100`、SDI 输入、
> `gpio.type=sysfs`、`gpio.mux=""`、`gpio.index=0`）与内核模块不同。

## 环境（镜像）

- 镜像 tag：`linkpi-encs1pro:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
- 镜像 digest：`sha256:c4e3d9728c2f06a90bdd4b4c6f94fc2b228fda8924bc8faa8be6e3c9a751c506`
- 固件：`rootfs-encs1pro-20260930.zip`（195,911,448 字节，与 HTTP Content-Length 一致，sha256
  `aeaf0907b39e6fe3ad8258dabb89439196246f50444da5928b8772786c19b858`，下载来源
  `http://help.linkpi.cn:5735/upgrade/SS928/rootfs/rootfs-encs1pro-20260930.zip`，需经代理）；
  包内 `rootfs.ext4` 为 **Android sparse ext4 v1.0**（376.8 MiB = 395,106,396 字节，sha256
  `5b8e0c0ce7b23826573597f0671a0bdefe729d64b9a4b56fac69887c8addccd4`，块 4096 × 256000 块），
  sparse→raw 后 1,000 MiB（1,048,576,000 字节，sha256 `a62020ccdb1a0d7ab2f5c62b68f35e01b605d645ec50528d93628c3b829564d6`），
  `debugfs rdump` 解包。包内另有 `kernel`（10,820,802 字节）、`u-boot.bin`、`record.ext4`、`update.bin`、
  `lcd.bin`/`led.bin`/`logo.bin`/`logo.jpg`/`update.jpg` 等，未放进镜像。
- 镜像 = 厂商 rootfs 原样（`FROM scratch`）+ `qemu-aarch64-static`（7.2.22）+ arm64 静态 busybox（入口/healthcheck）；
  宿主同为 aarch64 但厂商静态自解包二进制在 Apple-silicon VM 上直接执行会 SIGILL，故 php-fpm / nginx 经 qemu 运行。
- 启动方式：`docker run -itdP` 只发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000，未发布）。
- 系统组件（厂商原样）：BusyBox **v1.31.1**（md5 `3497401985270feb47a4fe20fe9d207b`）；PHP **8.0.28**
  （php-fpm `-R`，root）；nginx **1.22.1** + nginx-http-flv-module **1.2.4**。
  厂商原二进制保留为 `/usr/nginx/sbin/nginx.bin`（sha256 `2f747d4e3e2a6ed905db3c5418ca351c2d778e26d8dd312cd5e46650d9a0c038`）；
  `/usr/php/sbin/php-fpm` sha256 `83ea327f8b413e89adaf56e898049f7c2e6c77fc762846b8cee4cb0125756564`。
- Web 层：`/link/webflex` 499 个文件、`/usr/nginx/conf` 与同批 ENC2V2（SS528V100）20260930 逐字节一致
  （`diff -rq` 无差异）；`/link/shell` 仅 `init/chip.sh` 不同（SS928 芯片初始化）。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-encs1pro:20260930$' | head -1)
docker run -itdP --name linkpi_encs1pro_20260930 "$IMG"
PORT=$(docker port linkpi_encs1pro_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login.php"   # 期望 200
```

### 一键验证

`bash $KIT/scripts/verify-image.sh <image> --port 80 --path /login.php --expect-code 200 --expect-title LinkPi`
→ 末行 `VERIFY_IMAGE: PASS`（本轮实测通过：/login.php -> HTTP 200，9132B，标题 LinkPi）。

## 默认凭据

- Web 管理后台：`admin` / `admin`（出厂 `link/config/passwd.json` 为 md5("admin")；见 `VULN-default-admin-creds`）。
- LPH 接口 Digest 硬编码 `admin:admin`（见 `VULN-lph-login-typejuggling-auth-bypass`）。

## 复现环境说明与已知现象

- 容器只起 vendor nginx 1.22.1（+ nginx-http-flv-module 1.2.4）与 php-fpm 8.0.28（`-R`，root）；
  其余 vendor daemon（NetManager / Monitor 等）不随镜像启动，按各报告 §4 用 `docker exec` 拉起
  （等价于真机 `init.sh` / `app.sh` 的启动顺序）。
- **Monitor 与 /dev/mem**：SS928V100 的 `/link/bin/Monitor` 启动时 `open('/dev/mem', O_RDWR|O_SYNC)` 并
  `mmap` 物理偏移 `0x1102e000` 的寄存器页；容器里没有 `/dev/mem`，open 失败后空指针崩溃、RPC 起不来
  （`VULN-jsonrpc-null-deref-dos` 的 §4 用 `docker exec` 在容器内建一个 512 MiB 稀疏普通文件 `/dev/mem`
  作为设备 devmem 的占位，再启动 Monitor；镜像未改）。
- **开发者模式的两条链**（`VULN-relay-devmode-nginxconf-rce`、`VULN-relay-developerconf-webroot-switch`）需要
  `mk_nginx_dev.sh` 的 `procExists nginx` 为真；容器内 qemu 启动的 nginx 进程 comm 是 `qemu-aarch64-st`，
  故 §4 用 `docker exec` 把 qemu 复制为 `/hostbin/nginx` 并重启同一个 vendor nginx 二进制（comm 变成 `nginx`，
  等价于真机 nginx 原生运行；二进制/镜像均未改）。
- 本机型有 `/link/bin/Monitor`（`app.sh` 的 `mk_mon_monitor` 只对 HI3521DV100 / 3531DV100 / 3531DV200 /
  3516CV610 跳过，`chip=SS928V100` 会启动）→ `/RPC6`(7020) 有后端，`VULN-jsonrpc-null-deref-dos` 打 `/RPC6`。
- `/link/bin` 集合：Encoder、Logger、Monitor、NetManager、OLED、PortCtrl、PTZ、Scriptor、gdb、mqtt、rtc、sls、
  frpc、avahi-daemon、dbus-daemon、gs12170、GSV2011、`onvif/`（`onvif_srvd`、`wsdd`）；本机无 `TFT`。
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频采集/SDI 硬件未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim 与
  `PATH` 前置后才通过 docker/dumpcap 项）。
- 镜像未做任何厂商二进制或配置改动。`/usr/nginx/sbin/nginx` 是 lab wrapper
  （`exec /qemu-aarch64-static /usr/nginx/sbin/nginx.bin "$@"`），厂商原二进制原样保留为 `nginx.bin`。

## 安全声明

默认口令弱，23 条漏洞中绝大多数可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未复现** CVE-2026-155911 / CVE-2026-155912（按要求只在 ENC1 交付保留）。
- 本轮 2 条指定新条目（均本机实测 PASS）：
  - `VULN-jsonrpc-null-deref-netmanager-dos`：`libLinkBase` `JsonRPCServer::call` 空指针缺陷的 `/RPC2` NetManager 入口，
    未认证 `POST /RPC2` 未知对象 → NetManager SIGSEGV（与 `/RPC6` Monitor 入口 `VULN-jsonrpc-null-deref-dos` 并列）。
  - `VULN-relay-devmode-nginxconf-rce`：未认证 `relay.php conf/updateDeveloperConf` 启用开发者模式 + `mk_nginx_dev.sh`
    把 `developer.json.current` 当路径组件（穿越到 `/root/usb/<dir>`）→ 攻击者 include 进 nginx 配置 → root RCE。
- 额外核验：`VULN-relay-developerconf-webroot-switch`（同批已有的开发者模式另一效果：未认证两条 `updateDeveloperConf`
  把 nginx Web 根从 `/link/webflex` 换成内置 `LCD` 项目 → 管理界面/API 404，持久化 `developer.json`）。
  该条同批 ENC4 / ENC2V3 已交付，本机 webflex 与其一致，本轮实测 PASS 并补齐三件套。
- 同批其它机型已交付、本轮未在 SS928V100 上单独复验的候选：`/RPC3` PortCtrl、`/RPC5` PTZ、`/RPC7` OLED、
  `/RPC8` Logger、`/RPC9` 的同一 `JsonRPCServer` 空指针路径（属同根因不同入口，未另立条）。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、视频采集/输出管线、telnetd/ssh 交互面、`/link/bin/onvif/onvif_srvd`+`wsdd` 的 ONVIF 面、
  `/socket.io`(7857)、`/logger.io`(7859)、`/webrtc`(8081) 等未启动的后端、其它固件版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 222 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_690ab8db.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_1f048689.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 108 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 22572->22732 kB (+160 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_097191f0.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_3c49fc84.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_a3bc471b.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_8356586411374f526d32e3af_ccc93bc1.txt -> 'LPHAUTH_RV_8356586411374f526d32e3af_ccc93bc1 uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 412 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_d6eece48.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 166 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 49181 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_d6428bbd.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_68957f45.php -> 'DEVMODE_RV-8481cd1964d17a0920e14217\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)' |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_eb8b3ac8.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_fe6deadd.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_ff5b40f1.php?c=id -> 'FWPROBE_RV-b868e7f65036018ae4870bec_ff5b40f1\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_ff5b40f1.txt -> 'FWPROBE_RV-b868e7f65036018ae4870bec_ff5b' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_eede1fda.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_07d5fb14/x.php?c=id -> 'UPREN_RV_2dcf68f5b8ef15225a82e350_07d5fb14\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_55d6b0c5.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-relay-developerconf-webroot-switch | PASS | 148 | evidence/VULN-relay-developerconf-webroot-switch.pcap | poc/VULN-relay-developerconf-webroot-switch.py | REPORT-VULN-relay-developerconf-webroot-switch.md | GET /login.php -> LCD project page (7692 bytes); /link/monitor.php -> 404 |

总计 23 条：PASS=23 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
