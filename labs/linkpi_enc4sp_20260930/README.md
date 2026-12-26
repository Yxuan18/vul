# LinkPi ENC4SP（SS528V100）20260930 漏洞复现交付

LinkPi ENC4SP（SigmaStar SS528V100，ARM aarch64）固件 build 20260930 的可复现实验环境与漏洞复现交付。
本目录含 22 条漏洞的 PoC / PCAP / 报告与 `MANIFEST.json` 契约：20 条既有 VULN-* 迁移核验
（全部 PASS），2 条本轮核验的新发现条目
（`VULN-jsonrpc-null-deref-netmanager-dos`、`VULN-relay-devmode-nginxconf-rce`，均 PASS）。

> 与同批其它 LinkPi 机型是不同机型：本机 SoC 为 SigmaStar SS528V100（ARM aarch64），
> `hardware.json` 的 `fac`/`model` 为 `ENC4SP`，4 路 **SDI** 输入（SDI-1..SDI-4，`board.json` 走 `chip=fpga`），
> 无 HDMI 输入；目录因此命名为 `linkpi_enc4sp_20260930`。

## 环境（镜像）

- 镜像 tag：`linkpi-enc4sp:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
- 镜像 digest：`sha256:c92cc02435a15bc1ed936258b4dbe3b58d27de881864f90c5a0851dd2d06c33a`
- 固件：`rootfs-enc4sp-20260930.zip`（192,648,074 字节，与 HTTP Content-Length 一致；sha256
  `53d14788487faccec7b586ba957ed4d9dd9f8d1db6e507928c6f8157264c0e79`，下载来源
  `http://help.linkpi.cn:5735/upgrade/SS528/rootfs/rootfs-enc4sp-20260930.zip`，需经代理）；
  包内另有 `kernel`（11,984,568 字节，sha256 `fe2f2c6d…`）、`u-boot.bin`、`record.ext4`、`config`、
  `lcd.bin`、`logo.bin`、`logo.jpg`、`oled_update.bin`、`update.bin`、`update.jpg`（未进镜像）。
  `rootfs.ext4` 为 Android sparse ext4 v1.0（392,808,408 字节，sha256
  `6ad2cae3d37082efa3b9ddf86451de02e683be6f981db2187f6b28371075fe78`，block 4096 × 256000 块、
  4261 chunks；sparse→raw 后 1,048,576,000 字节 sha256
  `1f30a2769c7fb9e1af0d63ce5f87ff98ca6695cd1034294e1de4e45aab6b954b`），`debugfs rdump` 解包。
- 镜像 = 厂商 rootfs 原样（`FROM scratch`）+ `qemu-aarch64-static`（7.2.22）+ arm64 静态 busybox（入口/healthcheck）；
  宿主同为 aarch64 但厂商 UPX 加壳静态二进制在 Apple-silicon Linux/arm64 VM 上直接执行会 SIGILL，
  故 php-fpm / nginx 经 qemu 运行。
- 启动方式：`docker run -itdP` 只发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000，未发布）。
- 系统版本：BusyBox **v1.31.1**（2023-01-30 15:39:25 CST，md5 `3497401985270feb47a4fe20fe9d207b`）；
  PHP **8.0.28**（php-fpm `-R`，root）；nginx **1.22.1** + nginx-http-flv-module **1.2.4**。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-enc4sp:20260930$' | head -1)
docker run -itdP --name linkpi_enc4sp_20260930 "$IMG"
PORT=$(docker port linkpi_enc4sp_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login.php"   # 期望 200
```

### 一键验证

`bash $KIT/scripts/verify-image.sh <image> --port 80 --path /login.php --expect-code 200 --expect-title LinkPi`
→ 末行 `VERIFY_IMAGE: PASS`（本机实测：`/login.php` 200、9,132 字节、title `LinkPi`）。

## 默认凭据

- Web 管理后台：`admin` / `admin`（出厂 `link/config/passwd.json` 为 md5("admin")；见 `VULN-default-admin-creds`）。
- LPH 接口 Digest 硬编码 `admin:admin`（见 `VULN-lph-login-typejuggling-auth-bypass`）。

## 复现环境说明与已知现象

- 容器只起 vendor nginx 1.22.1（+ nginx-http-flv-module 1.2.4）与 php-fpm 8.0.28（`-R`，root）；
  其余 vendor daemon（NetManager / Monitor / PTZ 等）不随镜像启动，按各报告 §4 用 `docker exec` 拉起
  （等价于真机 `init.sh` / `app.sh` 的启动顺序）。
- 本机型有 `/link/bin/Monitor`（`app.sh` 的 `mk_mon_monitor` 只对 HI3521DV100 / 3531DV100 / 3531DV200 /
  3516CV610 跳过，`chip=SS528V100` 会启动）→ `/RPC6`(7020) 有后端，`VULN-jsonrpc-null-deref-dos` 打 `/RPC6`。
- `/link/webflex`（499 个文件）、`/usr/nginx/conf`、`/link/shell` 与同批 ENC2V2（SS528V100）20260930、
  ENC4（SS528V100）20260930 **逐字节一致**（`diff -rq` 无差异；`link/webflex/link/relay.php` md5
  `49679cccf6860c9d75e3e23e1c1381e7`）；`/usr/nginx/sbin/nginx`、`/usr/php/sbin/php-fpm`、
  `/link/bin/Monitor`、`/link/bin/NetManager` 二进制亦一致。
- 板级配置：`hardware.json` fac=`ENC4SP`、model=`ENC4SP`、chip=`SS528V100`，`interfaceV` 为 SDI-1..SDI-4；
  `gpio.type=sysfs`、`gpio.name=gpio25_1`、`gpio.index=201`、`gpio.mux=bspmm 0x010FF0048 0x1000`；
  `group.json` type=`ENC4SP`；`/link/config/fac`=`ENC4SP`；`version.json` sys=`5.4.0 build 20260930`；
  `board.json`/`config.json` 的输入为 4 路 SDI（`chip=fpga`）、无 HDMI。
- `/link/fac` 下还带其它同芯片机型的 fac 目录（`C528V100 ENC2_SS528 ENC2V3 ENC4_SS528 ENC4SP ENC5V2 ENC8`），
  同一 rootfs 包被 SS528 系列机型共用。
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频采集/SDI 硬件未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim）。
- 镜像未做任何厂商二进制或配置改动。`/usr/nginx/sbin/nginx` 是 lab wrapper
  （`exec /qemu-aarch64-static /usr/nginx/sbin/nginx.bin "$@"`），厂商原二进制原样保留为 `nginx.bin`
  （sha256 `2f747d4e3e2a6ed905db3c5418ca351c2d778e26d8dd312cd5e46650d9a0c038`）。

## 安全声明

默认口令弱，22 条漏洞中绝大多数可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未复现** CVE-2026-155911 / CVE-2026-155912（按要求只在 ENC1 交付保留）。
- 本轮核验的 2 条新发现条目（均 PASS）：
  - `VULN-jsonrpc-null-deref-netmanager-dos`：同一 `libLinkBase` `JsonRPCServer::call` 空指针缺陷的 `/RPC2` NetManager 入口
    （与 `VULN-jsonrpc-null-deref-dos` 的 `/RPC6` Monitor 入口并列），未认证 `POST /RPC2` 未知对象 → NetManager SIGSEGV（502）。
  - `VULN-relay-devmode-nginxconf-rce`：未认证 `relay.php conf/updateDeveloperConf` 启用开发者模式 + `mk_nginx_dev.sh`
    把 `developer.json.current` 当路径组件（穿越到 `/root/usb/<dir>`）→ 攻击者 include 进 nginx 配置 → root RCE。
    容器内该链需要 nginx 的进程 comm 为 `nginx`（`procExists nginx`）；真机原生运行满足，本容器用 `docker exec`
    把 qemu 复制为 `/hostbin/nginx` 重启同一 vendor 二进制来满足（报告 §3/§4 写明），vendor 二进制与镜像未改。
- 本轮**新挖掘**（攻击面逐个核验，未发现可独立立条的新漏洞，如实记录已做的探测）：
  - **uploadConf.php / busybox unzip**（此前同批交付标注未测）：容器内实测 BusyBox v1.31.1 的 `unzip`
    会剥除成员名的前导 `../`（`unzip: removing leading '../' from member names`，解到 `/tmp/cfg/webflex/ztrav.php`），
    并**拒绝** zip 内的 symlink 成员（`unzip: can't create symlink 'zlink' to '/link/webflex'`，rc=1）。
    → 未形成 zip 路径穿越/符号链接写 webroot 的新路径（题目仅剩已交付的 `tzselect` 命令注入 `VULN-uploadconf-tzselect-rce`）。
  - **`/RPC5` PTZ**：`docker exec` 拉起 `/link/bin/PTZ`（`QT_QPA_PLATFORM=minimal`）后 7010 监听、对象 `ptz` 可调用
    （`ptz.onGetOnvifDeviceList` → 200 `[]`）；`POST /RPC5` 未知 object（`rpcz_deadbeef.no_such_method`）→ HTTP 502，
    容器日志 `qemu: uncaught target signal 11 (Segmentation fault)`。与已交付的 `/RPC6` Monitor、`/RPC2` NetManager
    **同根因（`JsonRPCServer::call` 空指针）不同入口**，按同批交付口径不另立条（README/报告已记录）。
  - **`ptz.onCheckOnvifDevice`**（enc1 分析记的 gSOAP/SSRF 候选）：401 端口可达但 `params` 多种形态均被分发层
    拒绝（`call func "onCheckOnvifDevice" failed`，`result: null`），未能形成可复核的外联证据，不立条。
  - 其余攻击面（nginx `web.conf` 的 `/config/`、`/files/`、`/res/`、`/usb/`、`/snap/`、`/hls/` 别名与 `/RPC*` 反代，
    relay 派发器，monitor/action/login，upd/* 上传面，`/link/shell` 脚本）的既存根因均在 22 条内已覆盖。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、视频采集/SDI 输出管线、telnetd/ssh 交互面、`/link/bin/onvif/onvif_srvd`+`wsdd` 的 ONVIF 面、
  `/link/bin/TFT`、`/socket.io`(7857)、`/logger.io`(7859)、`/webrtc`(8081) 等未启动的后端、其它固件版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 238 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_2d0cd08b.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_37565b8c.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 110 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 24788->24936 kB (+148 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_18e1b194.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_f328c718.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_4824c2d8.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_5ec2275eff993849a4319422_13fc86dc.txt -> 'LPHAUTH_RV_5ec2275eff993849a4319422_13fc86dc uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 440 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_e1608200.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 166 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 59524 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_e4d06466.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_3de0410d.php -> 'DEVMODE_RV-0a51901795ba440e5d215b19\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)' |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_b55da92e.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_4e517260.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_90ff6f8a.php?c=id -> 'FWPROBE_RV-7a351c6301d829e81f52d484_90ff6f8a\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_90ff6f8a.txt -> 'FWPROBE_RV-7a351c6301d829e81f52d484_90ff' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_dd9d98fd.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_165d18cc/x.php?c=id -> 'UPREN_RV_90e98574017ba6a0908ab05b_165d18cc\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_f384518a.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
