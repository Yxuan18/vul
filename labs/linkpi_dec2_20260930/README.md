# LinkPi DEC2（SS626V100）20260930 漏洞复现交付

LinkPi DEC2（SigmaStar SS626V100，ARM aarch64）固件 build 20260930 的可复现实验环境与漏洞复现交付。
本目录含 22 条漏洞的 PoC / PCAP / 报告与 `MANIFEST.json` 契约：20 条既有 VULN-* 迁移核验（均 PASS），2 条新发现核验（`VULN-jsonrpc-null-deref-netmanager-dos`、`VULN-relay-devmode-nginxconf-rce`，均 PASS）。

> DEC2 是解码器机型（`link/config/hardware.json` 的 `fac`/`model` 为 `DEC2`，`interfaceV` 为空，
> capability 声明 `decode.channels=32`、`maxInput=4K30`、`maxOutput=4K60`）。其 Web 栈与同批
> ENC2V2（SS528V100）/ENC4S（SS524V100）逐字节一致（见下），因此迁移核验结论基本一致，差异集中在
> 工具链（BusyBox / PHP / glibc）与二进制运行方式（动态链接原生运行，不走 qemu）。

## 环境（镜像）

- 镜像 tag：`linkpi-dec2:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
- 镜像 digest：`sha256:02c42169faee0cf14dd217db666db8f2e8b6b6e2dcc14e35d446c5c828aba6b0`
- 固件：`rootfs-dec2-20260930.zip`（223,038,475 字节，与 HTTP Content-Length 一致，sha256
  `41dff0f6df8babbb1bc5496e0eb0726ddb6238a581df506d90f3d18abdcf144f`，来源
  `http://help.linkpi.cn:5735/upgrade/SS626/rootfs/rootfs-dec2-20260930.zip`，需经代理）；
  `rootfs.ext4` 为 Android sparse ext4（sparse sha256 `456b1eefb89f55c83375412e3d673191291a3ca053b14c7fc4526833764c8122`；
  sparse→raw 后 1,048,576,000 字节 sha256 `e0b7d626cf2b78b95e4d623a7b6632955ad7a22b83de32dcfef1a5b60595628c`），
  `debugfs rdump` 解包。
- 镜像 = 厂商 rootfs 原样（`FROM scratch`）+ `qemu-aarch64-static`（仅作 entry.sh 的回退路径，本机未触发）
  + arm64 静态 busybox（入口/healthcheck）。厂商 nginx / php-fpm / NetManager / Monitor 都是**动态链接
  aarch64**（glibc 2.31，`/lib/ld-linux-aarch64.so.1`），在 arm64 宿主内核上**原生运行**；
  因此 nginx 进程 `comm` 是 `nginx`。
- 启动方式：`docker run -itdP` 只发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000，未发布）。
- 系统版本：BusyBox **v1.32.1**；PHP **7.3.29**（php-fpm `-R`，root）；nginx **1.22.1** +
  nginx-http-flv-module **1.2.4**。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-dec2:20260930$' | head -1)
docker run -itdP --name linkpi_dec2_20260930 "$IMG"
PORT=$(docker port linkpi_dec2_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login.php"   # 期望 200
```

### 一键验证

`bash $KIT/scripts/verify-image.sh <image> --port 80 --path /login.php --expect-code 200 --expect-title LinkPi`
→ 末行 `VERIFY_IMAGE: PASS`。

## 默认凭据

- Web 管理后台：`admin` / `admin`（出厂 `link/config/passwd.json` 为 md5("admin")；见 `VULN-default-admin-creds`）。
- LPH 接口 Digest 硬编码 `admin:admin`（见 `VULN-lph-login-typejuggling-auth-bypass`）。

## 复现环境说明与已知现象

- 容器只起 vendor nginx 1.22.1（+ nginx-http-flv-module 1.2.4）与 php-fpm 7.3.29（`-R`，root）；
  其余 vendor daemon（NetManager / Monitor 等）不随镜像启动，按各报告 §4 用 `docker exec` 拉起
  （等价于真机 `init.sh` / `app.sh` 的启动顺序）。
- 本机型有 `/link/bin/Monitor`（`app.sh` 的 `mk_mon_monitor` 只对 HI3521DV100 / 3531DV100 / 3531DV200 /
  3516CV610 跳过，`chip=SS626V100` 会启动）→ `/RPC6`(7020) 有后端，`VULN-jsonrpc-null-deref-dos` 按
  ENC4S/ENC1 口径打 `/RPC6`。
- `/link/webflex`（499 个文件）与同批 ENC2V2（SS528V100）、ENC4S 20260930 逐字节一致（`diff -rq` 无差异）；
  `/link/script` 也一致；`/usr/nginx/conf` 的共享文件与 ENC2V2（SS528V100）逐字节一致（DEC2 少 ENC2V2
  才有的 `.nginx_dev.conf.swp` 与两个 `.default` 副本）；`/link/shell` 与 ENC2V2 几乎一致，差异为：
  DEC2 无 `cron.sh`、无 `.fusb.sh.swp`，`init/chip.sh` 是 SS626V100 的初始化序列（`./load626v100 -i`）。
- 与 ENC2V2（SS528V100）的关键差异：
  1. 厂商二进制动态链接 aarch64 / glibc 2.31，**原生运行**（ENC2V2 为静态自解包二进制，须走 qemu-aarch64-static）→
     nginx 进程 `comm=nginx`，`mk_nginx_dev.sh` 的 `procExists nginx` 为真，`VULN-relay-devmode-nginxconf-rce`
     直接走真机 `nginx -s reload` 分支，无需 docker exec 变通；
  2. PHP **7.3.29**（ENC2V2 为 8.0.28）：`VULN-lph-login-typejuggling-auth-bypass`（`passwd=true` 弱类型比较）仍成立；
  3. BusyBox **v1.32.1**（ENC2V2 为 v1.31.1）：`tar` 拒绝符号链接成员。
- `/etc/group` 有 `root::0:` 与 `audio:x:0:audio` 两个 gid 0 条目：厂商 `/bin/busybox id` 输出
  `uid=0(root) gid=0(root) groups=0(root)`，实验室静态 `/hostbin/busybox id` 输出
  `uid=0(root) gid=0(audio) groups=0(audio)`；各条报告的实测输出按原样保留。
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频解码未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim）。
- 镜像未做任何厂商二进制或配置改动。唯一的 rootfs 树权限改动：`var/run/crond.reboot` 由 mode 000
  改为 644（macOS 下 `debugfs rdump` 后 Docker 构建上下文 xattr 读取失败；该文件是运行时空标记文件）。

## 安全声明

默认口令弱，22 条漏洞中绝大多数可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未复现** CVE-2026-155911 / CVE-2026-155912（按要求只在 ENC1 交付保留）。
- BusyBox **v1.32.1** 拒绝 tar 的 symlink 成员（与 ENC2V2 同因，ENC1 / BusyBox 1.20.2 才成立），
  `uploadPatch.php` 的符号链接解包在本机型不可用。
- 本轮核验 2 条新发现（均 PASS）：
  - `VULN-jsonrpc-null-deref-netmanager-dos`：同一 `libLinkBase` `JsonRPCServer::call` 空指针缺陷的 `/RPC2` NetManager 入口
    （与 `VULN-jsonrpc-null-deref-dos` 的 `/RPC6` Monitor 入口并列），未认证 `POST /RPC2` 未知对象 → NetManager SIGSEGV。
  - `VULN-relay-devmode-nginxconf-rce`：未认证 `relay.php conf/updateDeveloperConf` 启用开发者模式 +
    `mk_nginx_dev.sh` 把 `developer.json.current` 当路径组件（穿越到 `/root/usb/<dir>`）→ 攻击者 include 进 nginx 配置
    → root RCE。本轮 DEC2 上 vendor nginx 原生运行（comm=nginx），直接走 `procExists nginx` 真机 reload 分支，
    **不需要**像 ENC2V2（SS528V100）那样用 docker exec 变通（镜像与二进制未改）。
- 继续挖掘：除上述 2 条外，本轮未在 DEC2 上发现额外的新漏洞条目。已核对 DEC2 的 Web 面
  （`/link/webflex` 499 文件、`/link/script`、`/usr/nginx/conf`）与同批 ENC2V2（SS528V100）/ENC4S 逐字节一致
  （即既有根因集合相同），DEC2 侧仅 `/link/shell/init/chip.sh`（SS626V100 初始化序列）与缺少 `cron.sh` 的差异；
  `nginx_dev.conf` 未被 `nginx.conf` include（开发者 Web 应用 `/link/script/developer` 默认不可达，须先经
  `VULN-relay-devmode-nginxconf-rce` 的链启用）；`/alarm/` 的 alias 目标 `/link/web/alarm/` 在固件内不存在（404）；
  `/socket.io`(7857)、`/logger.io`(7859)、`/webrtc`(8081) 后端未启动，未评估。
- 同批其它机型已交付、本轮未在 SS626V100 上单独复验的候选：`/RPC3` PortCtrl、`/RPC5` PTZ、`/RPC7` OLED、
  `/RPC8` Logger、`/RPC9` 的同一 `JsonRPCServer` 空指针路径（属同根因不同入口，未另立条）。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、视频解码/输出管线、telnetd/ssh 交互面、`/link/bin/onvif/onvif_srvd`+`wsdd` 的 ONVIF 面、
  `/socket.io`(7857)、`/logger.io`(7859)、`/webrtc`(8081) 等未启动的后端、其它固件版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-default-admin-creds | PASS | 104 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-nginx-config-alias-disclosure | PASS | 180 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 128195 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_b9fac406a844e3d78fb8cecf_e3d1cd5a.txt -> 'LPHAUTH_RV_b9fac406a844e3d78fb8cecf_e3d1cd5a uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_97db52b6.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_c907e585.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_9782e952.php?c=id -> 'FWPROBE_RV-c95693d8c6ddb987bc1a3f14_9782e952\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_9782e952.txt -> 'FWPROBE_RV-c95693d8c6ddb987bc1a3f14_9782' |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_afca981e/x.php?c=id -> 'UPREN_RV_13f0c23a1c7cf9ed4da9a5a1_afca981e\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)'; client 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 112 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_79064d93.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_86d55f57.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_2d971cfb.php -> 'DEVMODE_RV-26fa0712ad3bbee6c63e200f\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)' |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 6472->6616 kB (+144 kB for 400 unique names) |
| VULN-netmanager-rpc-cmd-injection | PASS | 398 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_90d18d41.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_f636fb59.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_c4eeca5a.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-appsh-onvif-gw-cmd-injection | PASS | 224 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_470433f8.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_865cba1f.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_0f9b3f87.txt -> 'uid=0(root) gid=0(root) groups=0(root)\nnonce=RV-b04fdd0b4808'; container-side source 192.168.65.1 |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_c6d98f51.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
