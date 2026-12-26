# LinkPi ENC8 20260930 漏洞复现交付

LinkPi ENC8（SigmaStar SS528V100，aarch64 / glibc 2.29）固件 build 20260930 的可复现实验环境与漏洞复现交付。
本目录含 22 条漏洞的 PoC / PCAP / 报告与 `MANIFEST.json` 契约：20 条既有 VULN 在该机型逐条迁移核验
（全部 PASS），另核验 2 条新发现（`VULN-relay-devmode-nginxconf-rce`、`VULN-jsonrpc-null-deref-netmanager-dos`，
均 PASS）。

## 环境（镜像）

- 镜像 tag：`linkpi-enc8:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
- 镜像 digest：`sha256:67adef36bfcd43e42e9812579167c4973d092c3183f0b1cdc365d0b02a65e6f0`
- 固件：`rootfs-enc8-20260930.zip`（192,649,996 字节，与 HTTP Content-Length 一致，sha256
  `9dcaa18776e9d6cab4d77a2f763469c03c10de737b1f1d67b903477c53aad37a`，来源
  `http://help.linkpi.cn:5735/upgrade/SS528/rootfs/rootfs-enc8-20260930.zip`）；包内 `rootfs.ext4` 为
  Android sparse ext4（392,832,984 字节，sparse sha256
  `70a15c70036fb29b8e7e3ab6ae079de30ee54d2caf8982515e1d8dd58ca0462e`；sparse→raw 后 1,048,576,000 字节
  sha256 `7f9021d29f1eaf40a0c2c07ac4964e7db77c0679ba2a8dad384101ee2c9f2a48`），`debugfs rdump` 解包。
- 镜像 = 厂商 rootfs 原样（`FROM scratch`）+ `qemu-aarch64-static` + arm64 静态 busybox（入口/healthcheck）。
  vendor nginx/php-fpm 是 UPX 3.94 打包的 aarch64 二进制，在本 arm64 VM 上原生执行 SIGILL，故用 qemu-user 运行
  （与 ENC4 HI3531DV200 交付同做法）。
- 启动方式：`docker run -itdP` 只发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000，未发布）。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-enc8:20260930$' | head -1)
docker run -itdP --name linkpi_enc8_20260930 "$IMG"
PORT=$(docker port linkpi_enc8_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login.php"   # 期望 200
```

### 一键验证

`bash $KIT/scripts/verify-image.sh <image> --port 80 --path /login.php --expect-code 200 --expect-title LinkPi`
→ 实测末行 `VERIFY_IMAGE: PASS`（/login.php -> HTTP 200，9132B，关键字 LinkPi）。

## 默认凭据

- Web 管理后台：`admin` / `admin`（出厂 `link/config/passwd.json` 为 md5("admin")；见 `VULN-default-admin-creds`）。
- LPH 接口 Digest 硬编码 `admin:admin`（见 `VULN-lph-login-typejuggling-auth-bypass`）。

## 复现环境说明与已知现象

- 容器只起 vendor nginx 1.22.1（+ nginx-http-flv-module 1.2.4，容器内 `127.0.0.1:8888/stat` XML 可读）与
  php-fpm 8.0.28（`-R`，root）；其余 vendor daemon（NetManager / Monitor / app.sh 等）不随镜像启动，
  按各报告 §4 用 `docker exec` 拉起（等价于真机 `init.sh` / `app.sh` 的启动顺序，aarch64 原生运行）。
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频采集未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim，
  PATH 前置后 docker/dumpcap 项即为 OK）。
- 镜像未改任何厂商二进制或配置。唯一的 lab 适配：vendor `/usr/nginx/sbin/nginx` 原样改名 `nginx.vendor`，
  原路径放一个 qemu shim（同 ENC4 HI3531DV200 交付）；入口用带 `nginx: master process` 串的 qemu 路径名
  （symlink）启动 master，使 `ps -ef` 与真机一致（qemu-user 下 setproctitle 不进 /proc/pid/cmdline，
  vendor `mk_nginx_dev.sh` 的 `procExists nginx` 依赖该串）。详见 `VULN-relay-devmode-nginxconf-rce` 报告 §3。

## 安全声明

默认口令弱，22 条漏洞均可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未复现** CVE-2026-155911 / CVE-2026-155912（按要求，仅保留于 ENC1 交付）。
- ENC8 rootfs 与 ENC4 SS528 20260930 的 rootfs 仅配置类文件不同（`link/config/{board,config,group,hardware}.json`、
  `link/config/default/*`、`link/config/edid/edid.bin`、`link/config/fac`、
  `link/script/developer/.git/{index,logs/HEAD}`）；`/link/webflex`（全部 PHP）、`/link/shell`、`/link/bin`、
  `/link/script`、`/usr/nginx`、`/usr/php` 逐字节一致；20 条既有 VULN 的根因原样存在。
  板级差异：8 路 HDMI 输入（HDMI-1..HDMI-8）、`maxInput=4K30` / `maxOutput=4K60` / `extraVo=VGA`、
  `gpio.name=gpio25_1` / `gpio.index=201`、`config.json` 73,473 字节、无 `/link/config/led` 目录。
- 本轮新核验（两条，均 PASS）：
  - `VULN-relay-devmode-nginxconf-rce`（CVSS 9.8）——`relay.php` 未认证 `Conf::updateDeveloperConf` 写
    `/link/script/config/developer.json` 并执行 `/link/script/shell/mk_nginx_dev.sh`；`current` 路径穿越指向
    攻击者经 `createStorageFolder`/`uploadStorage.php` 控制的 `/root/usb/<dir>`，其 `project.json` 的
    `nginx.includeFile` 注入 nginx `include`，生成 `script.conf` 覆盖 `web.conf` 并 reload，注入的 location 用
    绝对 `SCRIPT_FILENAME` 走根权限 php-fpm（9000）执行上传 PHP。
  - `VULN-jsonrpc-null-deref-netmanager-dos`（CVSS 7.5）——同一 `JsonRPCServer::call` 空指针的 `/RPC2`
    NetManager 入口（ENC8 有 Monitor，`/RPC6` 的那条已登记为 `VULN-jsonrpc-null-deref-dos`）。
- 本轮对攻击面做了只读复核（3 个子 agent 分别看 webflex PHP 入口、shell 脚本与 daemon 启动链、
  ENC8 特有的 HDMI/serialport/intercom/videoOut 面），除上面两条外**没有新增可提交的条目**。复核到的候选与处置：
  - `/link/webflex/link/upgrade.php` 的 `chip`/`type`/`name` 命令注入（`exec("wget -O $dpath $remote ...")`，
    静态确认存在）就是 ENC1 上已登记的 **CVE-2026-155912**，按要求本轮不复现、不登记。
  - Encoder `/RPC`（6001）的 `enc.update`（HLS 流后缀 → `rm -rf /tmp/hls/<suffix>*` 经 `/bin/sh -c`）与
    `intercom.update`（`tally.uart`）静态可疑；但容器内 `/link/bin/Encoder` 启动即
    `HI_UNF_CIPHER_Init failed 0x804d0005` → `init error` 退出（需设备加密硬件），本轮无法动态验证，未登记。
  - 开发者模式第二次 nginx（`/usr/nginx/conf/nginx_dev.conf`，`listen 1080`，root `/link/script/developer`）
    的 `link/relay.php` 同样未鉴权，其 `Conf::updateFileContent` 有 `../` 出项目目录的可疑写；
    但 1080 未发布（本交付只发布 80/tcp），无法按契约经发布端口复核，未登记。
  - `/link/shell/app.sh` 的 `mk_onvif_srvd` 还有 `suffix`/`width`/`height`（来自 `config.json`，
    `relay conf/updateDefaultConf` 可未认证写）进同一条 `sh -c` 命令行：与已登记的
    `VULN-appsh-onvif-gw-cmd-injection` 同一 sink（`mk_onvif_srvd` 启动命令未引用），不另立条目。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、HDMI 采集/输出管线、telnetd/ssh 交互面、其它固件版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 222 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_59e9cf5d.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_fed260ba.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 108 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 22764->22940 kB (+176 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_d845cb5a.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_b9b06eba.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_1eadbf17.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_4859424b556a926b7308c2c3_45f6fa52.txt -> 'LPHAUTH_RV_4859424b556a926b7308c2c3_45f6fa52 uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 440 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_eb29f9c8.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 170 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 73473 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_390593c3.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_0eed8678.php -> 'DEVMODE_RV-6d7ea237009fd89a672c70fa\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)' |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_92b5e3ab.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-rtmpconf-execpull-rce | PASS | 112 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_3bca8f07.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_1e68402e.php?c=id -> 'FWPROBE_RV-51913bfa377f0993489c313e_1e68402e\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_1e68402e.txt -> 'FWPROBE_RV-51913bfa377f0993489c313e_1e68' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_b4ef57a0.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_d1253aab/x.php?c=id -> 'UPREN_RV_dceb8e01716ded983e76f73c_d1253aab\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_923330fc.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
