# LinkPi ENC2V3（SS528V100）20260930 漏洞复现交付

LinkPi ENC2V3（SigmaStar SS528V100，ARM aarch64）固件 build 20260930 的可复现实验环境与漏洞复现交付。
本目录含 24 条漏洞的 PoC / PCAP / 报告与 `MANIFEST.json` 契约：20 条既有 VULN-* 迁移核验
（均 PASS），2 条指定核验的新发现（`VULN-jsonrpc-null-deref-netmanager-dos`、
`VULN-relay-devmode-nginxconf-rce`，均 PASS），2 条本轮额外挖掘
（`VULN-relay-developerconf-webroot-switch`、`VULN-relay-upgrade-ssrf`，均 PASS）。

## 环境（镜像）

- 镜像 tag：`linkpi-enc2v3:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
- 镜像 digest：`sha256:64f3f575225ef0572a9ed45f2d5d011630ea49024c21da72d22fc4e61e08910f`
- 固件：`rootfs-enc2v3-20260930.zip`（192,650,390 字节，sha256
  `7c27829c034662eba33ec65468fa1ba91c1a614a86ef9587eceed76ee4c83470`，下载来源
  `http://help.linkpi.cn:5735/upgrade/SS528/rootfs/rootfs-enc2v3-20260930.zip`，需经代理）；
  `rootfs.ext4` 为 Android sparse ext4（sparse sha256 `255d75174edeb9fa1063341b0b8dc28ee3fe019b2a235d88ae735ede8ad1162d`；
  sparse→raw 后 1,048,576,000 字节 sha256 `edb89e60a74eb09d039e2835994945c4068ad0ede730e794915a2a3db89dec83`），`debugfs rdump` 解包。
- 镜像 = 厂商 rootfs 原样（`FROM scratch`）+ `qemu-aarch64-static`（7.2.22）+ arm64 静态 busybox（入口/healthcheck）；
  宿主同为 aarch64 但厂商静态自解包二进制在 Apple-silicon VM 上直接执行会 SIGILL，故 php-fpm / nginx 经 qemu 运行。
- 启动方式：`docker run -itdP` 只发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000，未发布）。
- 系统版本：BusyBox **v1.31.1**；PHP **8.0.28**（php-fpm `-R`，root）；nginx **1.22.1** + nginx-http-flv-module **1.2.4**。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-enc2v3:20260930$' | head -1)
docker run -itdP --name linkpi_enc2v3_20260930 "$IMG"
PORT=$(docker port linkpi_enc2v3_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login.php"   # 期望 200
```

### 一键验证

`bash $KIT/scripts/verify-image.sh <image> --port 80 --path /login.php --expect-code 200 --expect-title LinkPi`
→ 末行 `VERIFY_IMAGE: PASS`。

## 默认凭据

- Web 管理后台：`admin` / `admin`（出厂 `link/config/passwd.json` 为 md5("admin")；见 `VULN-default-admin-creds`）。
- LPH 接口 Digest 硬编码 `admin:admin`（见 `VULN-lph-login-typejuggling-auth-bypass`）。

## 复现环境说明与已知现象

- 容器只起 vendor nginx 1.22.1（+ nginx-http-flv-module 1.2.4）与 php-fpm 8.0.28（`-R`，root）；
  其余 vendor daemon（NetManager / Monitor 等）不随镜像启动，按各报告 §4 用 `docker exec` 拉起
  （等价于真机 `init.sh` / `app.sh` 的启动顺序）。
- 本机型有 `/link/bin/Monitor`（`app.sh` 的 `mk_mon_monitor` 只对 HI3521DV100 / 3531DV100 / 3531DV200 /
  3516CV610 跳过，`chip=SS528V100` 会启动）→ `/RPC6`(7020) 有后端，`VULN-jsonrpc-null-deref-dos` 按 ENC4S/ENC1 口径打 `/RPC6`。
- 与同芯片 ENC2V2（SS528V100）20260930 的解包 rootfs 对比：全 rootfs 仅 13 个配置文件不同
  （`link/config/{fac,board.json,config.json,hardware.json,group.json,netManager.json}` 及 `link/config/default/` 下对应文件、
  `link/script/developer/.git/{index,logs/HEAD}`）；`/link/webflex`（499 个文件）、`/usr/nginx/conf`、`/link/shell`
  逐字节一致（`diff -rq` 无差异）。`/link/bin` 各二进制（NetManager、Monitor、nginx、php-fpm）sha256 也一致。
- 本机型 `fac`/`model`=`ENC2V3`，`hardware.json` 的 `extraVo`=`HDMI2`、`eth1`=false、`remote`=true、`button`=false
  （ENC2V2 为 `VGA` / true / false）；`config.json` 与 ENC2V2 仅一处不同（`"type": "vga"` → `"bt1120"`）。
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频采集/SDI 硬件未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim）。
- 镜像未做任何厂商二进制或配置改动。`/usr/nginx/sbin/nginx` 是 lab wrapper
  （`exec /qemu-aarch64-static /usr/nginx/sbin/nginx.bin "$@"`），厂商原二进制原样保留为 `nginx.bin`
  （sha256 `2f747d4e3e2a6ed905db3c5418ca351c2d778e26d8dd312cd5e46650d9a0c038`）。

## 安全声明

默认口令弱，24 条漏洞中绝大多数可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未复现** CVE-2026-155911 / CVE-2026-155912（按要求只在 ENC1 交付保留）。
- 本轮核实与挖掘的 4 条（均 PASS）：
  - `VULN-jsonrpc-null-deref-netmanager-dos`（指定核验）：同一 `libLinkBase` `JsonRPCServer::call` 空指针缺陷的
    `/RPC2` NetManager 入口（与 `VULN-jsonrpc-null-deref-dos` 的 `/RPC6` Monitor 入口并列），未认证 `POST /RPC2` 未知对象
    → NetManager SIGSEGV。
  - `VULN-relay-devmode-nginxconf-rce`（指定核验）：未认证 `relay.php conf/updateDeveloperConf` 启用开发者模式 +
    `mk_nginx_dev.sh` 把 `developer.json.current` 当路径组件（穿越到 `/root/usb/<dir>`）→ 攻击者 include 进 nginx 配置 →
    root RCE。容器内该链需要 nginx 的进程 comm 为 `nginx`（`procExists nginx`）；真机原生运行满足，本容器用
    `docker exec` 把 qemu 复制为 `/hostbin/nginx` 重启同一 vendor 二进制来满足（报告 §3/§4 写明），vendor 二进制与镜像未改。
  - `VULN-relay-developerconf-webroot-switch`（本轮额外挖掘）：同一未认证 `conf/updateDeveloperConf` + `mk_nginx_dev.sh`，
    不靠上传/穿越，直接把内置 `LCD` 项目设为 nginx Web 根（`web.conf` 由 `/link/webflex` 换到 `/link/script/project/LCD/web`），
    管理界面与 API 入口（`/dashboard.php`、`/link/monitor.php`）随即 404，且 `developer.json` 持久化 `enable=true,current=LCD`。
    容器内同样需要 nginx comm=`nginx` 的等价处理（同上）。与 `VULN-relay-devmode-nginxconf-rce` 共用同一函数与脚本，
    但数据流/效果不同（见该报告 §2）。
  - `VULN-relay-upgrade-ssrf`（本轮额外挖掘）：未认证 `POST /link/relay.php` → `Upgrade/send_post` 的 `$url` 直接取自
    请求 `data`（`file_get_contents($url)` 服务端 GET，无 host/scheme 过滤）。响应 JSON 的 `data` 原样回显；
    PoC 用容器内仅监听 loopback 的探针 CGI（未 publish）拿到 nonce 回显，并用 `127.0.0.1:8888/stat`（未发布的 vendor
    nginx RTMP stat）与关闭端口对照区分 `返回格式异常` / `请求异常`。severity 估计 5.3（C:L）。
- 同根因、未另立条的候选：`/RPC3` PortCtrl、`/RPC5` PTZ、`/RPC7` OLED、`/RPC8` Logger、`/RPC9` 的同一
  `JsonRPCServer` 空指针路径；`/link/upgrade.php` 的 `name` 参数命令注入即 CVE-2026-155912（本轮按要求不复现）；
  `Link\Ctx\*` 其余 exec sink 已并入 `VULN-relay-ctx-cmdinj-multi` 的同源方法表（共 15 个方法），未另立条。
- 静态审计看到但未实测、因而未立条的候选（如实记录，不作结论）：`app.sh` `mk_onvif_srvd` 的 `stream.suffix`
  拼进 `sh -c`（与已立条的 `$gw` 注入同 sink，不同字段）；`/link/upd/uploadStorage.php` 未认证写 `/root/usb` +
  `app.sh` `mk_enc_monitor` 在 `/root/usb/Tester` 存在时以 root 执行（需 USB 挂载且开机重新走 `app.sh start`）；
  `Relay → Root::setLphAuth` 把 `.htaccess` 改成 `verify=false&login=false` 并 reload nginx（与已立条的
  `VULN-monitor-api-auth-bypass-rce` 影响面重叠）；`link/autoload.php` 类名 `..` 路径穿越（需 `require_once` 有副作用的上游）；
  `Encoder` `Record::onClearRecFile` 的 `rm -rf` 命令拼接（RPC 可达性为静态推断，未实测）；`disk.json` CIFS 挂载链。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、视频采集/输出管线、telnetd/ssh 交互面、`/link/bin/onvif/onvif_srvd`+`wsdd` 的 ONVIF 面、
  `/link/bin/TFT`、`/socket.io`(7857)、`/logger.io`(7859)、`/webrtc`(8081) 等未启动的后端、其它固件版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-default-admin-creds | PASS | 108 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_675d123c.php -> 'DEVMODE_RV-504b8371ee60bc018a370ebb\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)' |
| VULN-nginx-config-alias-disclosure | PASS | 166 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 52621 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_07c4d55101f5010d645c9fac_7e8294b9.txt -> 'LPHAUTH_RV_07c4d55101f5010d645c9fac_7e8294b9 uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_8db88dba.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_5c9ceaa2.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_3dd569d9.php?c=id -> 'FWPROBE_RV-3811bb2ce3cb0b344bdbe042_3dd569d9\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_3dd569d9.txt -> 'FWPROBE_RV-3811bb2ce3cb0b344bdbe042_3dd5' |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_e18aaf9e/x.php?c=id -> 'UPREN_RV_2c3a041fcf6e3e16d9fd98ea_e18aaf9e\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_80981ba2.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_272f9bf2.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 26780->26976 kB (+196 kB for 400 unique names) |
| VULN-netmanager-rpc-cmd-injection | PASS | 440 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_670c7ad5.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_e005c550.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-appsh-onvif-gw-cmd-injection | PASS | 224 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_b893645b.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_a7011bf5.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_3fda6d57.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_da724ce0.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_e4e7d1e2.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-relay-developerconf-webroot-switch | PASS | 148 | evidence/VULN-relay-developerconf-webroot-switch.pcap | poc/VULN-relay-developerconf-webroot-switch.py | REPORT-VULN-relay-developerconf-webroot-switch.md | GET /login.php -> LCD project page (7692 bytes); /link/monitor.php -> 404 |
| VULN-relay-upgrade-ssrf | PASS | 66 | evidence/VULN-relay-upgrade-ssrf.pcap | poc/VULN-relay-upgrade-ssrf.py | REPORT-VULN-relay-upgrade-ssrf.md | send_post GET http://127.0.0.1:18080/cgi-bin/probe?n=RV-7ab2a2a49571b1559a -> echoed 'probe:n=RV-7ab2a2a49571b1559aedd69b&k=9940eb9b'; loopback-only 127.0.0.1:8888/stat reached (200 XML -> 返回格式异常) |

总计 24 条：PASS=24 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
