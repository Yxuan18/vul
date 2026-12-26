# LinkPi ENC4S 20260930 漏洞复现交付

LinkPi ENC4S（HiSilicon SS524V100，ARM32 EABI5）固件 build 20260930 的可复现实验环境与漏洞复现交付。
本目录含 22 条漏洞的 PoC / PCAP / 报告与 `MANIFEST.json` 契约：19 条从 ENC1 迁移核验（全部 PASS），
1 条本轮新挖掘（`VULN-relay-renamestorage-oldname-traversal`，PASS），另有 2 条本轮补齐
（`VULN-relay-devmode-nginxconf-rce`、`VULN-jsonrpc-null-deref-netmanager-dos`，均 PASS）。

## 环境（镜像）

- 镜像 tag：`linkpi-enc4s:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
- 镜像 digest：`sha256:cfd6cf2325a6f96298ec8e67e22d7512baa696d18443fac198f117029558069b`
- 固件：`rootfs-enc4s-20260930.zip`（234,658,834 字节，sha256
  `82655833bbbec3a42869fffafd3d2312dcb9f29714fc54b6bc8898d01ebda657`）；`rootfs.ext4` 为
  Android sparse ext4（sparse sha256 `be7f985fa49f686e41a5da2437e945af571e0ae486fe2fa371d9f493dac2c7c7`；
  sparse→raw 后 1,048,576,000 字节 sha256 `4dc97b54e274624161987487e637fe4051ca4b48eee8bd58a2877aaf1cadcb9b`），
  `debugfs rdump` 解包。
- 镜像 = 厂商 rootfs 原样（`FROM scratch`）+ `qemu-arm-static` + arm64 静态 busybox（入口/healthcheck）。
- 启动方式：`docker run -itdP` 只发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000，未发布）。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-enc4s:20260930$' | head -1)
docker run -itdP --name linkpi_enc4s_20260930 "$IMG"
PORT=$(docker port linkpi_enc4s_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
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
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频采集/SDI 硬件未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim）。
- 镜像未做任何厂商二进制或配置改动。

## 安全声明

默认口令弱，22 条漏洞均可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未复现** CVE-2026-155911 / CVE-2026-155912（按要求省略）。
- ENC4S rootfs 与 ENC1V3 的 ext4 rootfs **逐字节一致**，仅 `link/config/{board,config,group,hardware}.json`、
  `link/config/fac`、无 `link/config/led` 目录、`link/script/developer/.git` 少量文件不同；
  19 条 VULN 的根因原样存在；`board.json` 为四路 SDI（SDI-1..SDI-4）板级配置。
- 同一 `libLinkBase` `JsonRPCServer::call` 空指针缺陷在其它 daemon（如 `/RPC2` NetManager）上同样可达；
  Monitor 入口已登记为 `VULN-jsonrpc-null-deref-dos`，本轮按跨机型统一 ID 补齐了 NetManager 入口
  `VULN-jsonrpc-null-deref-netmanager-dos`（`/RPC2`，PASS，CVSS 7.5；两条是同一根因的两个入口）。
- 本轮补齐的另 1 条：`VULN-relay-devmode-nginxconf-rce`（PASS，CVSS 9.8）——未认证
  `relay.php conf/updateDeveloperConf` → `mk_nginx_dev.sh` 以 `developer.json.current` 路径穿越读
  攻击者上传的 `project.json`，把 include 写进 `web.conf` 并 reload → 注入 fastcgi location 以 root
  执行上传 PHP。容器前置：`mk_nginx_dev.sh` 用 `ps -eo comm` 判断 nginx 是否在跑，入口的 nginx 由
  qemu-arm-static 启动（comm=qemu-arm-static），该条运行前以原生方式重启同一 vendor nginx
  （静态 ARM32 ELF，binfmt_misc 可执行；comm=nginx），二进制与镜像未改；见该条报告 §3/§4。
- 本轮新挖掘：`VULN-relay-renamestorage-oldname-traversal`（PASS，CVSS 8.2）——
  `relay.php` 未认证 `Root::renameStorageFile` 的 `oldName` 路径穿越，任意文件移入 `/root/usb` 后经
  `/files/` 未认证读回（实证泄露设备 SSH 主机私钥 `/usr/local/etc/ssh_host_rsa_key`）。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、SDI 采集/输出管线、telnetd/ssh 交互面、其它固件版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-default-admin-creds | PASS | 108 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_91d3bed4.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-nginx-config-alias-disclosure | PASS | 164 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 45810 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_0b8b8ff14e7091ce48796358_97bad531.txt -> 'LPHAUTH_RV_0b8b8ff14e7091ce48796358_97bad531 uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_283319e8.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_0e5f1b65.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_08ba4491.php?c=id -> 'FWPROBE_RV-ae5662a45a611f7f439c7047_08ba4491\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_08ba4491.txt -> 'FWPROBE_RV-ae5662a45a611f7f439c7047_08ba' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_713c844b.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_46673d05/x.php?c=id -> 'UPREN_RV_f354d387e00fec1a07322c30_46673d05\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)'; client 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 20424->20592 kB (+168 kB for 400 unique names) |
| VULN-netmanager-rpc-cmd-injection | PASS | 384 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_e000c4a6.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-appsh-onvif-gw-cmd-injection | PASS | 222 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_a38933da.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 182 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_df285121.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_31eb7019.txt -> 'uid=0(root) gid=0(audio) groups=0(audio)'; container-side source 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 152 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_92b87ef0.txt -> 'uid=0(root) gid=0(root) groups=0(root)\nnonce=RV-99ec1d90b620'; container-side source 192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_de1c6210.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_089b7199.php -> 'DEVMODE_RV-727849a87b92c3c2dab91b4a\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)' |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_b6bf5c97.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
