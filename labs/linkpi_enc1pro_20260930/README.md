# LinkPi ENC1Pro（SS928V100）20260930 漏洞复现交付

LinkPi ENC1Pro（SigmaStar SS928V100，ARM aarch64）固件 build 20260930 的可复现实验环境与漏洞复现交付。
本目录含 23 条漏洞的 PoC / PCAP / 报告与 `MANIFEST.json` 契约：20 条既有 VULN-* 迁移核验（均 PASS），
2 条本轮新核验条目（`VULN-jsonrpc-null-deref-netmanager-dos`、
`VULN-relay-devmode-nginxconf-rce`，均 PASS），另 1 条在本机型补充核验的条目
`VULN-relay-developerconf-webroot-switch`（PASS，见下「新挖掘」）。

> 本机型是本批首个 SigmaStar SS928V100 机型；同批已交付的 ENC2V2（SS528V100）、ENC4（SS528V100）、
> ENC4S（SS524V100）等是不同机型，目录命名为 `linkpi_enc1pro_20260930`。

## 环境（镜像）

- 镜像 tag：`linkpi-enc1pro:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
- 镜像 digest：`sha256:f662a8664b4d4ad7fb7f1422afdf85b00df99f1068a6fc0f7595855aaa98298d`
- 固件：`rootfs-enc1pro-20260930.zip`（195,911,509 字节，sha256
  `33b6d74832d04ce3d735d5e3091bbe3c5f85319f986b63e83a628c827a484529`，下载来源
  `http://help.linkpi.cn:5735/upgrade/SS928/rootfs/rootfs-enc1pro-20260930.zip`，需经代理）；
  包内 `rootfs.ext4` 为 Android sparse ext4（395,106,396 字节，sparse sha256
  `eeb89235b833a55ff47804793314dc647088fe0bccde450b8c6af0c216dca952`；sparse→raw 后
  1,048,576,000 字节 sha256 `0475c6dbe15e6e9a0191a712b090d5d80e57b847a18826251094d0f8b5d7efd2`），
  `debugfs rdump` 解包（`var/run/crond.reboot` 原 inode 模式 000，chmod 644 以便 docker build 读取）。
- 镜像 = 厂商 rootfs 原样（`FROM scratch`）+ `qemu-aarch64-static`（7.2.22）+ arm64 静态 busybox（入口用）；
  宿主同为 aarch64 但厂商静态自解包二进制在 Apple-silicon VM 上直接执行会 SIGILL，故 php-fpm / nginx 经 qemu 运行。
  `HEALTHCHECK` 用 qemu 下的厂商 busybox 1.31.1 `wget` 请求 `http://127.0.0.1/login.php` 并断言
  body 含 `<title>LinkPi</title>` 且退出码 0（Debian 静态 busybox 的 `nc` 在 stdin EOF 即关闭连接、
  取不到响应，参考镜像里的 `nc` 版 HEALTHCHECK 因此恒为 unhealthy；本机型镜像已改为可用的探测方式）。
- 启动方式：`docker run -itdP` 只发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000，未发布）。
- 系统版本：BusyBox **v1.31.1**（md5 `3497401985270feb47a4fe20fe9d207b`）；PHP **8.0.28**（php-fpm `-R`，root）；
  nginx **1.22.1** + nginx-http-flv-module **1.2.4**。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-enc1pro:20260930$' | head -1)
docker run -itdP --name linkpi_enc1pro_20260930 "$IMG"
PORT=$(docker port linkpi_enc1pro_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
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
- `/link/webflex`（499 个文件）、`/usr/nginx/conf` 与同批 ENC2V2（SS528V100）20260930 逐字节一致
  （`/usr/nginx/conf` 仅多一个厂商残留 `.nginx_dev.conf.swp`）；`/link/shell` 与 ENC2V2 仅 `init/chip.sh` 不同
  （本机 `load_ss928v100`）。→ 既有 VULN 的 Web/脚本层根因原样存在。
- 本机型有 `/link/bin/Monitor`（`app.sh` 的 `mk_mon_monitor` 只对 HI3521DV100 / 3531DV100 / 3531DV200 / 3516CV610
  跳过，`chip=SS928V100` 会启动）→ `/RPC6`(7020) 有后端，`VULN-jsonrpc-null-deref-dos` 按 ENC4S/ENC1 口径打 `/RPC6`。
  **SS928 版 Monitor 启动时经 `libLinkIO` 的 `memmap()` 打开 `/dev/mem`，打不开即
  `memmap():open /dev/mem error!` 后 SIGSEGV**（容器内无该设备节点，真实节点被设备 cgroup 拒绝）。
  lab 里用 `docker exec` 在容器内造一个 8 GiB 稀疏普通文件 `/dev/mem` 后再启动 Monitor（memmap 成功后
  日志 `init rpc done`，`/RPC6 remote.getState` 200）；镜像与厂商二进制未改。真机有真实 `/dev/mem`。
- `VULN-relay-devmode-nginxconf-rce` 的链需要 nginx 的进程 comm 为 `nginx`（`mk_nginx_dev.sh` 的
  `procExists nginx`）；qemu 下 comm 是 `qemu-aarch64-st`。lab 里用 `docker exec` 把 qemu 复制为 `/hostbin/nginx`
  重启同一 vendor nginx 二进制来满足（comm 变成 `nginx`），vendor 二进制与镜像未改（各报告 §4 写明）。
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频采集/SDI 硬件未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim）。
- 镜像未做任何厂商二进制或配置改动。`/usr/nginx/sbin/nginx` 是 lab wrapper
  （`exec /qemu-aarch64-static /usr/nginx/sbin/nginx.bin "$@"`），厂商原二进制原样保留为 `nginx.bin`
  （sha256 `2f747d4e3e2a6ed905db3c5418ca351c2d778e26d8dd312cd5e46650d9a0c038`）。
- 收尾时重建过一次镜像：仅 `/healthcheck.sh` 改动（旧版沿用参考镜像的 `busybox nc` 探测，busybox 1.35 的 `nc`
  在 stdin EOF 即关闭连接取不到响应，容器恒 `unhealthy`）；rootfs / qemu / busybox / entry.sh 各层均命中缓存未变，
  厂商二进制与配置零改动。23 条 pcap 证据采集于同一 rootfs（重建前后被测行为相同，未重采），
  MANIFEST / 报告 / README 中的 digest 已同步为当前镜像。

## 新挖掘

- 本轮额外核验（要求的两条，均 PASS）：
  - `VULN-jsonrpc-null-deref-netmanager-dos`：同一 `libLinkBase` `JsonRPCServer::call` 空指针缺陷的 `/RPC2` NetManager 入口
    （与 `VULN-jsonrpc-null-deref-dos` 的 `/RPC6` Monitor 入口并列），未认证 `POST /RPC2` 未知对象 → NetManager SIGSEGV。
  - `VULN-relay-devmode-nginxconf-rce`：未认证 `relay.php conf/updateDeveloperConf` 启用开发者模式 + `mk_nginx_dev.sh`
    把 `developer.json.current` 当路径组件（穿越到 `/root/usb/<dir>`）→ 攻击者 include 进 nginx 配置 → root RCE。
- 追加核验（同批 ENC4 交付已发现、本机型未在 20 条清单内）：
  `VULN-relay-developerconf-webroot-switch` —— 同一 `updateDeveloperConf` 下另一条效果链：未认证两次调用把
  `developer.json` 设为 `enable=true,current=LCD` 后 `mk_nginx_dev.sh` 用 LCD 项目覆盖 `web.conf`，Web 根目录从
  `/link/webflex` 变为 `/link/script/project/LCD/web`，管理界面/API 入口（`/link/monitor.php`、`/dashboard.php`）404，
  登录页变为 LCD 项目页；状态在 `developer.json` 持久化。

## 安全声明

默认口令弱，23 条漏洞中绝大多数可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未登记/未交付** CVE-2026-155911 / CVE-2026-155912（按要求只在 ENC1 交付保留）。
  其中 `/link/webflex/link/upgrade.php`（md5 `c780e735676a9e0c1e34fc9413516c4f`）的 `name`/`chip`/`type`
  拼入 `exec("wget -O $dpath $remote > /dev/null 2>&1 &")` 的未认证命令注入即 **CVE-2026-155912**，
  按要求**不登记**（不在本交付的 poc / evidence / 报告 / MANIFEST 中）。
- BusyBox **v1.31.1** 拒绝 tar 的 symlink 成员
  （实测 `tar: can't create symlink 'allow.json' to '/link/webflex'`；`allow.json` 被建成普通目录），
  故 `uploadPatch.php` 的符号链接解包在本机型不可用（ENC1 / BusyBox 1.20.2 才成立）。
- 同批其它机型已交付、本轮未在 SS928V100 上单独复验的候选：`/RPC3` PortCtrl、`/RPC5` PTZ、`/RPC7` OLED、
  `/RPC8` Logger、`/RPC9` 的同一 `JsonRPCServer` 空指针路径（属同根因不同入口，未另立条）。
- 本轮只读静态排查（两个子 agent）另报出若干候选：`/RPC`(6001) Encoder
  `enc.addOutputEdid` 的 `/link/config/edid/<name>` 路径穿越（需先起 `/link/bin/Encoder` daemon；写入内容为
  固定 EDID blob）、`/RPC` `group.reboot`（`system("reboot")`）、nginx-rtmp `8888/control` 无认证（该端口未发布，
  PoC 只能经 80 端口的要求下不可复验）、`:88` 的 nginx 代理可绕过 `Local` 接口 `REMOTE_ADDR` 检查（端口未发布）、
  `/root/usb/Tester` 开机自动执行（需重启 + `/dev/sda1` 挂载）、`rtmpAuth.php` 仅对配置的后缀做校验、
  `/link/timer/*.php` 可 HTTP 直达（当前无攻击者可控输入）——以上**未实测、未立条**。
  `relay.php` autoload 类名穿越（`Link\Ctx\..\..\..` → 任意 `*.php` include）**实测未触发**：用 `uploadRes.php`
  落盘 `/link/res/lfi_probe2.php` 后请求 `relay.php` `{"url":"../../../res/lfi_probe2/X"}`，响应
  `没有找到对应接口` 且文件写入标记未出现 → 未确认，未立条。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、视频采集/输出管线、telnetd/ssh 交互面、`/link/bin/onvif/onvif_srvd`+`wsdd` 的 ONVIF 面、
  `/socket.io`(7857)、`/logger.io`(7859)、`/webrtc`(8081) 等未启动的后端、其它固件版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 236 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_59cdbecf.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_c5886953.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 108 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 26760->26912 kB (+152 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 124 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_cd209eb2.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_f87cbc21.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_c131ce40.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_108d3f82d4eeca6f9d102795_6a515f9d.txt -> 'LPHAUTH_RV_108d3f82d4eeca6f9d102795_6a515f9d uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 456 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_3ddd6244.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 164 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 49184 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_01fd465f.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_501aba17.php -> 'DEVMODE_RV-1dacaa04517152486f54efd8\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)' |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_48236449.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_707a4188.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_e2ddfece.php?c=id -> 'FWPROBE_RV-b625798c9104176c6a5e01d9_e2ddfece\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_e2ddfece.txt -> 'FWPROBE_RV-b625798c9104176c6a5e01d9_e2dd' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_f5d50023.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_8de4622c/x.php?c=id -> 'UPREN_RV_397ef369645f53f4057a571f_8de4622c\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_2718c6d3.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-relay-developerconf-webroot-switch | PASS | 148 | evidence/VULN-relay-developerconf-webroot-switch.pcap | poc/VULN-relay-developerconf-webroot-switch.py | REPORT-VULN-relay-developerconf-webroot-switch.md | GET /login.php -> LCD project page (7692 bytes); /link/monitor.php -> 404 |

总计 23 条：PASS=23 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
