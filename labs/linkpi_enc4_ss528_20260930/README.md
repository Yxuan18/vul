# LinkPi ENC4 (SS528V100) 20260930 漏洞复现交付

LinkPi ENC4 固件 build 20260930 的 **SS528V100** 机型版本（SigmaStar SS528V100，aarch64）的可复现 Docker
实验环境与漏洞复现交付。同 build 的 ENC4 另有 HI3531DV200 机型（已另行交付
`/Users/xuan/SEC/chat/linkpi_enc4_hi3531dv200_20260930`），本目录只覆盖 SS528V100 机型；本轮迁移来源是同芯片
SS524V100 的 ENC4S 交付（`/Users/xuan/SEC/chat/linkpi_enc4s_20260930`）。

- 对既有 21 条 `VULN-*` 在本机型上逐条做了迁移核验：**20 PASS**
- 本轮新挖掘/补测 3 条新条目（均 PASS）：`VULN-relay-developerconf-webroot-switch`（CVSS 8.2）、
  `VULN-relay-devmode-nginxconf-rce`（CVSS 9.8）、`VULN-jsonrpc-null-deref-netmanager-dos`（CVSS 7.5）
- 不包含 CVE-2026-155911 / CVE-2026-155912（任务要求本轮不复现那两条）

## 复现环境

- **固件**：`rootfs-enc4-20260930.zip`
  - 来源：`http://help.linkpi.cn:5735/upgrade/SS528/rootfs/rootfs-enc4-20260930.zip`
    （HTTP 200，Content-Length 192,648,210 字节，下载后大小一致）
  - zip sha256：`f4404a049c05318af44ac98a3f813df9ef59adc0034cebc22698b7ff52f44115`
  - 包内（`unzip -l`）除 `rootfs.ext4` 外还有 `kernel`（11,984,568 字节，sha256
    `fe2f2c6d9a82595f4436c639ceac771554336d886b0adf119866ed810d36dbdc`）、`u-boot.bin`
    （578,320 字节，sha256 `289381c25e55f736f3e68767badecd94b3fd02a040e2cde3454a3e375ac93c95`）、
    `record.ext4`（104,797,676 字节，sha256 `3e2e2b8bd76c19cc75bcf25b5643d9c8685adb18159fb4201ff854017d9b998d`）、
    `config`、`lcd.bin`、`logo.bin`、`logo.jpg`、`oled_update.bin`、`update.bin`、`update.jpg`
  - `rootfs.ext4`：392,808,408 字节，**Android sparse image v1.0**（magic `0xED26FF3A`），sha256
    `6e7d649300518a4f7fc7336d0f90694a5e0c272d2a9b6644485f0c5179bfbd2b`（块 4096 × 256000 块 → raw 1000 MiB）
  - 解 sparse：纯 Python 流式转换（`tools/sparse_to_raw.py`）→ raw ext4 1,048,576,000 字节，
    sha256 `4132f2dd61f02c60f8a8b93c55a49fc5ce6272f3fcc92cc968a255680eaeb3c3`
  - 抽文件：`debugfs -R "rdump /" <raw> <dir>`（e2fsprogs 1.47.4；本机无 root，不依赖挂载）
  - 架构：**aarch64**（`/lib` 下 glibc 2.29；`/link/bin/NetManager` 等为 ARM aarch64 ELF）
  - Web 栈（厂商原样）：nginx 1.22.1（nginx-http-flv-module 1.2.4），php-fpm 8.0.28
    （`-R` root，127.0.0.1:9000），webroot `/link/webflex`，nginx `/config/` alias → `/link/config/`，
    `/RPC`…`/RPC9` 反代到 127.0.0.1:6001/6002/6003/6004/7010/7020/7030/7040/7050
- **镜像**：`linkpi-enc4-ss528:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
  - 镜像 digest：`sha256:63211e5d9cbbd1061363c4e3ef610434c6fa87849c8a354d392dc55ae788ef86`
  - `FROM scratch`，根为厂商 rootfs 解出的原样文件（未替换厂商二进制/配置）；
    `docker run -itdP <image>` 契约：仅 EXPOSE 80/tcp，宿主机随机端口，入口/健康检查用
    `/hostbin/busybox`（aarch64 静态）
  - 入口 `/entry.sh`（`/hostbin/busybox sh /entry.sh`）：
    1. 建厂商 `init/filesystem.sh` 会建的运行目录（`/tmp/log /tmp/snap /tmp/hls /var/run
       /var/log /var/empty /var/spool/cron/crontabs /root/usb /usr/nginx/logs /usr/php/run`）；
    2. `$QEMU /usr/php/sbin/php-fpm -R -p /usr/php -c /usr/php/etc/php.ini`（与 `service.sh` 一致）；
    3. 厂商 `/usr/nginx/sbin/nginx` 与 `/usr/php/sbin/php-fpm` 均为 UPX 3.94 加壳，在本机
       （Apple-silicon macOS 的 linux/arm64 Docker VM）原生执行会 SIGILL，因此由
       `/qemu-aarch64-static` 运行。入口先把厂商 nginx 改名为 `nginx.vendor`，在
       `/usr/nginx/sbin/nginx` 放 3 行 shim（`exec /qemu-aarch64-static /usr/nginx/sbin/nginx.vendor "$@"`）
       —— 这样 PHP 里 `exec('/usr/nginx/sbin/nginx -p /usr/nginx -s reload')` 这类同架构 execve
       也会继续跑通（`VULN-relay-rtmpconf-execpull-rce` 依赖它）。厂商二进制本身未改；
    4. 起 nginx、轮询端口就绪后 `tail -f /dev/null`。
  - 健康检查 `/healthcheck.sh`（interval 5s，start-period 60s）：`/hostbin/busybox wget -S -O /dev/null
    http://127.0.0.1/login.php` 并要求响应行 `HTTP/1.1 200`（不是只看端口；`verify-image.sh` 实测：
    `/login.php` 200、9,132 字节、title `LinkPi`）。
  - 未启动的服务：vendor `/link/shell/init.sh` / `app.sh` 不在入口里跑。未启动的 vendor daemon 由 PoC
    在容器内按 `init.sh` 的启动方式手工拉起（`docker exec -d … /link/bin/NetManager` 等）；
    依赖 `app.sh` / `gpio.sh` / `update.sh` 的条目（rtty/onvif/gpio/update），PoC 在写入配置后由容器内
    `docker exec`（或等待 watcher）执行对应脚本。

### 导入与启动

```bash
# 镜像已在本地时（或 docker load -i <交付的 tar 文件> 之后）：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'linkpi-enc4-ss528:20260930$' | head -1)
docker run -itdP --name linkpi_enc4_ss528_20260930 "$IMG"
PORT=$(docker port linkpi_enc4_ss528_20260930 80/tcp | sed 's/.*://')   # -P 每次重新分配端口，用 docker port 现查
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
- 容器内 uid/gid 未还原（全部 root 运行，不影响）；设备内核/驱动/视频采集/HDMI 采集硬件未启动。
- 宿主为 macOS 时 `preflight.sh` 的 `os` / `bash` 项必然 FAIL（脚本仍可用；构建目录内放了 GNU `timeout` shim）。
- 镜像未做任何厂商二进制或配置改动。
- `VULN-relay-developerconf-webroot-switch` 与 `VULN-relay-devmode-nginxconf-rce` 两条的容器内等价处理：真机 nginx 进程名是 `nginx`，
  `mk_nginx_dev.sh` 的 `procExists nginx` 靠它判定走 reload 分支；容器内厂商 nginx 由 qemu 运行，
  `ps -eo comm` 显示 `qemu-aarch64-st`，因此该条 §4 用 qemu 副本 `/usr/nginx/nginx` 重启 nginx
  （仍跑厂商 `nginx.vendor`），使进程名与真机一致（详见该报告 §3「本轮改动」）。

## 安全声明

默认口令弱，23 条条目（均 PASS）中绝大多数可在未认证状态下远程触发（含多条 root RCE）。**严禁暴露到公网**，
只在本机/隔离网使用。

## 边界与未做事项

- 本轮**未复现** CVE-2026-155911 / CVE-2026-155912（按要求省略）。
- 与迁移来源 ENC4S（SS524V100）的差异：芯片 SS528V100 / aarch64 / glibc 2.29（ENC4S 为 SS524V100 /
  ARM32 / uClibc）；`/link/webflex`（78 个 PHP）、`/usr/nginx/conf/web.conf`、`/link/shell`（除 `cron.sh`、
  `init/chip.sh` 外）与 ENC4S **逐字节一致**（`/link/webflex/link/relay.php` md5
  `49679cccf6860c9d75e3e23e1c1381e7`），Web 层 20 条 VULN 的根因原样存在；板级配置为 4 路 HDMI 输入、
  fac=`ENC4_SS528`；`/link/bin/Monitor` 存在（`app.sh` 的 `mk_mon_monitor` 对 `SS528V100` 不跳过），
  `VULN-jsonrpc-null-deref-dos` 可复现。
- 本轮新挖掘：`VULN-relay-developerconf-webroot-switch`（PASS，CVSS 8.2）——
  `relay.php` 未认证 `conf/updateDeveloperConf`（连发两次）写入 `developer.json` 并触发
  `mk_nginx_dev.sh` 重写 nginx `web.conf`：Web 根目录从 `/link/webflex` 换成 `/link/script/project/LCD/web`，
  `GET /login.php` 从 ENC4 webflex 登录页变为 LCD 项目登录页，`/link/monitor.php`、`/dashboard.php`
  均 404；设备持久进入 developer 模式。重启后 `app.sh` developer 分支不再拉起
  Encoder/Monitor/OLED/PTZ/PortCtrl/mqtt 的影响只做了脚本静态阅读，未在真机验证（见报告 §7）。
- 补测（同芯片 ENC2V2 SS528 交付里已有、协调者要求补的两条，本机型实测均 PASS）：
  - `VULN-relay-devmode-nginxconf-rce`（PASS，CVSS 9.8）：与 `VULN-relay-developerconf-webroot-switch`
    同一条 `conf/updateDeveloperConf` 链，但 `current` 路径穿越到 `../../../root/usb/<dir>`，配合
    未认证 `relay root/createStorageFolder` + `/link/upd/uploadStorage.php` 上传 `project.json`
    （含 `nginx.root`/`nginx.includeFile`）/`hook.php`/`x.conf`，`mk_nginx_dev.sh` 把 `include` 写进
    `script.conf` 覆盖 `web.conf` 并 reload，注入的 fastcgi location 以绝对 `SCRIPT_FILENAME` 把
    `/root/usb/<dir>/w/hook.php` 交给 127.0.0.1:9000 root php-fpm，`GET /hook_<hex>.php` 返回
    `DEVMODE_<nonce>|REMOTE=192.168.65.1|uid=0(root)…`。
  - `VULN-jsonrpc-null-deref-netmanager-dos`（PASS，CVSS 7.5）：`POST /RPC2` 未登记 object 名
    （`rpcz_<hex>.no_such_method`）→ `libLinkBase JsonRPCServer::call` 空指针解引用 → `/link/bin/NetManager`
    SIGSEGV，后续 `/RPC2` 502；基线 `net.getState` 200、对照 `net.no_such_function_zz` 200 不崩。
    与 `VULN-jsonrpc-null-deref-dos`（`/RPC6` Monitor 入口）是同一缺陷的两条入口。
- 新挖掘过程中静态看到但本轮未登记、也未单独实测的方法：`Root::changeFacType`（未认证切换 fac
  配置）、`Conf::updateLangConf` 等同类配置写入；`/link/upgrade.php` 的 wget 命令注入属于
  CVE-2026-155912，按要求本轮不复现。
- 未跑 NVD 扩展检索（本轮是多条迁移轮，不满足 WORKFLOW §8.1 的单 CVE 种子条件）。
- 未评估：设备内核/驱动层、HDMI 采集/编码管线、telnetd/ssh 交互面、其它固件版本。

## 交付范围与结论

- 23 条 `VULN-*`：PASS 23。
- 新条目（本轮挖掘）：
  - `VULN-relay-developerconf-webroot-switch`（PASS）：`relay.php` 未认证 `conf/updateDeveloperConf`
    → `developer.json` 与 nginx `web.conf` 被重写（Web 根换成 LCD 项目前端），设备持久进入 developer 模式。
  - `VULN-relay-devmode-nginxconf-rce`（PASS）：同一 `updateDeveloperConf` 链 + `current` 路径穿越
    → `mk_nginx_dev.sh` 注入 nginx include → 注入 fastcgi location 执行上传 PHP → root RCE。
  - `VULN-jsonrpc-null-deref-netmanager-dos`（PASS）：`POST /RPC2` 未知 object 名 → NetManager 空指针崩溃
    （`/RPC2` 502），管理面 DoS。
- 未包含：`CVE-2026-155911` / `CVE-2026-155912`（本轮不复现）。
- 每条结论以 `repro-verify.sh` 为准（MANIFEST 的 `verdict` 由它写入）；交付门禁见
  `delivery-check.sh` / `clean-delivery.sh` 的 `CLEAN_DELIVERY: PASS`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-default-admin-creds | PASS | 106 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_771aacb1.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-nginx-config-alias-disclosure | PASS | 166 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 59576 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_91144480de6189b0b5453236_bf867df9.txt -> 'LPHAUTH_RV_91144480de6189b0b5453236_bf867df9 uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_d90a5aa4.php?c=id -> 'FWPROBE_RV-47dd18e95cdf9930b8d2013a_d90a5aa4\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_d90a5aa4.txt -> 'FWPROBE_RV-47dd18e95cdf9930b8d2013a_d90a' |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_9339b3dd/x.php?c=id -> 'UPREN_RV_7210cff5bf8f79aaf1c2bac6_9339b3dd\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_988dae1b.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_83247bc2.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_3bc4d35c.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_7263a387.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 2860 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 22620->22796 kB (+176 kB for 400 unique names) |
| VULN-netmanager-rpc-cmd-injection | PASS | 412 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_049a6fd8.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-onvif-gw-cmd-injection | PASS | 224 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_b87b2126.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_741e593b.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_e2f8882e.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_49782efa.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-relay-developerconf-webroot-switch | PASS | 148 | evidence/VULN-relay-developerconf-webroot-switch.pcap | poc/VULN-relay-developerconf-webroot-switch.py | REPORT-VULN-relay-developerconf-webroot-switch.md | GET /login.php -> LCD project page (7739-byte body); /link/monitor.php -> 404 |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_d48f9b78.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_f501d025.php -> 'DEVMODE_RV-934ae3fd21065b991a7b23fe\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)' |

总计 23 条：PASS=23 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
