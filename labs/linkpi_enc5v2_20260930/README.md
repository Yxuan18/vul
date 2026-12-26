# LinkPi ENC5V2 20260930 漏洞复现交付

本目录是 LinkPi **ENC5V2**（SigmaStar **SS528V100**，aarch64，固件 build 20260930）的漏洞复现交付：
- 固件 → Docker 镜像 `linkpi-enc5v2:20260930`（MANIFEST 里为脱敏 tag）
- 对既有的 20 条 `VULN-*` 在该机型逐条迁移核验（全部 PASS）
- 本轮新增 1 条 `VULN-jsonrpc-null-deref-netmanager-dos`（PASS，CVSS 7.5）
- 补充轮补齐 `VULN-relay-devmode-nginxconf-rce`（PASS，CVSS 9.8，未认证 root RCE；同芯片 SS528 已交付链）
- 不包含 CVE-2026-155911 / CVE-2026-155912（按任务要求本轮不复现，只在 ENC1 交付保留）

## 复现环境

- **固件**：`rootfs-enc5v2-20260930.zip`
  - 来源：`http://help.linkpi.cn:5735/upgrade/SS528/rootfs/rootfs-enc5v2-20260930.zip`
    （HTTP 200，Content-Length 192,652,310 字节，下载后大小一致）
  - zip sha256：`e3703a0de0e150d22e1f1ac64a58b4048c213b1401d0deb85817ef6a3b57772e`
  - 包内：`rootfs.ext4`（392,816,600 字节）、`kernel`、`record.ext4`、`u-boot.bin`、`config`、`lcd.bin`、
    `logo.bin`、`logo.jpg`、`oled_update.bin`、`update.bin`、`update.jpg`
  - `rootfs.ext4`：**Android sparse ext4 v1.0**（magic `0xED26FF3A`，chunks=4261，blk=4096，
    total_blks=256000），sha256 `0c950ae791054c721e85e395462d7b95e98814c62c10efb5f7f889eb5282e290`
  - 解 sparse：自写 `tools/sparse_to_raw.py`（纯 Python 流式）→ raw ext4 1,048,576,000 字节
    sha256 `42cc5c55b5ada6c5f6b4f858c859d5cb1fbb618e5d8a7ed5c9201582858b9da7`
  - 抽文件：`debugfs -R "rdump / extracted/rootfs" rootfs.raw`（e2fsprogs 1.47.4；本机无 root，不依赖挂载；
    `var/run/crond.reboot` 原 inode 模式 000，chmod 644 以便 docker build 读取）
  - 架构：**aarch64**（`/lib64` 下 glibc 2.29；`/link/bin/NetManager`、`/link/bin/Monitor` 等为 aarch64 ELF，
    not stripped），在 linux/arm64 容器里原生运行
  - 芯片：`hardware.json` `fac=ENC5V2`、`model=ENC5V2`、`chip=SS528V100`、5 路 HDMI（`HDMI-1`..`HDMI-5`）、
    `gpio.type=sysfs` / `gpio.name=gpio25_1` / `gpio.mux=bspmm 0x010FF0048 0x0` / `gpio.index=201`
  - Web 栈（厂商原样）：nginx 1.22.1 + nginx-http-flv-module 1.2.4、php-fpm 8.0.28（`-R` root，
    127.0.0.1:9000），webroot `/link/webflex`，nginx `/config/` alias → `/link/config/`，
    `/RPC`…`/RPC9` 反代到 `127.0.0.1:6001/6002/6003/6004/7010/7020/7030/7040/7050`；
    BusyBox v1.31.1
  - 与同批机型对照：`/link/webflex` 整棵树与 ENC1 / ENCSHV2 / ENC4(HI3531DV200) 20260930 **逐字节一致**；
    `/usr/nginx/conf`、`/usr/php/etc` 与 ENCSHV2 一致；`/link/shell` 与 ENCSHV2 只差 `cron.sh`
    （`ntpd` 参数 `-qNnd` 与开机 `reboot` 段）与 `init/chip.sh`（芯片初始化）
  - `/link/bin/Monitor` 存在：`app.sh mk_mon_monitor()` 对 `SS528V100` 返回 `sleep 3 && /link/bin/Monitor`
    （排除列表只有 HI3521DV100 / 3531DV100 / 3531DV200 / 3516CV610）
- **镜像**：`linkpi-enc5v2:20260930`（完整镜像名带配置的 image_prefix，MANIFEST 中为脱敏 tag）
  - 镜像 digest：`sha256:fbcb8e6004bc19849649d7483a184075561b405385da7185f719b14bdd08373a`
  - `FROM scratch`，根为厂商 rootfs 解出的原样文件（未替换厂商二进制/配置）；
    `docker run -itdP <image>` 契约：仅 EXPOSE 80/tcp，宿主机随机端口，入口/健康检查用 `/hostbin/busybox`
    （aarch64 静态）
  - 入口 `/entry.sh`（`/hostbin/busybox sh /entry.sh`）：
    1. 建厂商 `init/filesystem.sh` / `service.sh` 会建的运行目录
       （`/tmp/log /tmp/snap /tmp/hls /var/run /var/log /var/empty /var/spool/cron/crontabs /root/usb
       /usr/nginx/logs /usr/php/run`）；
    2. `$QEMU /usr/php/sbin/php-fpm -R -p /usr/php -c /usr/php/etc/php.ini`（与 `service.sh` 一致）；
    3. `$QEMU /usr/nginx/sbin/nginx -p /usr/nginx`。厂商 `usr/nginx/sbin/nginx` 与 `usr/php/sbin/php-fpm`
       是 **UPX 3.94 加壳**的 aarch64 静态 ELF，在本机（Apple-silicon macOS 的 linux/arm64 Docker VM）
       原生执行会 SIGILL，故用 `/qemu-aarch64-static` 运行；入口先把厂商 nginx 改名 `nginx.vendor`，
       在原路径放 3 行 shim（`exec /qemu-aarch64-static /usr/nginx/sbin/nginx.vendor "$@"`）让 PHP 里
       `exec('/usr/nginx/sbin/nginx -p /usr/nginx -s reload')` 这类同架构 execve 也能继续跑通
       （`VULN-relay-rtmpconf-execpull-rce` 依赖它）。厂商 nginx 二进制本身未改；
    4. 起 nginx、轮询端口就绪后 `tail -f /dev/null`。
  - 健康检查 `/healthcheck.sh`（interval 5s，start-period 60s）：
    `/hostbin/busybox wget -S -O /dev/null http://127.0.0.1/login.php` 并要求响应行 `HTTP/1.1 200`
    （`verify-image.sh` 实测 `VERIFY_IMAGE: PASS`：`/login.php` 200、9,132 字节、title `LinkPi`）。
  - 未启动的服务：vendor `/link/shell/init.sh` / `app.sh` 不在入口里跑（与同批交付一致）。因此：
    - `/link/bin/NetManager`、`/link/bin/Monitor` 等 RPC daemon 由 PoC 在容器内按 `init.sh`/`app.sh` 的
      启动方式手工拉起（`docker exec -d … /link/bin/NetManager`；`Monitor` 用
      `QT_QPA_PLATFORM=minimal` 起，容器无 `/dev/fb0`）；
    - 依赖 `app.sh` / `gpio.sh` / `update.sh` 的条目，PoC 在写入配置后由容器内 watcher
      `docker exec` 执行对应脚本，等价于设备上对应脚本被启动/重载时执行。
- **与真实设备的差异**（如实记录）：
  1. 内核/驱动/视频采集/MPP 未启动，只跑用户态 Web 栈 + 需要时手工拉起的 vendor daemon；
  2. 设备硬编码局域网地址/DHCP 行为未复刻，通过 Docker 发布端口访问；
  3. 容器内所有请求来源是 Docker 转发后的非回环地址（PoC 以 PHP 侧 `REMOTE_ADDR` / 容器内
     `/proc/net/tcp` 作为来源证据）；
  4. macOS 宿主无 GNU `timeout`：用构建区 `bin/timeout` 拼 `PATH`；
     `preflight.sh` 的 `os`/`bash`/`core-tools`/`dumpcap` 项是宿主级已知 FAIL（与同批交付一致），
     docker/dumpcap/tshark 实际可用，动态验证由 `repro-verify.sh` 跑通。
  5. `VULN-relay-devmode-nginxconf-rce` 的容器前置（镜像与厂商文件不改）：`mk_nginx_dev.sh` 用
     `procExists nginx`（`ps -eo comm | grep -w nginx`）决定 `-s reload` 还是另起 nginx；入口用
     `/qemu-aarch64-static` 起 vendor nginx，进程 comm 是 `qemu-aarch64-st` 而非 `nginx`，会走「另起
     master」分支并因 :80 已占用而失败。复现时用 `docker exec` 把 qemu 复制为 `/hostbin/nginx` 并以它
     重启同一个 vendor nginx（comm 变为 `nginx`，等价真机 nginx 原生运行），详见该条报告 §3/§4。

## 交付范围与结论

- 20 条既有 `VULN-*` 迁移核验：**全部 PASS**
- 本轮新增（挖掘）：
  - `VULN-jsonrpc-null-deref-netmanager-dos`（PASS，CVSS 7.5）：`libLinkBase` 的 `JsonRPCServer::call`
    （ENC5V2 符号 @ 0x33e60，aarch64）未登记 object 名 → 0x3405c NULL 解引用 SIGSEGV；经 nginx `/RPC2`
    → 127.0.0.1:6002 → `/link/bin/NetManager`（`init.sh` 无条件拉起）可达，未认证一条
    `POST /RPC2 {"method":"rpcz_<hex>.no_such_method"}` → 502（daemon 崩溃）。
- 补充轮补齐的已知链（同芯片 SS528 aarch64 家族已确立，本轮在 ENC5V2 实测 PASS）：
  - `VULN-relay-devmode-nginxconf-rce`（PASS，CVSS 9.8）：未认证 `relay root/createStorageFolder` +
    `/link/upd/uploadStorage.php` 上传 `project.json`/`hook_<hex>.php`/`x.conf` 到 `/root/usb/dm_<hex>/{w,n}`
    → `conf/updateDeveloperConf` 写 `developer.json`（`current=../../../root/usb/dm_<hex>`，先 `enable=false`
    再 `enable=true`）→ `mk_nginx_dev.sh` 生成 `script.conf` 覆盖 `web.conf` 并 reload → 注入的 fastcgi
    location 执行上传 PHP → `GET /hook_<hex>.php` 回显 `DEVMODE_<nonce>|REMOTE=…|uid=0(root)…`。
- 每条结论以 `repro-verify.sh` 为准（MANIFEST 的 `verdict` 由它写入）；PASS 的 pcap 原始字节含本次
  `X-Repro-Nonce`，`evidence/SHA256SUMS` / `MAP.tsv` 与 MANIFEST 一致。

## 新漏洞挖掘（hunt）记录

对该机型做了有针对性地排查，结论：**新增的是 `VULN-jsonrpc-null-deref-netmanager-dos`（同 libLinkBase
空指针缺陷的第二暴露面 /RPC2→NetManager）**，其余平台差异未发现独立于既有 20 条族之外的新问题。
另外补充轮按同芯片 SS528 aarch64 家族已确立的链补齐了 `VULN-relay-devmode-nginxconf-rce` 的 ENC5V2 复现
（未认证 `relay conf/updateDeveloperConf` → `mk_nginx_dev.sh` 路径穿越改写 nginx 配置 → root RCE）。

- 已检视面：
  - nginx 配置（`web.conf` / `nginx.conf` / `rtmp.conf` / `.htaccess`）：与 ENCSHV2 逐字节一致，
    `/RPC`…`/RPC9`、`/config/` alias、`/files/`、`/usb/`、`/res/`、`/snap/`、`/hls/`、`/flv`、`/webrtc` 等
    入口与既有条目一致。
  - `/link/webflex/**/*.php`：与 ENC1 / ENCSHV2 / ENC4 逐字节一致（499 文件，`diff -rq` 无差异），
    所有 `exec`/`shell_exec`/`file_put_contents` 汇点均落在既有 20 条族里。
  - `/link/shell/*`：除 `cron.sh` / `init/chip.sh` 外与 ENCSHV2 一致；`cron.sh` 的 `ntpd -qNnd` 参数不同
    但非新的注入汇点（`cron` 的 `System::setSystemCrontab` 已在既有条目内）。
  - `/link/script/`（开发者模式）：`developer.json` 默认 `enable=false` 且 `/link/script` 不经 nginx 暴露；
    但未认证 `relay conf/updateDeveloperConf` 可写入 `developer.json`，`mk_nginx_dev.sh` 以 `current` 为路径
    组件读上传的 `project.json` 并把 `include` 写进 `web.conf` → 已在 `VULN-relay-devmode-nginxconf-rce`
    复现（同根因已交付 UVC2 与 ENC2V2 SS528；本条不是命令注入）。
  - 新增二进制（`TFT`、`PTZ`、`Scriptor` 等 SS528V100 构建）：仅经 `/RPC` 系列暴露，均走同一
    `JsonRPCServer`；本轮只实测 NetManager（/RPC2）与 Monitor（/RPC6），其余后端未逐条实测。
  - `hardware.json`：`gpio.type=sysfs`、5 路 HDMI；`gpio.sh` 的 `eval` 已在既有
    `VULN-gpiosh-eval-hardware-cmd-injection` 内验证。
- 未确认/未做：PTZ(/RPC5)、OLED(/RPC7)、Logger(/RPC8)、PortCtrl(/RPC3)、mqtt(/RPC4)、Encoder(/RPC)
  的 JSON-RPC 空指针面未逐条实测。
  CVE-2026-155911 / CVE-2026-155912 按任务要求不复现。

## 宿主机限制（如实记录）

- `preflight.sh` 在本机（macOS Darwin / bash 3.2）的 `os`、`bash`、`core-tools`、`dumpcap` 项为宿主级 FAIL；
  `docker`、`dumpcap`、`tshark`、`capinfos` 实际可用（`docker ps` / `dumpcap -D lo0` 正常）。
- 抓包 iface 用 `lo0`；Docker Desktop 端口转发使宿主侧抓包两端均为 127.0.0.1，容器侧真实来源由 PoC
  注入读出的 `/proc/net/tcp` 或 PHP `REMOTE_ADDR` 证明（非回环，如 192.168.65.1）。
- 已用过的临时容器均已 `docker rm -f`；镜像保留。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-default-admin-creds | PASS | 110 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-netmanager-rpc-cmd-injection | PASS | 412 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_79c705d1.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_12152b72.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-nginx-config-alias-disclosure | PASS | 166 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 62954 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root),1001(audio)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_a4729e04.php?c=id -> 'FWPROBE_RV-e2ed0b8a07538b977886806e_a4729e04\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_a4729e04.txt -> 'FWPROBE_RV-e2ed0b8a07538b977886806e_a472' |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 120 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_9111825316dfeae6b8dca1b1_812a46fc.txt -> 'LPHAUTH_RV_9111825316dfeae6b8dca1b1_812a46fc uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_363a0991.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-appsh-onvif-gw-cmd-injection | PASS | 224 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_0848880f.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 170 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_e49086d6.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 122 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_f5e5117c.txt -> 'uid=0(root) gid=0 groups=0,1001(audio)'; container-side source 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 140 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_ea9c87e9.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)\nnonce=RV-'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_ce8c507e/x.php?c=id -> 'UPREN_RV_7b21702b3f59f5bf2f0a27c3_ce8c507e\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)'; client 192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_0f6da294.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_2d50852b.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_b5e93e8a.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_833d35fb.txt -> 'uid=0(root) gid=0(root) groups=0(root),1001(audio)'; container-side source 192.168.65.1 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 22712->22912 kB (+200 kB for 400 unique names) |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_f0e14ac1.php -> 'DEVMODE_RV-dacec426dfffccd638a3ab0f\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root),1001(audio)' |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
