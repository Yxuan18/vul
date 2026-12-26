# LinkPi REC1 20260930 漏洞复现交付

本目录是 LinkPi REC1（HiSilicon SS524V100，ARM32）固件 build **20260930** 的漏洞复现交付：
把同平台 ENC1V3 / ENCS1 20260930 交付的 21 条 `VULN-*` 在 REC1 上逐条迁移核验（20 PASS），
并补录 2 条新发现条目（`VULN-relay-devmode-nginxconf-rce`、`VULN-jsonrpc-null-deref-netmanager-dos`），
共 22 条 / 22 PASS，并由 `repro-verify.sh` 实际跑 PoC + 抓包（nonce 绑定）生成证据。

## 固件与镜像

- 固件：`rootfs-rec1-20260930.zip`（234,664,722 字节，
  `http://help.linkpi.cn:5735/upgrade/SS524/rootfs/rootfs-rec1-20260930.zip`，Last-Modified 2026-10-29）
  - zip sha256：`d45889c15925092a47ff4a699868a9db36fe97dee1667e53060f0948e55b1ddd`
  - `rootfs.ext4`（Android sparse ext4，462,540,012 B）sha256：`c2bd15c9ab3cc5421ecfe5af7ee9b821eee0ad84670c7e097eb521bb1653840b`
  - sparse→raw 后 ext4（1000 MiB）sha256：`6ded357fc220def974ae5610d4739282464f1e04dfc14fa43c276501516e5a5f`
  - `record.ext4`（Android sparse ext4，1572864 块 = 6 GiB）sha256：`3e2e2b8bd76c19cc75bcf25b5643d9c8685adb18159fb4201ff854017d9b998d`
    （转换为 raw 后 debugfs 列根仅 `.`/`..`，为空的录制数据分区，未进镜像）
- 解包：`sparse_to_raw.py`（Android sparse v1.0）→ `debugfs -R "rdump / extracted/rootfs" rootfs.raw`（e2fsprogs 1.47）
- 镜像：`linkpi-rec1:20260930`（完整名带配置的 image_prefix；MANIFEST 为脱敏 tag）
  - 镜像 digest：`sha256:1d8b0877ebe400d8b9a85a59ec320db048c20d651adf2322ea5f1124c2da1d87`
  - `FROM scratch` + 厂商 rootfs 原样 + `qemu-arm-static` + 入口 busybox；`docker run -itdP <image>`
    只要发布 80/tcp（php-fpm 只听容器内 127.0.0.1:9000）
  - `verify-image.sh` 实测 `VERIFY_IMAGE: PASS`（`/login.php` → HTTP 200，title LinkPi）
  - 实测服务：nginx/1.22.1（nginx-http-flv-module 1.2.4）、PHP/8.0.28（php-fpm `-R` root）、
    BusyBox **v1.31.1**

## 与 ENC1V3 20260930 的差异（迁移依据）

REC1 rootfs 与 ENC1V3 rootfs 逐文件对比：`/link/webflex`、`/link/shell`、`/link/bin/*`、`/usr/nginx`、
`/usr/php` 全部**逐字节一致**；差别只在 `/link/config/` 板级配置与 2 个 LED 配置文件：

| 项目 | REC1 | ENC1V3 |
|---|---|---|
| `hardware.json` fac / model | REC1 | ENC1V3 |
| `hardware.capability.eth1` | true | false |
| `hardware.usb.lnk` | `1-2` | `1-1\|1-2\|3-1` |
| `netManager.json` gw / 默认接口 | eth1 | eth0 |
| `netManager.json` dns / mask | 192.168.1.1 / 255.255.252.0 | 8.8.8.8 / 255.255.255.0 |
| `config/led/{config,dev}.json` | 无 | 有 |
| 固件包 `record.ext4` | 有（空） | 无 |

因此 21 条 `VULN-*` 的根因在 REC1 原样存在，本轮逐条实测结论与 ENC1V3 一致
（20 PASS，BusyBox 1.31.1 的 tar 拒绝 symlink 成员）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| VULN-appsh-onvif-gw-cmd-injection | PASS | 320 | evidence/VULN-appsh-onvif-gw-cmd-injection.pcap | poc/VULN-appsh-onvif-gw-cmd-injection.py | REPORT-VULN-appsh-onvif-gw-cmd-injection.md | GET /config/onv_efe31ce6.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-appsh-rtty-config-cmd-injection | PASS | 278 | evidence/VULN-appsh-rtty-config-cmd-injection.pcap | poc/VULN-appsh-rtty-config-cmd-injection.py | REPORT-VULN-appsh-rtty-config-cmd-injection.md | GET /config/rtty_d716064a.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-default-admin-creds | PASS | 108 | evidence/VULN-default-admin-creds.pcap | poc/VULN-default-admin-creds.py | REPORT-VULN-default-admin-creds.md | admin/admin session -> /dashboard.php 200, /sys.php 200 |
| VULN-flvlive-null-deref-dos | PASS | 98 | evidence/VULN-flvlive-null-deref-dos.pcap | poc/VULN-flvlive-null-deref-dos.py | REPORT-VULN-flvlive-null-deref-dos.md | nginx-http-flv-module flv_live NULL-deref worker crash via GET /flv?port=1935&app=live HTTP/1.0 without Host; no-Host /flv trigger -> 0 bytes (eof=True); held keeper connection dropped (eof); dashboard 302 after trigger (worker respawned); repeat trigger identical (2nd keeper dropped) |
| VULN-flvlive-stream-leak-dos | PASS | 6024 | evidence/VULN-flvlive-stream-leak-dos.pcap | poc/VULN-flvlive-stream-leak-dos.py | REPORT-VULN-flvlive-stream-leak-dos.md | nginx-http-flv-module 1.2.4 /flv leaks one ngx_rtmp_live_stream_t per unique stream name (facb13cd fix absent): unique 200 -> <stream> 1->201; unique 200 -> <stream> 201->401; worker RSS 24940->25156 kB (+216 kB for 400 unique names) |
| VULN-gpiosh-eval-hardware-cmd-injection | PASS | 134 | evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap | poc/VULN-gpiosh-eval-hardware-cmd-injection.py | REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md | GET /config/gpio_94f02347.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-jsonrpc-null-deref-dos | PASS | 66 | evidence/VULN-jsonrpc-null-deref-dos.pcap | poc/VULN-jsonrpc-null-deref-dos.py | REPORT-VULN-jsonrpc-null-deref-dos.md | baseline /RPC6 remote.getState -> HTTP 200; POST /RPC6 rpcz_70edcc27.no_such_method -> HTTP 502; recheck /RPC6 remote.getState -> HTTP 502; /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-lph-login-typejuggling-auth-bypass | PASS | 122 | evidence/VULN-lph-login-typejuggling-auth-bypass.pcap | poc/VULN-lph-login-typejuggling-auth-bypass.py | REPORT-VULN-lph-login-typejuggling-auth-bypass.md | POST /link/User/lph_login passwd=true -> session PHPSESSID=...; get_ntpd -> '{\n    "data": {\n        "enable": false,\n        "server": "ntp1.aliyun.com",\n  '; GET /config/LPHAUTH_RV_d38083ac60e92dc3343bca9e_26c31453.txt -> 'LPHAUTH_RV_d38083ac60e92dc3343bca9e_26c31453 uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-monitor-api-auth-bypass-rce | PASS | 90 | evidence/VULN-monitor-api-auth-bypass-rce.pcap | poc/VULN-monitor-api-auth-bypass-rce.py | REPORT-VULN-monitor-api-auth-bypass-rce.md | GET /config/rce.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-netmanager-rpc-cmd-injection | PASS | 468 | evidence/VULN-netmanager-rpc-cmd-injection.pcap | poc/VULN-netmanager-rpc-cmd-injection.py | REPORT-VULN-netmanager-rpc-cmd-injection.md | GET /config/nm_7b27c573.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-nginx-config-alias-disclosure | PASS | 164 | evidence/VULN-nginx-config-alias-disclosure.pcap | poc/VULN-nginx-config-alias-disclosure.py | REPORT-VULN-nginx-config-alias-disclosure.md | GET /config/passwd.json -> {"admin": "21232f297a57a5a743894a0e4a801fc3", "superadmin": "8136684ebace0b40094d37aecf66269f"}; GET /config/config.json 35431 bytes; PHP-side client address is non-loopback (Local::get_net_state refused) |
| VULN-relay-ctx-cmdinj-multi | PASS | 86 | evidence/VULN-relay-ctx-cmdinj-multi.pcap | poc/VULN-relay-ctx-cmdinj-multi.py | REPORT-VULN-relay-ctx-cmdinj-multi.md | GET /config/net_8eb82080.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-renamestorage-oldname-traversal | PASS | 102 | evidence/VULN-relay-renamestorage-oldname-traversal.pcap | poc/VULN-relay-renamestorage-oldname-traversal.py | REPORT-VULN-relay-renamestorage-oldname-traversal.md | GET /files/rn_37a7bdda.key -> '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAnm7/c99o4B3j'; -----BEGIN RSA PRIVATE KEY----- |
| VULN-relay-rtmpconf-execpull-rce | PASS | 110 | evidence/VULN-relay-rtmpconf-execpull-rce.pcap | poc/VULN-relay-rtmpconf-execpull-rce.py | REPORT-VULN-relay-rtmpconf-execpull-rce.md | GET /config/rtmp_b5e74164.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-saveconfigfile-filewrite-rce | PASS | 88 | evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap | poc/VULN-relay-saveconfigfile-filewrite-rce.py | REPORT-VULN-relay-saveconfigfile-filewrite-rce.md | GET /fwprobe_14207fec.php?c=id -> 'FWPROBE_RV-f7b65576550fff056106d680_14207fec\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(ro'; client 192.168.65.1; traversal /usb/fwprobe_trav_14207fec.txt -> 'FWPROBE_RV-f7b65576550fff056106d680_1420' |
| VULN-relay-systemcrontab-cmd-injection | PASS | 86 | evidence/VULN-relay-systemcrontab-cmd-injection.pcap | poc/VULN-relay-systemcrontab-cmd-injection.py | REPORT-VULN-relay-systemcrontab-cmd-injection.md | GET /config/cron_3fceadb6.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-relay-updaterecordfilesname-traversal-rce | PASS | 102 | evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap | poc/VULN-relay-updaterecordfilesname-traversal-rce.py | REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md | GET /upr_786fb521/x.php?c=id -> 'UPREN_RV_a14a4d8e4b68cabc7e54cae9_786fb521\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)'; client 192.168.65.1 |
| VULN-update-unsigned-tar-runonce-rce | PASS | 164 | evidence/VULN-update-unsigned-tar-runonce-rce.pcap | poc/VULN-update-unsigned-tar-runonce-rce.py | REPORT-VULN-update-unsigned-tar-runonce-rce.md | GET /config/upd_efa2ff4d.txt -> 'uid=0(root) gid=0(root) groups=0(root)\nnonce=RV-ed2fa75b26e8'; container-side source 192.168.65.1 |
| VULN-uploadconf-tzselect-rce | PASS | 76 | evidence/VULN-uploadconf-tzselect-rce.pcap | poc/VULN-uploadconf-tzselect-rce.py | REPORT-VULN-uploadconf-tzselect-rce.md | GET /config/rce_conf.txt -> 'uid=0(root) gid=0(root) groups=0(root)'; container-side source 192.168.65.1 |
| VULN-uploadres-traversal-rce | PASS | 50 | evidence/VULN-uploadres-traversal-rce.pcap | poc/VULN-uploadres-traversal-rce.py | REPORT-VULN-uploadres-traversal-rce.md | GET /lp_uploadres_probe.php -> 'VULNPROBE uid=0(root) gid=0(root) groups=0(root)\n REMOTE=192.168.65.1'; REMOTE_ADDR=192.168.65.1 |
| VULN-jsonrpc-null-deref-netmanager-dos | PASS | 80 | evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap | poc/VULN-jsonrpc-null-deref-netmanager-dos.py | REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md | baseline /RPC2 net.getState -> HTTP 200; POST /RPC2 rpcz_844aa5fb.no_such_method -> HTTP 502; recheck /RPC2 net.getState -> HTTP 502; net.no_such_function_zz -> HTTP 200 error (known object, no crash); /dashboard.php 302 before and after (nginx/php-fpm unaffected) |
| VULN-relay-devmode-nginxconf-rce | PASS | 172 | evidence/VULN-relay-devmode-nginxconf-rce.pcap | poc/VULN-relay-devmode-nginxconf-rce.py | REPORT-VULN-relay-devmode-nginxconf-rce.md | GET /hook_1166d248.php -> 'DEVMODE_RV-4ac63bdab9e19002891fe931\|REMOTE=192.168.65.1\|uid=0(root) gid=0(root) groups=0(root)' |

总计 22 条：PASS=22 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 怎么重跑（以任意一条为例）

```bash
docker run -itdP --name linkpi_rec1_20260930 <镜像>
PORT=$(docker port linkpi_rec1_20260930 80/tcp | sed 's/.*://')
# 等 /login.php 200 后：
python3 poc/VULN-default-admin-creds.py --target "http://127.0.0.1:$PORT"
bash $KIT/scripts/repro-verify.sh poc/VULN-default-admin-creds.py \
    --target "http://127.0.0.1:$PORT" --cve VULN-default-admin-creds \
    --capture-port "$PORT" --iface lo0 --timeout 120 --project . --force
# 末行 REPRO_VERIFY: PASS
```

需要先起 vendor daemon 的条目（appsh-onvif / appsh-rtty / gpiosh / jsonrpc / jsonrpc-null-deref-netmanager / netmanager / update），
每条报告的 §4 给出了与设备 `init.sh` 等价的 `docker exec` 启动命令（报告里逐条写明）。
`VULN-relay-devmode-nginxconf-rce` 需先按该条报告 §4 用 `docker exec` 让 vendor nginx 以原生 `comm=nginx` 运行
（`mk_nginx_dev.sh` 的 `procExists nginx` 判断依赖 `ps -eo comm`）。

## 新挖掘（REC1 平台差异，≥7.0）

见 `REPORT-VULN-*` 各条 §7「没测 / 未成功的部分」与本节。迁移轮对 REC1 平台差异（SS524V100、录制/存储
功能、BusyBox 1.31.1、daemon 集合、developer mode）逐项排查后，迁移轮本身未新增独立的 ≥7.0 VULN-*；
后续补录轮补入 2 条新发现条目（见下「补录的新发现条目」）：

- `/link/webflex`、`/link/shell`、`/link/bin/*` 与 ENC1V3/ENCS1 字节一致，已有 20 条条目已覆盖该面的
  未认证入口（`relay.php` 多方法注入已合并为 `VULN-relay-ctx-cmdinj-multi`；
  `monitor.php` 缺 `verify/login` 绕过 `link_verify()` 已为 `VULN-monitor-api-auth-bypass-rce`，
  其 `Link\Api\*`（含 `Disk::mountDisk`、`Record::*`、`Encoder::*`）都因同一根因落在该条范围内）。
- 逐项否定（实测/源码）的候选（均不成立或无法在容器形成 ≥7.0 证据）：
  - `mount.sh` / `ntp.sh` / `cron.sh` 的未引用变量展开（`$device`、`$(jget server)`）：
    无 `eval`/`sh -c`，shell 不会重新解析展开值里的元字符，**不构成注入**；
    `ntp.sh` 的 `$((...))` 算术展开在 BusyBox ash 下对 `$(...)` 直接语法错误（容器内实测）。
  - `link/shell/gpio.sh` `eval`：已是 `VULN-gpiosh-eval-hardware-cmd-injection`。
  - 开发者模式（`/link/script/developer` port 1080）：`nginx_dev.conf` 只在 `developer.json enable=true`
    的启动流程（`init/service.sh`）里启动；默认 enable=false。经未认证 `relay.php conf/updateDeveloperConf`
    可写 enable=true 并触发 `mk_nginx_dev.sh` 重写 `web.conf` 后 reload；迁移轮只看了 `current=EncoderJS`
    时的 symlink 场景（写出的 `web.conf` 的 root 仍是 `/link/webflex`，没引入新的未认证数据面）。
    补录轮改看 `current=../../../root/usb/<dir>` 的路径穿越场景，成立为
    `VULN-relay-devmode-nginxconf-rce`（见该条报告）。
  - Encoder（6001 `/RPC`）/ PortCtrl（6003）/ mqtt（6004）/ Logger（7040）等 RPC 后端：
    Encoder 需 HiSilicon MPP 内核驱动与串口 MCU（容器无），PortCtrl 无 netfilter 段错误，
    mqtt 启动即段错误，Logger 需 TIOCCONS，均无法在容器内起并形成可复核证据。
  - `record.ext4` 为空分区；录制/存储相关 PHP 的 sink（`updateRecordFilesName` / `renameStorageFile` /
    `uploadStorage` 等）都已在 20 条里。

## 补录的新发现条目

在既有 20 条迁移交付的基础上，补录 2 条同架构参考交付里已验证、REC1 rootfs 同样存在的条目
（本容器实测均 PASS，`repro-verify.sh` 跑 PoC + 抓包 nonce 绑定）：

- `VULN-relay-devmode-nginxconf-rce`（PASS，172 帧）：未认证 `relay.php conf/updateDeveloperConf`
  写 `developer.json` → `mk_nginx_dev.sh` 以 `current` 作路径组件（`../../../root/usb/dm_<hex>` 路径穿越）
  读取未认证上传的 `project.json`，把攻击者 `include` 写进 `web.conf` 并 reload → 上传 PHP 以 root 执行。
  容器前置：先用 `docker exec` 让 vendor nginx 以原生 `comm=nginx` 运行（见报告 §3/§4）。
- `VULN-jsonrpc-null-deref-netmanager-dos`（PASS，80 帧）：未认证 `POST /RPC2` 未登记对象
  （`rpcz_<hex>.no_such_method`）→ `libLinkBase` `JsonRPCServer::call` 空指针解引用 →
  `/link/bin/NetManager` SIGSEGV；对照 `net.no_such_function_zz` 200 不崩。容器前置：`docker exec`
  起 vendor NetManager。

## 边界与未做



- 按任务要求，**未复现 CVE-2026-155911 / CVE-2026-155912**（二者在 ENC1/ENC1V3/ENCS1 已有交付；REC1
  的 `/link/webflex` 与之字节一致，根因仍在，只是本交付不包含这两条）。
- 本轮是**多条目迁移轮**，不满足 WORKFLOW §8.1「只给一个 CVE 种子」的扩展条件，未运行 `nvd-search.sh`。
- 宿主是 macOS（`preflight.sh` 的 `os`/`bash` 项必然 FAIL：Darwin + bash 3.2；构建目录内提供
  `timeout` shim 供抓包脚本调用）；docker / dumpcap / tshark 可用，全部 22 条均已由 `repro-verify.sh`
  动态运行（22 PASS）。镜像/固件哈希、镜像内厂商二进制未改。
- 容器内未还原设备内核/驱动/视频采集，未复刻 192.168.88.88 别名；未起 vendor daemon 的条目已在
  各报告 §4 用 `docker exec` 等价拉起并写明。
