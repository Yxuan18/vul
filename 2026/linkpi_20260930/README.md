# LinkPi 固件 build 20260930 —— 按「一 ID 一根因」聚合（25 个 ID）

- **来源**：28 个机型交付目录 `linkpi_<model>_20260930/`，共 610 条 PASS（无 FAIL）。
- **口径**：一 ID 一根因——同一 ID 跨 28 个机型是同一个根因，计 **一个 CVE**，受影响机型在 affected 里逐机型列出。本目录按 ID 去重：25 份 `REPORT-<ID>.md` + 25 个 `poc/<ID>.py` + 25 个 `evidence/<ID>.pcap`（每 ID 一套，取自代表机型）。
- **代表机型**：24/25 采自 `enc2v3`（SS528V100，24 个 ID 均有 PASS）；`VULN-uploadpatch-tar-symlink-rce` 采自 `enc1`（该 ID 仅 6 个机型 PASS，ENC1 为原始发现机型）。
- **未包含**：已公开的 `CVE-2026-155911`（relay.php → `Root::delResFile`）与 `CVE-2026-155912`（upgrade.php name 注入），只在 `linkpi_enc1_20260930/` 保留复现。
- **未列入机型**：某 ID 在部分机型上没有 PASS（FAIL 条目已按上一轮要求删除）；这些机型不在该 ID 的受影响列表中，逐 ID 清单见各自文档。
- **跨 ID 备注**：
  - `VULN-jsonrpc-null-deref-netmanager-dos`：c3531dv200、enc2、enc2v2_hi3531dv200、enc5、enc9（无 Monitor 的 5 个机型）上同一 NetManager 空指针根因记录在 `VULN-jsonrpc-null-deref-dos` 名下，去重后未重复计。
  - `VULN-uploadpatch-tar-symlink-rce`：仅 6/28 机型 PASS（enc1、enc1v2、enc2、enc5、enc9、encsh；BusyBox 1.20.2 等能随符号链接写入的版本）。
  - `VULN-relay-devmode-nginxconf-rce`：20/28 机型 PASS。

## ID 清单

| # | ID | 摘要 | 受影响机型 | 估计严重度 | 代表机型 | 文档 | PoC | PCAP |
|---|---|---|---|---|---|---|---|---|
| 1 | `VULN-appsh-onvif-gw-cmd-injection` | `/link/shell/app.sh` 未引用 `$gw` 拼入 `sh -c`（`/RPC2 net.update` 写 gw → `mk_onvif_srvd --ifs $eth` → 启动时 root 命令注入） | 27/28 | 9.8 | enc2v3 | [REPORT-VULN-appsh-onvif-gw-cmd-injection.md](REPORT-VULN-appsh-onvif-gw-cmd-injection.md) | [poc/VULN-appsh-onvif-gw-cmd-injection.py](poc/VULN-appsh-onvif-gw-cmd-injection.py) | [evidence/VULN-appsh-onvif-gw-cmd-injection.pcap](evidence/VULN-appsh-onvif-gw-cmd-injection.pcap) |
| 2 | `VULN-appsh-rtty-config-cmd-injection` | `/link/shell/app.sh` 服务监管脚本命令注入（未认证写 `/link/config/rtty.json` → `mk_rtty_monitor` 单引号逃逸 → `sh -c`，root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-appsh-rtty-config-cmd-injection.md](REPORT-VULN-appsh-rtty-config-cmd-injection.md) | [poc/VULN-appsh-rtty-config-cmd-injection.py](poc/VULN-appsh-rtty-config-cmd-injection.py) | [evidence/VULN-appsh-rtty-config-cmd-injection.pcap](evidence/VULN-appsh-rtty-config-cmd-injection.pcap) |
| 3 | `VULN-default-admin-creds` | 出厂默认管理员凭据 `admin/admin` 可直接登录管理后台 | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-default-admin-creds.md](REPORT-VULN-default-admin-creds.md) | [poc/VULN-default-admin-creds.py](poc/VULN-default-admin-creds.py) | [evidence/VULN-default-admin-creds.pcap](evidence/VULN-default-admin-creds.pcap) |
| 4 | `VULN-gpiosh-eval-hardware-cmd-injection` | `/link/shell/gpio.sh` 对 `hardware.json` 的 `gpio.mux` 做 `eval`（relay.php 未认证写配置 → 启动时 root 命令注入） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md](REPORT-VULN-gpiosh-eval-hardware-cmd-injection.md) | [poc/VULN-gpiosh-eval-hardware-cmd-injection.py](poc/VULN-gpiosh-eval-hardware-cmd-injection.py) | [evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap](evidence/VULN-gpiosh-eval-hardware-cmd-injection.pcap) |
| 5 | `VULN-lph-login-typejuggling-auth-bypass` | LPH 登录弱类型比较认证绕过（Digest 硬编码凭据 + `passwd=true` JSON 布尔绕过口令校验 → superadmin） | 26/28 | 9.8 | enc2v3 | [REPORT-VULN-lph-login-typejuggling-auth-bypass.md](REPORT-VULN-lph-login-typejuggling-auth-bypass.md) | [poc/VULN-lph-login-typejuggling-auth-bypass.py](poc/VULN-lph-login-typejuggling-auth-bypass.py) | [evidence/VULN-lph-login-typejuggling-auth-bypass.pcap](evidence/VULN-lph-login-typejuggling-auth-bypass.pcap) |
| 6 | `VULN-monitor-api-auth-bypass-rce` | `monitor.php` 未认证 API 派发绕过（省略 `verify`/`login` 参数 → 任意 `Link\Api` 方法 → `System::set_ntpd` root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-monitor-api-auth-bypass-rce.md](REPORT-VULN-monitor-api-auth-bypass-rce.md) | [poc/VULN-monitor-api-auth-bypass-rce.py](poc/VULN-monitor-api-auth-bypass-rce.py) | [evidence/VULN-monitor-api-auth-bypass-rce.pcap](evidence/VULN-monitor-api-auth-bypass-rce.pcap) |
| 7 | `VULN-netmanager-rpc-cmd-injection` | NetManager JSON-RPC 未认证命令注入（`/RPC2 net.update` + `net.onNewEvent dhcpDone` → `system()` 拼接，root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-netmanager-rpc-cmd-injection.md](REPORT-VULN-netmanager-rpc-cmd-injection.md) | [poc/VULN-netmanager-rpc-cmd-injection.py](poc/VULN-netmanager-rpc-cmd-injection.py) | [evidence/VULN-netmanager-rpc-cmd-injection.pcap](evidence/VULN-netmanager-rpc-cmd-injection.pcap) |
| 8 | `VULN-relay-ctx-cmdinj-multi` | `relay.php` 多方法未认证命令注入（每个方法独立 sink：`systemNetTest` 等） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-relay-ctx-cmdinj-multi.md](REPORT-VULN-relay-ctx-cmdinj-multi.md) | [poc/VULN-relay-ctx-cmdinj-multi.py](poc/VULN-relay-ctx-cmdinj-multi.py) | [evidence/VULN-relay-ctx-cmdinj-multi.pcap](evidence/VULN-relay-ctx-cmdinj-multi.pcap) |
| 9 | `VULN-relay-devmode-nginxconf-rce` | 未认证启用开发者模式 + `mk_nginx_dev.sh` 路径穿越改写 nginx 配置 → root RCE | 20/28 | 9.8 | enc2v3 | [REPORT-VULN-relay-devmode-nginxconf-rce.md](REPORT-VULN-relay-devmode-nginxconf-rce.md) | [poc/VULN-relay-devmode-nginxconf-rce.py](poc/VULN-relay-devmode-nginxconf-rce.py) | [evidence/VULN-relay-devmode-nginxconf-rce.pcap](evidence/VULN-relay-devmode-nginxconf-rce.pcap) |
| 10 | `VULN-relay-rtmpconf-execpull-rce` | 未认证写 nginx rtmp 配置 → `exec_pull`（relay `conf/updateRtmpConf` + `root/setLphAuth` reload → root 命令执行） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-relay-rtmpconf-execpull-rce.md](REPORT-VULN-relay-rtmpconf-execpull-rce.md) | [poc/VULN-relay-rtmpconf-execpull-rce.py](poc/VULN-relay-rtmpconf-execpull-rce.py) | [evidence/VULN-relay-rtmpconf-execpull-rce.pcap](evidence/VULN-relay-rtmpconf-execpull-rce.pcap) |
| 11 | `VULN-relay-saveconfigfile-filewrite-rce` | `relay.php` 未认证任意文件写入（`Conf::saveConfigFile` → 写 PHP webshell → root RCE，`../` 可出 `/link/`） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-relay-saveconfigfile-filewrite-rce.md](REPORT-VULN-relay-saveconfigfile-filewrite-rce.md) | [poc/VULN-relay-saveconfigfile-filewrite-rce.py](poc/VULN-relay-saveconfigfile-filewrite-rce.py) | [evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap](evidence/VULN-relay-saveconfigfile-filewrite-rce.pcap) |
| 12 | `VULN-relay-systemcrontab-cmd-injection` | `relay.php` `System::setSystemCrontab` 未认证命令注入（crontab 参数拼入 sed/exec，root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-relay-systemcrontab-cmd-injection.md](REPORT-VULN-relay-systemcrontab-cmd-injection.md) | [poc/VULN-relay-systemcrontab-cmd-injection.py](poc/VULN-relay-systemcrontab-cmd-injection.py) | [evidence/VULN-relay-systemcrontab-cmd-injection.pcap](evidence/VULN-relay-systemcrontab-cmd-injection.pcap) |
| 13 | `VULN-relay-updaterecordfilesname-traversal-rce` | `relay.php` `Root::updateRecordFilesName` 目录重命名穿越（U 盘目录移到 webroot → PHP webshell，root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md](REPORT-VULN-relay-updaterecordfilesname-traversal-rce.md) | [poc/VULN-relay-updaterecordfilesname-traversal-rce.py](poc/VULN-relay-updaterecordfilesname-traversal-rce.py) | [evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap](evidence/VULN-relay-updaterecordfilesname-traversal-rce.pcap) |
| 14 | `VULN-update-unsigned-tar-runonce-rce` | 未验签升级包 `update.sh` 解包执行（relay 写 `/link/update/payload.tar` → `tar -xof` + `runOnce.sh`，root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-update-unsigned-tar-runonce-rce.md](REPORT-VULN-update-unsigned-tar-runonce-rce.md) | [poc/VULN-update-unsigned-tar-runonce-rce.py](poc/VULN-update-unsigned-tar-runonce-rce.py) | [evidence/VULN-update-unsigned-tar-runonce-rce.pcap](evidence/VULN-update-unsigned-tar-runonce-rce.pcap) |
| 15 | `VULN-uploadconf-tzselect-rce` | `uploadConf.php` 未认证 zip 上传 + `tzselect` 命令注入（root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-uploadconf-tzselect-rce.md](REPORT-VULN-uploadconf-tzselect-rce.md) | [poc/VULN-uploadconf-tzselect-rce.py](poc/VULN-uploadconf-tzselect-rce.py) | [evidence/VULN-uploadconf-tzselect-rce.pcap](evidence/VULN-uploadconf-tzselect-rce.pcap) |
| 16 | `VULN-uploadpatch-tar-symlink-rce` | `/link/upd/uploadPatch.php` 未认证 tar 符号链接穿越任意文件写（写 webroot 得 root RCE） | 6/28 | 9.8 | enc1 | [REPORT-VULN-uploadpatch-tar-symlink-rce.md](REPORT-VULN-uploadpatch-tar-symlink-rce.md) | [poc/VULN-uploadpatch-tar-symlink-rce.py](poc/VULN-uploadpatch-tar-symlink-rce.py) | [evidence/VULN-uploadpatch-tar-symlink-rce.pcap](evidence/VULN-uploadpatch-tar-symlink-rce.pcap) |
| 17 | `VULN-uploadres-traversal-rce` | `uploadRes.php` 未认证上传 `fileName` 路径穿越（写 webroot PHP → root RCE） | 28/28 | 9.8 | enc2v3 | [REPORT-VULN-uploadres-traversal-rce.md](REPORT-VULN-uploadres-traversal-rce.md) | [poc/VULN-uploadres-traversal-rce.py](poc/VULN-uploadres-traversal-rce.py) | [evidence/VULN-uploadres-traversal-rce.pcap](evidence/VULN-uploadres-traversal-rce.pcap) |
| 18 | `VULN-relay-developerconf-webroot-switch` | `relay.php` 未认证 `conf/updateDeveloperConf` 开启开发者模式并替换 nginx Web 根目录（管理界面/API 被替换为 LCD 项目前端，设备持久进入 developer 模式） | 4/28 | 8.2 | enc2v3 | [REPORT-VULN-relay-developerconf-webroot-switch.md](REPORT-VULN-relay-developerconf-webroot-switch.md) | [poc/VULN-relay-developerconf-webroot-switch.py](poc/VULN-relay-developerconf-webroot-switch.py) | [evidence/VULN-relay-developerconf-webroot-switch.pcap](evidence/VULN-relay-developerconf-webroot-switch.pcap) |
| 19 | `VULN-relay-renamestorage-oldname-traversal` | `/link/relay.php` → `Link\Ctx\Root::renameStorageFile` 未认证 `oldName` 路径穿越（任意文件移入 `/root/usb` → `/files/` 未认证读回，泄露设备 SSH 主机私钥） | 28/28 | 8.2 | enc2v3 | [REPORT-VULN-relay-renamestorage-oldname-traversal.md](REPORT-VULN-relay-renamestorage-oldname-traversal.md) | [poc/VULN-relay-renamestorage-oldname-traversal.py](poc/VULN-relay-renamestorage-oldname-traversal.py) | [evidence/VULN-relay-renamestorage-oldname-traversal.pcap](evidence/VULN-relay-renamestorage-oldname-traversal.pcap) |
| 20 | `VULN-flvlive-null-deref-dos` | nginx `flv_live` 未认证空指针解引用（HTTP/1.0 无 Host 头 → nginx worker SIGSEGV，80 端口 HTTP 服务崩溃 DoS） | 28/28 | 7.5 | enc2v3 | [REPORT-VULN-flvlive-null-deref-dos.md](REPORT-VULN-flvlive-null-deref-dos.md) | [poc/VULN-flvlive-null-deref-dos.py](poc/VULN-flvlive-null-deref-dos.py) | [evidence/VULN-flvlive-null-deref-dos.pcap](evidence/VULN-flvlive-null-deref-dos.pcap) |
| 21 | `VULN-flvlive-stream-leak-dos` | nginx `flv_live` 未认证远程内存泄漏（每条唯一 `stream=` 请求泄漏一个 `ngx_rtmp_live_stream_t`，只增不减，最终 OOM DoS） | 28/28 | 7.5 | enc2v3 | [REPORT-VULN-flvlive-stream-leak-dos.md](REPORT-VULN-flvlive-stream-leak-dos.md) | [poc/VULN-flvlive-stream-leak-dos.py](poc/VULN-flvlive-stream-leak-dos.py) | [evidence/VULN-flvlive-stream-leak-dos.pcap](evidence/VULN-flvlive-stream-leak-dos.pcap) |
| 22 | `VULN-jsonrpc-null-deref-dos` | JSON-RPC daemon 空指针解引用（`/RPC6` 未认证请求未知对象 → `/link/bin/Monitor` SIGSEGV，管理面 DoS） | 25/28 | 7.5 | enc2v3 | [REPORT-VULN-jsonrpc-null-deref-dos.md](REPORT-VULN-jsonrpc-null-deref-dos.md) | [poc/VULN-jsonrpc-null-deref-dos.py](poc/VULN-jsonrpc-null-deref-dos.py) | [evidence/VULN-jsonrpc-null-deref-dos.pcap](evidence/VULN-jsonrpc-null-deref-dos.pcap) |
| 23 | `VULN-jsonrpc-null-deref-netmanager-dos` | JSON-RPC daemon 空指针解引用（`/RPC2` 未认证请求未知对象 → `/link/bin/NetManager` SIGSEGV，管理面 DoS） | 23/28 | 7.5 | enc2v3 | [REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md](REPORT-VULN-jsonrpc-null-deref-netmanager-dos.md) | [poc/VULN-jsonrpc-null-deref-netmanager-dos.py](poc/VULN-jsonrpc-null-deref-netmanager-dos.py) | [evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap](evidence/VULN-jsonrpc-null-deref-netmanager-dos.pcap) |
| 24 | `VULN-nginx-config-alias-disclosure` | nginx 配置缺陷：`/config/`、`/.htaccess`、`/files/` 等 location 未鉴权（未认证读取口令哈希、设备完整配置、frp/rtmp 配置） | 28/28 | 7.5 | enc2v3 | [REPORT-VULN-nginx-config-alias-disclosure.md](REPORT-VULN-nginx-config-alias-disclosure.md) | [poc/VULN-nginx-config-alias-disclosure.py](poc/VULN-nginx-config-alias-disclosure.py) | [evidence/VULN-nginx-config-alias-disclosure.pcap](evidence/VULN-nginx-config-alias-disclosure.pcap) |
| 25 | `VULN-relay-upgrade-ssrf` | `/link/relay.php` 未认证 SSRF（`Upgrade::send_post` 任意 URL 服务端请求） | 1/28 | 5.3 | enc2v3 | [REPORT-VULN-relay-upgrade-ssrf.md](REPORT-VULN-relay-upgrade-ssrf.md) | [poc/VULN-relay-upgrade-ssrf.py](poc/VULN-relay-upgrade-ssrf.py) | [evidence/VULN-relay-upgrade-ssrf.pcap](evidence/VULN-relay-upgrade-ssrf.pcap) |

## 机型与交付目录（28）

| 机型 | 芯片 | 覆盖的 VULN ID 数 | 交付目录 |
|---|---|---|---|
| ahd01 | HI3516CV610 | 18 | `linkpi_ahd01_20260930/` |
| c3531dv200 | HI3531DV200 | 21 | `linkpi_c3531dv200_20260930/` |
| dec2 | SS626V100 | 22 | `linkpi_dec2_20260930/` |
| dp01 | SS524V100 | 22 | `linkpi_dp01_20260930/` |
| enc1 | HI3520DV400 | 22 | `linkpi_enc1_20260930/` |
| enc1pro | SS928V100 | 23 | `linkpi_enc1pro_20260930/` |
| enc1v2 | HI3520DV400 | 22 | `linkpi_enc1v2_20260930/` |
| enc1v3 | SS524V100 | 22 | `linkpi_enc1v3_20260930/` |
| enc2 | HI3531DV100 | 21 | `linkpi_enc2_20260930/` |
| enc2v2_hi3531dv200 | HI3531DV200 | 21 | `linkpi_enc2v2_hi3531dv200_20260930/` |
| enc2v2_ss528 | SS528V100 | 22 | `linkpi_enc2v2_ss528_20260930/` |
| enc2v3 | SS528V100 | 24 | `linkpi_enc2v3_20260930/` |
| enc4_hi3531dv200 | HI3531DV200 | 21 | `linkpi_enc4_hi3531dv200_20260930/` |
| enc4_ss528 | SS528V100 | 23 | `linkpi_enc4_ss528_20260930/` |
| enc4s | SS524V100 | 22 | `linkpi_enc4s_20260930/` |
| enc4sp | SS528V100 | 22 | `linkpi_enc4sp_20260930/` |
| enc5 | HI3531DV100 | 21 | `linkpi_enc5_20260930/` |
| enc5v2 | SS528V100 | 22 | `linkpi_enc5v2_20260930/` |
| enc8 | SS528V100 | 22 | `linkpi_enc8_20260930/` |
| enc9 | HI3531DV100 | 21 | `linkpi_enc9_20260930/` |
| encs1 | SS524V100 | 22 | `linkpi_encs1_20260930/` |
| encs1pro | SS928V100 | 23 | `linkpi_encs1pro_20260930/` |
| encsh | HI3521DV100 | 22 | `linkpi_encsh_20260930/` |
| encshv2 | SS524V100 | 22 | `linkpi_encshv2_20260930/` |
| mini | HI3516CV610 | 19 | `linkpi_mini_20260930/` |
| rec1 | SS524V100 | 22 | `linkpi_rec1_20260930/` |
| uvc2 | SS524V100 | 22 | `linkpi_uvc2_20260930/` |
| vga1 | SS524V100 | 22 | `linkpi_vga1_20260930/` |

> `enc1` 另有 2 条已公开 CVE 的复现（CVE-2026-155911、CVE-2026-155912），不在本目录；其余机型的条目数即覆盖的 VULN ID 数。

## 校验

- 每 ID 的 `evidence/<ID>.pcap` 的 sha256 与代表机型 manifest 中 `pcap_sha256` 一致，逐条列于 `evidence/SHA256SUMS`。
- 各 `REPORT-<ID>.md` 含 `## 关键步骤 HTTP 报文`（Burp 可直接粘贴，Host 占位 `192.168.1.20`）。

