# 固件拟真镜像说明（TRENDnet TEW-751DR v1.03B03）

本文件与 `MANIFEST.json` 的 `images[role=firmware].firmware/emulation/checks` 字段一致。
镜像：`tew751dr_full:1.03b03`，`sha256:bc1ff6f4121d8a6aa16a98bdd4acd108431ed386a9217e55dc9b2fd3a4b966ba`；
tar：项目根 `<image_prefix>-tew751dr_full-103b03.tar`（实际文件名以配置的 image_prefix 为前缀；`tar_sha256` `2b7a128c5668385d4e07d0a9757e444d537385b3c7f2addd0837c9fe32f27451`，31,804,416 字节）。

## 固件来源与校验

- 厂商 / 产品 / 版本：TRENDnet / TEW-751DR v1（N300 Wireless Router；Alpha Networks `wrgnd24`
  代码基线，MediaTek MT7620 MIPS little-endian / uClibc 0.9.30 / BusyBox 1.14.1；产品已停产，
  厂商不再提供补丁） / **1.03B03**（最新且最终版本）
- 原厂固件文件名：`FW_TEW-751DR_v1(1.03B03).zip`（zip 内 `TEW751DR_FW103B03.bin`，6,525,072 字节）
- 固件 sha256：
  - zip：`a3a74d0cd4aa7e94cec636b8e9ddd6c2bdc517806165c935d602e6cc26e4b685`
  - `TEW751DR_FW103B03.bin`：`218de8c983d64cbc5e6f8fcffa4a224f63ed6d41388268638d4b6e3d00730580`
- 获取来源：`https://downloads.trendnet.com/TEW-751DR/Firmware/FW_TEW-751DR_v1(1.03B03).zip`
  （目录列表 `https://downloads.trendnet.com/TEW-751DR/Firmware/`；支持页
  `https://www.trendnet.com/support/support-detail.asp?prod=105_TEW-751DR`）。厂商公开下载，仅用于受控实验环境。
- 版本回退：无（`requested_version=1.03B03`，`fallback=false`）

## 提取与 rootfs

- 解包工具与方式：Python 3 `zipfile` → `TEW751DR_FW103B03.bin`；按 squashfs 超级块解析
  （magic `0x73717368` 位于文件偏移 1376400，`bytes_used=5144687`，compression id 2 = legacy LZMA，
  128 KiB 块，1878 inodes，mkfs_time 2015-10-31）切出 `rootfs.squashfs`；PySquashfsImage 0.9.0
  打补丁加入 squashfs-lzma 解压器（5 字节 LZMA 头 + raw LZMA1，lc=1 lp=2 pb=2 dict=8 MiB）后解包：
  109 目录 / 1530 常规文件 / 163 符号链接 / 75 设备节点；解包器拒绝路径穿越，29 个绝对符号链接按原样保留
- 原始 rootfs sha256：`ee5f7bafeda14063c880e7d3ad2b78f34eb337e8640f8450cfc0bbc1280d0438`（= `rootfs.squashfs`）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：
  1. **未删改任何原厂文件内容/未瘦身**（FROM scratch，原厂 squashfs 全量；109 目录 / 1530 常规文件 /
     163 符号链接 / 75 设备节点）。新增 `/emu/busybox`（x86_64 busybox:musl 1.38.0 静态，sha256
     `3d366d1a2e500f188f0fe72e5fa2020db800c3f1654c697e55026c565f642a42`）及 applet 链接 `/emu/*`、
     `/emu/bin/*`；新增 `/emu/qemu-mipsel-static`（qemu-user 7.2.22，Debian qemu-user-static
     7.2+dfsg-7+deb12u18+b3，x86_64 静态，sha256 `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`）。
  2. `/bin/sh`：原厂符号链接 `sh -> busybox` 换成 3 行 exec shim
     `#!/emu/sh` + `exec /emu/qemu-mipsel-static -0 sh /bin/busybox "$@"`（原因见下“已知偏差”）。
  3. `/htdocs/web/*.cgi`（14 个指向 `/htdocs/cgibin` 的符号链接）与 `/usr/sbin/phpcgi`
     （原为指向 `/htdocs/cgibin` 的符号链接）换成 2 行 exec shim
     `#!/emu/sh` + `exec /emu/qemu-mipsel-static -0 <name> /htdocs/cgibin "$@"`；
     原厂 `cgibin` 二进制及其按 `argv[0]` 的多调用分发不变（`gena.cgi` / `phpcgi` /
     `hedwig.cgi` / `pigwidgeon.cgi` / `authentication.cgi` / …）。
  4. 新增 `/emu/files/{gena.cgi,soap.cgi}`：2 行 exec shim，`exec /emu/qemu-mipsel-static -0 <name> /htdocs/cgibin`；
     启动时复制到 `/var/htdocs/upnp/LAN-1/`（替代原厂 `httpsvcs.php upnpsetup()` 创建的
     `/htdocs/cgibin` 符号链接）。
  5. 新增 `/emu/files/httpd_upnp.conf`：等价于原厂 `/etc/services/HTTP/httpcfg.php` 为 `UPNP.LAN-1` 生成的
     mathopd 配置（静态段逐字照抄 httpcfg.php；Server 段 = `upnp_server()` 模板：`Port 49152`、
     `ServerId "LAN-1"`、`ServerName "Linux, UPnP/1.0, TEW-751DR Ver 1.03"`（= `cat /etc/config/buildver`）、
     `Location /var/htdocs/upnp/LAN-1`）；**省略**了 `Interface <ifname>` 与 `Address <ipaddr>` 两行，
     使 mathopd 在容器内绑定 `0.0.0.0:49152`。
  6. 新增 `/emu/files/httpd_http.conf`：等价于原厂 `httpcfg.php` `http_server()` 为 `HTTP.LAN-1`（80 端
     Web 管理）生成的 mathopd 配置：静态 Control 段逐字照抄；Server 段 =
     `ServerName "Linux, HTTP/1.1, TEW-751DR Ver 1.03"`、`ServerId "LAN-1"`、`Family inet`、
     `Port 80`、`Virtual { AnyHost Priority 1 Control { Alias / Location /htdocs/web
     IndexNames { index.php } External { /usr/sbin/phpcgi { txt } } } }`；同样省略
     `Interface`/`Address` 以绑定 `0.0.0.0:80`；并省略不相关的 `/parentalcontrols`、`/HNAP1`、
     `/goform`、`/mydlink`、`/common`、`/smart404` Control（真机由 runtime DB 驱动）。
  7. 新增 `/emu/files/InternetGatewayDevice.xml`：最小静态设备描述（TEW-751DR / TRENDnet / serial 1.03），
     替代真机由 `xmldbc -P /htdocs/upnpdevdesc/InternetGatewayDevice.php` 生成的描述文件；仅作存活检查页。
  8. 新增 `/entrypoint.sh`（PID1）：S10init.sh/S19init.sh 等价的空 `/var` 树（含 `/var/session`）+
     `httpsvcs.php upnpsetup()` 运行时目录 + S20init.sh 等价的原厂 `xmldb -n wrgnd24_trendnet_tew751dr`
     守护进程（省略 `-t` tlogs）+ **部分** `/etc/scripts/dbload.sh` 等价步骤
     （`xmldbc -L /etc/defnodes/defaultvalue.xml` 载入出厂默认配置；
     `xmldbc -P /etc/defnodes/S90sessions.php` 生成 `/var/passwd` 与 `/var/session/sesscfg`）+
     原厂 `/sbin/httpd -f /var/httpd_upnp.conf`（UPNP.LAN-1，49152）+ 原厂
     `/sbin/httpd -f /var/httpd_http.conf`（HTTP.LAN-1，80）。**未启动** `servd`/`event` 服务管理、
     其余 `dbload` defnode（S20device.xml、S30device.php 等）、SSDP、DHCP、无线、防火墙、内核模块。
     Dockerfile `EXPOSE 49152 80`。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`（原厂完整 rootfs + qemu-user 用户态；**不是**整机/内核级仿真）
- emulation.mode / arch：`qemu-user` / `mipsel`（MIPS32 little-endian o32，uClibc 0.9.30.1）
- 启动方式（entrypoint / PID1）：`/entrypoint.sh`（x86 busybox ash，经 `#!/emu/sh`）：
  1. `rm -rf /var/*` 并重建 `/var/{etc,etc/ppp,dnrd,etc/iproute2,log,run,sealpac,tmp,htdocs/upnp,htdocs/web,servd,session}`
     （对应原厂 S10init.sh 把 `/var` 挂成 ramfs、S19init.sh 建目录；每次启动/重启都回到初始态）
  2. 生成 `/var/htdocs/upnp/LAN-1/{gena.cgi,soap.cgi,InternetGatewayDevice.xml}` 与
     `/var/httpd_upnp.conf`、`/var/httpd_http.conf`
  3. 启动原厂 `xmldb` 守护进程并等 `/var/run/xmldb_sock` 就绪
  4. 载入出厂默认配置（`xmldbc -L /etc/defnodes/defaultvalue.xml`）、运行 `S90sessions.php`
     defnode（写 `/var/passwd`、`/var/session/sesscfg`）
  5. 启动原厂 `mathopd /sbin/httpd -f /var/httpd_upnp.conf`（UPNP.LAN-1，`0.0.0.0:49152`）与
     `/sbin/httpd -f /var/httpd_http.conf`（HTTP.LAN-1，`0.0.0.0:80`）
  6. `trap 'exit 0' TERM INT` + `sleep` 等待，保持 PID1 存活；Docker `stop`/`restart` 可正常收尾
- 不需要 binfmt_misc，不使用任何额外容器权限（无特权、无 host 网络、无 host 挂载）。

## 已知偏差与无法仿真部分

（与 `MANIFEST.emulation.limitations` 一一对应）

1. qemu-user 用户态仿真，不是整机仿真：无 guest 内核、无 MT7620 设备树、无内核模块
   （`lib/modules/*.ko`，含 `rt2860v2_ap.ko`/`rt5592ap.ko` 无法加载）、无 SoC 的 `/proc`/`/sys` 设备。
2. 无 MTD/闪存分区（`/dev/mtd*`、factory 数据）：原厂 `devconf`/`sealpac` 配置库与 `/runtime` 节点
   （modelname、genuuid、`/inf` LAN-1、uptime）**未加载**；`dbload` 只跑了上述两步（`xmldbc -L`
   `defaultvalue.xml` 与 `S90sessions.php`），其余 defnode 与 `servd`/`event` 未跑——但 `/device/account`
   已存在（`admin`、group 0、password 为空，因为 `devdata get -e uipasswd` 无 MTD devdata 分区可取）。
   观察到的副作用：`GENA_notify_init()` 打印 `can't find inf_path by $inf_uid=LAN-1!` 且不写
   `/var/run/<service>_<pid>.sh`；订阅响应 `SID: uuid:` 的 uuid 为空；`/runtime/services/upnp` 订阅节点不持久化。
   **Web 会话链路偏差**：`/authentication.cgi` 登录返回 `{"status":"ok",...,"id":"admin"}`，但未观察到它读取
   `/var/passwd` 比对口令（任意口令均返回 ok），且 232 字节会话槽记录（group=0、uid 正确）被写到
   非预期路径（当前目录 `/htdocs/web/` 下以未初始化栈内容命名的 3 字节文件，如 `\x90\xb7C`）而不是
   `/var/session/<slot>`；因此 `sess_validate()` 保护的处理器（如 `/pigwidgeon.cgi`）返回
   `no power`，需要登录会话的利用链在本次仿真中无法验证（详见 `docs/CVE-2026-156588-nvd-candidates.md`）。
3. 无无线射频、无 switch/WAN/LAN 端口、无硬件 ioctl/看门狗/LED；UPnP SSDP 多播（1900/udp）与 mDNS 未启动。
4. 已启动的服务只有原厂 UPnP HTTP 服务（mathopd `UPNP.LAN-1`，49152/tcp）与原厂 Web 管理 HTTP 服务
   （mathopd `HTTP.LAN-1`，80/tcp，经原厂 `/usr/sbin/phpcgi` → `/htdocs/cgibin` `phpcgi_main`）；
   其它服务（`servd`/`event`、SSDP、DHCP、无线、防火墙，以及 80 端 `/goform`、`/mydlink`、`/HNAP1` 等
   额外 Control）未启动；`HTTP.LAN-1` 的 mathopd 配置省略了 `Interface`/`Address` 与这些额外 Control。
5. qemu-user 无 binfmt_misc 时不能 `execve` 嵌套 MIPS ELF（本流程不允许注册宿主 binfmt，也不加容器特权）。
   因此 `/bin/sh`、`/htdocs/web/*.cgi` 与 `/usr/sbin/phpcgi`、运行时 `gena.cgi`/`soap.cgi` 是 x86 exec shim，
   包装的是**未修改的原厂 MIPS 二进制**；vendor shell 内的外部命令经 `PATH=/emu/bin:...` 解析为 x86
   busybox applet（`echo`/`touch`/`cat` 等），而 shell 解析器（原厂 BusyBox 1.14.1 ash）、`cgibin`、
   `xmldb`、`httpd` 均为原厂二进制。
6. 无持久化卷：每次容器启动/重启 `/var` 由 entrypoint 重建为空（对应原厂 ramfs `/var`）；只有 `/emu` 与只读 rootfs 持久。
7. 容器内所有原厂二进制以 root 运行（默认非特权容器）。UPnP（49152）与 Web 管理（80）服务均**无有效认证**
   （UPnP 无认证；Web 管理存在 CVE-2018-7034 认证绕过）：`docker run -P` 会发布到宿主所有接口，
   **弱口令/无口令，严禁暴露公网或不可信网络**。

## 设备身份与默认凭据

- 身份规则：无 NVRAM/MTD，因此不生成设备唯一身份；`ServerName` 固定为 `Linux, UPnP/1.0, TEW-751DR Ver 1.03`
  / `Linux, HTTP/1.1, TEW-751DR Ver 1.03`（来自 `cat /etc/config/buildver` + buildver），`ServerId=LAN-1`；
  设备描述里的 UDN 为固定合成值 `uuid:00000000-0000-0000-0000-000000000000`（非真实设备 UUID）；
  不复制任何真实设备证书/密钥/序列号。
- 默认凭据：出厂默认配置 `admin` 账号（group 0），口令为空字符串（真机取出厂 devdata 的 `uipasswd`，
  本镜像无 MTD devdata）。UPnP GENA 端点未鉴权。不要在不可信网络运行。
- 重置与持久化：删除容器即完全重置（每次启动重建 `/var`）；无卷。

## 验证方式与结果

- 固件验收命令：`bash "$KIT/scripts/firmware-verify.sh" tew751dr_full:1.03b03 --project . --wait 60 --update-manifest`
- checks 数量与内容（5 条，容器端口 49152/tcp 与 80/tcp）：
  1. `upnp-devdesc`：`GET /InternetGatewayDevice.xml`（49152）→ 200，body 含 `TEW-751DR`
  2. `upnp-gena-subscribe`：`SUBSCRIBE /gena.cgi?service=OSInfo1`（49152，`NT: upnp:event`、
     `CALLBACK: <http://127.0.0.1:9/x>`、`TIMEOUT: Second-600`）→ 200
  3. `tcp-49152`：TCP 连通
  4. `web-getcfg-denied`：`POST /getcfg.php`（80，body `SERVICES=DEVICE.ACCOUNT`）→ 200，body 含
     `Not authorized`（未认证默认被拒，证明 phpcgi + 默认配置已加载）
  5. `tcp-80`：TCP 连通
- 重启验证：`firmware.restart=true`，`docker restart` 后 5 条 checks 复测通过（`verification.restart_ok=true`）
- 实测结果：**`FIRMWARE_VERIFY: PASS checks=5 manifest=updated`**（`verification.image_digest` 与镜像
  digest 一致；`verification.verified_at` 见 MANIFEST）
- 快速验证命令：

```bash
bash "$KIT/scripts/run-app.sh" tew751dr_full:1.03b03 tew751dr_check
P=$(docker port tew751dr_check 49152/tcp | head -1 | sed 's/.*://')
W=$(docker port tew751dr_check 80/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' -sS "http://127.0.0.1:$P/InternetGatewayDevice.xml" | head -3
curl --noproxy '*' -sS -i -X SUBSCRIBE "http://127.0.0.1:$P/gena.cgi?service=OSInfo1" \
     -H 'NT: upnp:event' -H 'CALLBACK: <http://127.0.0.1:9/x>' -H 'TIMEOUT: Second-600'
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' -X POST "http://127.0.0.1:$W/getcfg.php" \
     -H 'Content-Type: application/x-www-form-urlencoded' --data 'SERVICES=DEVICE.ACCOUNT'
docker rm -f tew751dr_check
```

- 复用/构建材料：`work/`（qemu 二进制 sha256 见上、解包脚本、strace 输出、抓包对照日志、旧镜像备份
  `backup-preweb.tar` 等）与 `docker/`（Dockerfile、entrypoint.sh、emu-files）在交付清理时归档到兄弟目录
  `trendnet_tew-751dr_1.03b03_build/`。
