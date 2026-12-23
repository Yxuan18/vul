# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：D-Link / DCS-1100 Rev.A（产品名 DCS-1100L；同一镜像也面向 DCS-1130L；
  ARM EABI5 / uClibc 0.9.28 userland）/ 1.08.8707
- 原厂固件文件名：`DCS-1100L_DCS-1130L_1.08_8707.bin`（8,026,503 字节）
- 固件 sha256：`b472a423b7aa20855fa0b5ebd2508e337fb933c67e43630f3aba196bf5fe1c57`
  —— 与公告给出的 1.08.8707 镜像 sha256 完全一致（zip 包 sha256
  `cacbd78ffdbd2d8cd87f1b9e25cd9fd5716800d5ee45d3e3a9a048ad839230e7` 也与公告一致）
- 获取来源与授权：D-Link legacy 文件服务器 `legacyfiles.us.dlink.com/DCS-1100/REVA/FIRMWARE/`
  在本机网络下无响应，因此取自 Softpedia 镜像页
  `https://drivers.softpedia.com/get/FIRMWARE/D-Link/D-Link-DCS-1100-RevA1-IP-Camera-Firmware-1-08-8707.shtml`
  → `DCS-1100_REVA_FIRMWARE_1.08.8707.ZIP`（7,133,484 字节）→ 解出
  `DCS-1100L_DCS-1130L_1.08_8707.bin`；解出镜像的 sha256 与公告一致（公开可下载的厂商固件，
  仅用于受控环境下的漏洞复现与研究）。
- 版本回退：无（`requested_version = 1.08.8707`，`fallback = false`）。

## 提取与 rootfs

- 解包工具与方式：固件是 D-Link/Alphanetworks 封装（shell 头：`VENDOR="Alphanetworks"`、
  `MODEL="DCS-1100L"`、`VERSION="1.0.0-8707"`、`MECH_SIGN="QPAT"`，`tail -n +104` 为 payload，
  起始于 `=== Firmware Boundary ===` 之后偏移 1831）。payload 内含内核（ARM 代码，gzip 段在
  payload 偏移 32320）与 **CramFS**：在 payload 偏移 1069664（0x105200）处，magic `0x28cd3d45`、
  flags `0x3`、`size=6082560`、signature `Compressed ROMFS`。用 `work/extract_cramfs.py`
  （按 Linux `fs/cramfs` 语义写的 cramfs 读取器）解出 61 个目录、509 个普通文件、576 个符号链接
  （无越出解包根的链接）。内核部分未使用。
- 原始 rootfs sha256：`37d08fb85f57474f25b595996ef6ef6f71e3e2ac348630b8f240470e59e453ae`
  （切出的原厂 cramfs 镜像，6,082,560 字节）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：

  - 加入 `/emu/busybox` 与 `/emu/{sh,mkdir,rm,touch,ls,date,sleep,cat,chmod,base64,head,wc,sed,awk,grep,tail,id,env,printf,tr,cut,uname,cp,mv,dirname,basename,md5sum,od,dd,true,false}`
    符号链接（x86_64 busybox:musl 1.38.0 静态，来自 `docker.1ms.run/library/busybox:musl`）。
    rootfs 内 509 个普通文件、576 个符号链接、61 个目录保持原厂内容，**未删除、未裁剪任何文件**
    （未对固件镜像做瘦身）。
  - 加入 `/emu/qemu-arm-static`（qemu-arm 7.2.0，Debian `1:7.2+dfsg-1~bpo11+2`，x86_64 静态，
    sha256 `9f07762a3cd0f8a199cb5471a92402a4765f8e2fcb7fe91a87ee75da9616a806`），用于运行原厂
    ARM uClibc 二进制 `/sbin/lighttpd` 以及 CGI 调用的原厂 ARM 工具（`urlDecode`、`formData`、
    `tdb`、`pibinfo` 等）。不注册宿主 binfmt，不使用 `--privileged` / `--cap-add` / `--device` /
    `--network host`。
  - 加入 `/emu/bin/`：x86_64 busybox applet 符号链接；entrypoint 启动时为 `/bin` `/sbin`
    `/usr/bin` `/usr/sbin` 下每个未被覆盖的原厂 ARM ELF 生成 x86 包装脚本 `/emu/bin/<name>`
    （`exec /emu/qemu-arm-static -0 <name> <path> "$@"`）；以及 `/emu/bin/cgiwrap`（x86 busybox sh
    脚本）。原因：本镜像没有 binfmt_misc，qemu-user 无法嵌套 execve ARM 二进制（宿主内核返回
    ENOEXEC）；原厂 lighttpd 直接 exec 原厂 `#!/bin/sh` CGI（`/bin/sh` 是 ARM uClibc busybox）会
    ENOEXEC，所以需要 cgiwrap。
  - **修改 `/etc/lighttpd/lighttpd.conf` 一行**：`cgi.assign` 由 `( ".cgi" => "" )` 改为
    `( ".cgi" => "/emu/bin/cgiwrap" )`。`cgiwrap` 以 x86 busybox ash 运行**未改动**的原厂 CGI
    脚本文本（`cd` 到脚本所在目录、保留 lighttpd 给出的 CGI 环境变量、PATH 前置 `/emu/bin`）；
    原厂脚本调用的 ARM 工具经 `/emu/bin` shim 由 `qemu-arm-static` 执行原厂二进制。rootfs 其余
    1000+ 文件（`/var/www` 全部页面与 CGI 脚本、`infMain.sh`、`cgiMain.sh`、`xmlFunctions.sh`、
    `/etc/db/dbinput.db`、`/etc/lighttpd/*` 等）**未修改**。
  - 新增 `/entrypoint.sh`（PID1 手写启动）：建立 `/tmp` `/var/run` `/var/log` `/var/lock` 等运行
    目录；按原厂 `/etc/rc.d/init.d/lighttpd.sh` 的 `setupAdmin()` 生成
    `/tmp/lighttpd-htdigest.user`（出厂账号 `admin`、空口令、model `DCS-1100L`：
    `admin:DCS-1100L` / `admin:nipca` / `admin:onvif` 的 md5 摘要）；按 `setupAuth()`/`start()`
    写出 `/tmp/lighttpd-inc.conf`（出厂默认：`server.document-root=/var/www`、`server.port=80`、
    `auth.require` 表：`/config/` `/cht/admin/` `/eng/admin/` `/cgi/admin/` 要求 basic
    `user=admin`，`/cgi/` `/audio/` `/dev/` `/cht/` `/m/` `/eng/` `/users/` `/upnp/` 要求
    `valid-user`，`LiveAuth_byte=1`）；随后 `cd /tmp`、`PREFIX=`、`LD_LIBRARY_PATH=/lib` 并
    `exec /sbin/lighttpd -f /etc/lighttpd/lighttpd.conf -m /lib -D`。不执行原厂 `rcS` 的其余守护
    进程。
  - 镜像 `FROM scratch`，仅加入 `/emu/*` 与 `/entrypoint.sh`；容器运行时 `/dev`、`/proc`、`/sys`
    与 `/etc/{hosts,hostname,resolv.conf}` 由 Docker 挂载并覆盖 rootfs 同名路径。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `arm (ARMv7 EABI5, uClibc 0.9.28)`
- 启动方式（entrypoint / PID1）：`CMD ["/entrypoint.sh"]`。entrypoint 写运行目录、htdigest 与
  lighttpd 动态配置，然后 `exec qemu-arm-static -0 lighttpd /sbin/lighttpd -f
  /etc/lighttpd/lighttpd.conf -m /lib -D`（PID1 即原厂 lighttpd，容器退出即服务停止）。
  容器内服务监听 80/tcp（`docker run -P` 随机映射到宿主；每次实例不同，用 `docker port` 现查）。
- 镜像 tag / digest：`dcs1100_full:1.08.8707`（实际镜像名带插件配置前缀）/
  `sha256:45762a0e3cf140b3d3fa397b9e6c733ce145fab4baf0362ad23fea9be42a3887`；
  交付 tar 的 `tar_sha256` / `tar_bytes` 见 `MANIFEST.json`。

## 已知偏差与无法仿真部分

（逐条对应 MANIFEST `emulation.limitations`）

- qemu-user 用户态仿真，**不是**整机仿真：无 guest 内核、无设备树、无内核模块（摄像头传感器 /
  视频编码 / 音频 / PTZ / 网络驱动均无）。
- 无 MTD/PIB 分区与被保护 NOR：原厂 `tdb` / `pibinfo` 依赖的数据库/NOR 设备不可用，因此 CGI 的
  `onDumpXml` 中版本/型号等 XML 字段为空，`tdb set/get` 也基本失败。
- 只启动原厂 Web 服务器 `/sbin/lighttpd`（qemu-user 运行）；原厂其它守护进程（recorderd、
  rtspd、rtpd、eventd、finderd、mydlink、ddns、upnp、motion、watchdog 等）均未启动；
  `/var/www/index.html` 等静态页与 `/cgi` `/config` `/users` CGI 可用。
- qemu-user 没有 binfmt_misc 时无法嵌套 execve ARM 二进制：原厂 CGI 脚本用 x86 busybox ash 执行
  （经 `cgiwrap`，见改动集），原厂 ARM 工具经 `/emu/bin` shim 由 qemu-arm-static 运行。原厂业务用到
  的 ARM busybox applet（如 `xmlEncode`）在 x86 busybox 里没有同名 applet 时会失败；CGI 脚本里
  绝对路径的 `/bin/date` 会失败（只让 `Last-Modified` 头为空，不影响漏洞路径）。
- `/tmp/lighttpd-inc.conf` 与 `/tmp/lighttpd-htdigest.user` 在 entrypoint 里按出厂默认值复刻
  （`LiveAuth_byte=1` 来自公告描述；实际 PIB 值在本镜像不可读）；设备上这两份文件由原厂
  `lighttpd.sh` 读 `tdb` 生成。
- `lighttpd.conf` 的 `cgi.assign` 一行被改为 `/emu/bin/cgiwrap`（见改动集）；这是本镜像对原厂
  `/etc/lighttpd/lighttpd.conf` 的唯一改动。
- Docker 运行时挂载 `/dev`（无 `/dev/norchar2` 等厂商设备节点）、`/proc`、`/sys` 与
  `/etc/{hosts,hostname,resolv.conf}`；容器内进程以 root 运行（与原厂 lighttpd 不设
  `server.username` 降权一致）。
- 无持久化卷：容器重启/重建后 `/tmp` 清空，htdigest / inc 配置由 entrypoint 重新生成；
  `/var/www` 上的 marker 文件留在容器可写层直到重建（原厂 `/var/www` 在 cramfs 上只读，注入命令
  写 `/tmp` 更贴近设备；PoC 写 `/var/www` 是为了让结果可经 HTTP 读回）。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：**未合成设备身份**。本镜像没有 PIB/NOR，也没有改任何设备
  配置；型号（`etdb`/`dbinput.db` 的 `Model=DCS-1100L`、`ModelW=DCS-1130L`）、OEM（D-Link）、
  版本（1.08.8707）均为固件自带值。
- 默认凭据：`admin` / 空口令（`etc/db/dbinput.db` 的 `_AdminUser=admin`、`AdminPasswd=""`；
  原厂 `lighttpd.sh` 的 `setupAdmin` 据此生成 htdigest）。HTTP Basic 认证（realm `DCS-1100L`
  用于 `/cgi/`，realm `nipca` 用于 `/config/`）。**仅限受控实验环境；严禁暴露到公网/不可信网络。**
- 重置与持久化：无卷、无持久化；`docker restart` / 删除容器后由 entrypoint 重新初始化。

## 验证方式与结果

- 固件验收命令：`bash "$KIT/scripts/firmware-verify.sh" <镜像名> --project . --wait 60 --update-manifest`
  （`$KIT` = 插件 kit 目录）
- checks 数量与内容（6 条）：
  1. `web-index`：GET `/index.html` → 200，响应含 `Checking Language`
  2. `cgi-logout-auth-required`：GET `/cgi/logout.cgi`（无凭据）→ 401
  3. `config-auth-required`：GET `/config/httpport.cgi`（无凭据）→ 401
  4. `cgi-logout-admin`：GET `/cgi/logout.cgi`，`Authorization: Basic YWRtaW46`（`admin:`）→ 200，
     响应含 `logout.xsl`
  5. `cgi-logout-admin-xml`：同上 → 200，响应含 `<root>`
  6. `tcp-80`：80/tcp 连通
- 重启验证：`firmware.restart = true`，`docker restart` 后 6 条 checks 全部复测通过
  （`restart_ok = true`）。
- 最近一次结果：`FIRMWARE_VERIFY: PASS checks=6 manifest=updated`（回写 `verification` 于镜像
  digest `sha256:45762a0e3cf140b3d3fa397b9e6c733ce145fab4baf0362ad23fea9be42a3887`）。
- 快速验证 URL/命令：

  ```bash
  docker run -dP --name dcs1100-cve "$IMG"
  PORT=$(docker port dcs1100-cve 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/cgi/logout.cgi"
  curl --noproxy '*' -sS -u admin: "http://127.0.0.1:$PORT/cgi/logout.cgi" | head -5
  ```

## 安全声明

- 该镜像运行的是厂商固件二进制（不可信代码），只通过随机发布的 HTTP 端口提供服务；默认口令
  为空（`admin:`），且该镜像包含已知命令注入漏洞（CVE-2026-156591 复现用途），**严禁暴露到公网
  或不可信网络**。
- 镜像内没有挂载宿主目录/凭据，没有 docker.sock，不需要任何特权能力。
