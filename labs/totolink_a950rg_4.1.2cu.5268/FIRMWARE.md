# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中 `firmware` /
`emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：TOTOLINK / A950RG（Realtek RTL8197F + RTL819xD SDK v3.4.11，MIPS32
  little-endian，8 MiB flash）/ V4.1.2cu.5268_B20221104
- 原厂固件文件名：`TOTOLINK_A950RG_V4.1.2cu.5268_B20221104.web`
- 固件 sha256：`fcf25f006f30575abb7356f0dd4325c4c952bd77f76b98166fbeb0de6c3d2c4f`
  （4,979,334 字节；与公开分析报告给出的 sha256 一致）
- 获取来源与授权：TOTOLINK 台湾下载页 `https://www.totolink.tw/support_view/A950RG`
  → 固件 V4.1.2cu.5268_B20221104（页面上的 Google Drive 链接，file id
  `1VBedDH3Rtucb2kyU4CvKHFWGXDz1Lsj1`）。下载到的是 zip 包
  （sha256 `33795e68c91f774f43904e0185878cd58d0fd16f801831738e0368e4c4f2477a`，4,943,251 字节），
  内含上面那个 `.web` 文件（这是 `.web` 升级包本身）。公开可下载的厂商固件，仅用于受控环境下的漏洞
  复现与研究。
- 版本回退：无（`requested_version = 4.1.2cu.5268_B20221104`，`fallback = false`，拿到的就是请求版本）。

## 提取与 rootfs

- 解包工具与方式：`.web` 升级文件前 2156602 字节是配置/内核区（头部 `COMPDS` / `RTL8197Fl3`），
  偏移 2156602 处是 squashfs 4.0 根文件系统（magic `hsqs`，2,822,732 字节，已原样切出为构建目录的
  `root.squashfs`）；用 `work/extract_rootfs.py` + PySquashfsImage 0.9.0 解出 47 个目录、393 个普通
  文件、117 个符号链接（无越界链接；squashfs 里的设备节点在 /dev 下未创建，容器 /dev 由 Docker 挂载）。
  全部文件都保留，**未删除、未裁剪**（未做瘦身）。
- 原始 rootfs sha256：`3793d34464914012958fcb65e9be15f96775dfbeb6d004e1c56dafede8f3f083`
  （= 切出的 `root.squashfs` 的 sha256）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：

  - 加入 `/emu/` 辅助目录（非 rootfs 原物）：
    - `/emu/busybox` 与 applet 符号链接（sh/mkdir/rm/cp/ls/cat/awk/sed/grep/md5sum/date/sleep/...）：
      x86_64 busybox:musl 1.38.0 静态，sha256
      `3d366d1a2e500f188f0fe72e5fa2020db800c3f1654c697e55026c565f642a42`，供 entrypoint 与
      `/bin/sh`、包装脚本使用；
    - `/emu/qemu-mipsel-static`：qemu-user 7.2.22（Debian `qemu-user-static`
      7.2+dfsg-7+deb12u18+b3，x86_64 静态，sha256
      `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`），用于运行原厂 MIPS
      二进制；**不在宿主注册 binfmt**，不申请 `--privileged` / `--cap-add` / `--device` / `--network host`；
    - `/emu/mtdblock0.bin`：合成 8 MiB flash 镜像（sha256
      `9cfb1cfd53f8c5c56ec852daf57255784a9e9dbcada33575b399b6a48ed31e9f`），每块内容都是厂商工具
      自己生成的：0x20000 硬件设置块由 `flash carystudio` 写出（`H601` 头）；0x24000 默认设置块
      就是本固件 rootfs 自带的 `etc/nohw.dat`（`COMPDS` 块，与 `.web` 开头 49152 字节相同）；
      0x2a000 当前设置块由 `flash reset` 写出（`COMPCS` 头）；
    - `/emu/cloudupdate_check`：shell 包装（`exec /emu/qemu-mipsel-static /bin/cloudupdate_check "$@"`）。
  - 新增 `/entrypoint.sh`（PID1）：清空并按 rcS 重建 `/var` 目录树（会话/日志/运行目录，`shadow`/`passwd`
    从 `etc/*.sample` 拷贝——原厂 `etc/shadow`、`etc/passwd`、`etc/hosts` 都是指向 `/var` 的符号链接），
    把 `/emu/mtdblock0.bin` 拷成 `/dev/mtdblock0`，把 Docker 默认网关写进 `/etc/hosts` 作为
    `update.carystudio.com`，然后在 `/emu/qemu-mipsel-static` 下依次启动厂商二进制
    `/bin/cs_broker -c /etc/mosquitto.conf`（MQTT broker，1883）、
    `/bin/cste_sub -h 127.0.0.1 -t totolink/router/#`（CGI 处理器的业务订阅者），最后
    `exec /emu/qemu-mipsel-static /bin/lighttpd -D -f /lighttp/lighttpd.conf -m /lighttp/lib/`。
    不执行 rcS 的 `init.sh`/`sysconf`/`initcste`/cron/`csteDriverConnMachine` 等其余启动项。
  - `/lighttp/lighttpd.conf`：**`cgi.assign` 两处改为 `/emu/qemu-mipsel-static`**（原为直接执行
    CGI）；原因：qemu-user 7.2 在没有宿主 binfmt_misc 时不能嵌套 execve 目标架构二进制，原配置下
    厂商 CGI 会以 SIGABRT 退出。CGI 二进制本身未改。
  - `/bin/sh`：符号链接由 `busybox`（原厂 MIPS）改为 `/emu/busybox`（x86_64），原因同上——厂商
    MIPS 进程里的 `system()`/`popen()` 与厂商 shell 脚本需要可执行的目标，原厂 MIPS busybox 仍
    原样留在 `/bin/busybox`。
  - `/bin/tcpcheck`：原厂二进制改名保留为 `/bin/tcpcheck.real`，`/bin/tcpcheck` 换成包装脚本：
    对 updater 的两个公网连通性探测地址（`114.114.114.114:53`、`www.qq.com:80`）直接回
    `"<addr> is alive"`（容器离线，实际不可达），其它地址 `exec /emu/qemu-mipsel-static
    /bin/tcpcheck.real "$@"`。
  - 合成 `/dev/mtdblock0`（见上）；没有真实 MTD 分区/factory 数据。
  - 镜像 `FROM scratch`，运行时 `/dev`、`/proc`、`/sys`、`/etc/hosts` 由 Docker 挂载；
    `/dev/mtdblock0` 每次启动从 `/emu/mtdblock0.bin` 重建。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mips`（MIPS32 little-endian，uClibc 0.9.33 动态链接）
- 启动方式（entrypoint / PID1）：`CMD ["/entrypoint.sh"]`，entrypoint 是 x86_64 busybox sh，
  负责环境准备后 `exec` qemu-user 运行原厂 lighttpd（`-D` 前台），容器退出即服务停止。
  容器内 80/tcp 由原厂 lighttpd 提供；`docker run -P` 每次随机分配宿主端口。
- 镜像 tag / digest：`a950rg_full:4.1.2cu.5268` /
  `sha256:66a0d225db4c909b22d0e8ee300887c2c6808d99829cbe36724630f231f168e7`；
  交付 tar `a950rg_full-412cu5268.tar`（文件名前缀按插件镜像前缀约定） 的 `tar_sha256` / `tar_bytes` 见 `MANIFEST.json`。

## 已知偏差与无法仿真部分

（逐条对应 MANIFEST `emulation.limitations`）

- qemu-user 用户态仿真，**不是**整机仿真：无 guest 内核、无内核模块/设备树，RTL8197F 平台/switch/无线
  驱动无法加载。
- 无真实 MTD/flash 分区、无 `/proc/mtd`：`/dev/mtdblock0` 是合成 8 MiB 文件（hw/default/current
  setting 三块）；没有出厂 MAC/校准数据/factory 分区（hw 默认值是厂商 `flash carystudio` 里的默认值，
  MAC 为 `00:E0:4C:81:96:C1` 系列）。
- qemu-user 7.2 不能嵌套 execve 目标架构二进制（依赖宿主 binfmt_misc）：`/bin/sh` 为 x86_64 busybox，
  `/bin/tcpcheck`、`/emu/cloudupdate_check` 为包装脚本（再以 `/emu/qemu-mipsel-static` 拉起原厂 MIPS
  二进制），`lighttpd.conf` 的 `cgi.assign` 指向 `/emu/qemu-mipsel-static`。漏洞相关的厂商二进制
  （`/bin/cloudupdate_check`、`/lib/cste_modules/*.so`、`/web_cste/cgi-bin/cstecgi.cgi` 等）未改动；
  厂商进程 `system()` 启动的 shell 实际由 x86_64 busybox sh 承担（真机是 MIPS busybox sh）。
- 只启动 CGI 分发链需要的 Web 栈（lighttpd + cstecgi.cgi + cs_broker + cste_sub）；rcS 里的
  `init.sh`/`sysconf` 网络初始化、`initcste`、cron、`csteDriverConnMachine`、dnsmasq、udhcpd、
  telnetd、watchdog、防火墙规则等均未启动；非特权容器里 `/proc/sys` 写入、接口/网桥配置也会失败。
- 无无线接口、无硬件 ioctl/看门狗/LED：涉及接口/射频的 handler 会失败或返回默认值；本次复现只用
  `loginAuth` / `getLanguageCfg` / `CloudSrvVersionCheck` 三个 handler 与 `/bin/cloudupdate_check`。
- 容器离线：updater 的公网连通性探测（`tcpcheck 114.114.114.114:53`、`www.qq.com:80`）由
  `/bin/tcpcheck` 包装脚本本地判为可达；`update.carystudio.com` 经 `/etc/hosts` 指向 Docker 网关
  （PoC 的 mock 监听其上 80 端口）——不接触真实更新服务器或外网。
- `/var` 在容器里不是 tmpfs：entrypoint 每次启动清空 `/var` 以复现 rcS 的 ramfs 语义；容器重启/重建
  即回到初始状态（无持久化卷）。
- 固件包可能有云端回连行为；本环境无外网，未观察到（也不允许）。
- `/etc/passwd`、`/etc/shadow` 是 `/var` 下符号链接，`/var/passwd`、`/var/shadow` 来自
  `etc/passwd.sample` / `etc/shadow.sample`（root 为锁定的 hash）；Web 默认凭据是 MIB 里的
  `admin` / `admin`。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：**未额外合成身份**。MAC 来自厂商 `flash carystudio` 的 hw 默认值
  （`00:e0:4c:81:96:c1`…`c9`，属于 Realtek 默认 OUI 段），hostname/产品名/版本来自 rootfs 自带
  `etc/product.ini`（`A950RG` / `V4.1.2cu.5268`）；当前设置块由厂商 `flash reset` 从默认设置块生成。
- 默认凭据：Web 管理 `admin` / `admin`（MIB `USER_NAME` / `USER_PASSWORD` 默认值；**仅限受控实验环境**）。
- 重置与持久化：无卷、无持久化；删除/重建容器即重置，`docker restart` 会重跑 entrypoint（清 `/var`、
  重建 `/dev/mtdblock0`）。

## 验证方式与结果

- 固件验收命令：`bash "$KIT/scripts/firmware-verify.sh" a950rg_full:4.1.2cu.5268 --project . --wait 60 --update-manifest`
  （`$KIT` = 插件 kit 目录）
- checks 数量与内容（5 条）：
  1. `web-index`：GET `/index.htm` → 200，含 `/login.asp`
  2. `cgi-language`：POST `/cgi-bin/cstecgi.cgi` `{"topicurl":"setting/getLanguageCfg"}` → 200，含 `A950RG`
  3. `cgi-auth-required`：POST `{"topicurl":"setting/CloudSrvVersionCheck"}`（无 token）→ 200，含 `token invalid`
  4. `cgi-default-login`：POST `{"topicurl":"setting/loginAuth","username":"admin","password":"admin","flag":"0"}` → 200，含 `login_flag`
  5. `tcp-80`：80/tcp 连通
- 重启验证：`firmware.restart = true`，`docker restart` 后 5 条 checks 全部复测通过（`restart_ok = true`）。
- 最近一次结果：`FIRMWARE_VERIFY: PASS checks=5 manifest=updated`（回写 `verification`，镜像 digest
  `sha256:66a0d225db4c909b22d0e8ee300887c2c6808d99829cbe36724630f231f168e7`）。
- 快速验证 URL/命令：

  ```bash
  docker run -dP --name a950rg-fw a950rg_full:4.1.2cu.5268
  sleep 6
  PORT=$(docker port a950rg-fw 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' -sS -o /dev/null -w 'GET /index.htm -> %{http_code}\n' "http://127.0.0.1:$PORT/index.htm"
  curl --noproxy '*' -sS -X POST "http://127.0.0.1:$PORT/cgi-bin/cstecgi.cgi" \
       -H 'Content-Type: application/json' --data '{"topicurl":"setting/getLanguageCfg"}'
  curl --noproxy '*' -sS -X POST "http://127.0.0.1:$PORT/cgi-bin/cstecgi.cgi" \
       -H 'Content-Type: application/json' \
       --data '{"topicurl":"setting/loginAuth","username":"admin","password":"admin","flag":"0"}'
  ```

## 安全声明

- 该镜像运行的是厂商固件二进制（不可信代码），只通过随机发布的 HTTP 端口提供服务；不要在公网或不可信
  网络上暴露。默认口令弱（`admin`/`admin`），且本镜像用于复现的 CVE-2026-156347 依赖「更新响应可被
  伪造」的前提（镜像里 `update.carystudio.com` 被指向 Docker 网关，仅为离线验证）。
- 镜像内没有挂载宿主目录/凭据、没有 docker.sock，不需要任何特权能力，也没有在宿主注册 binfmt。
