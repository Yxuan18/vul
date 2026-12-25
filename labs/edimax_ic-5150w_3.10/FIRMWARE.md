# 固件拟真镜像说明 — Edimax IC-5150W 3.10

> 本文件与 `MANIFEST.json` 的 `images[0].firmware` / `emulation` / `checks` / `verification` 字段一致。
> 镜像：`edimax_ic5150w_full:3.10`（`role=firmware`，digest `sha256:871f2b17bcd428f5a6da2c82d8205403e7a8554de1e885ca275344957989735e`）。
> 顶层 tar：`edimax_ic5150w_3.10.tar`（39805952 字节，sha256 `c59a1d4ec4b037aea27e491359835d13a97ff70ecb13c663fca96d19b3e0ab4f`）。

## 固件来源与校验

- 厂商 / 产品 / 版本：Edimax / IC-5150W（IC 系列 IP 摄像头，Ralink/MediaTek MIPS32 little-endian，uClibc 0.9.28，lighttpd 1.4.28-devel-2621，CGI 二进制 `/www/ipcam_cgi`）/ 3.10
- 原厂固件文件名：`IC-5150W_3.10.bin`（下载压缩包 `IC-5150W_3.10.zip`）
- 固件 sha256：`48c9254dc47537b96b103d558cb7ea09ecb8116b8c3d9853a445f02bda2ed977`
  （zip sha256 `aa3618d293eded8fc4da55b5331eb40fa94d83fe9032a7c8ab1912365a610a03`）
- 获取来源与授权：Edimax 官方下载
  `https://download.edimax.com/mw/cufiles/files/download/Firmware/IC-5150W_3.10.zip`
  （入口为 Edimax 支持站下载列表 `https://www.edimax.com/edimax/download/ajax_download/get_download_list/2/global/download/ic-5150w//`
  中的 Firmware 条目；2026-12-23 下载，公开厂商固件，仅用于受控实验环境中的安全复现验证）
- 版本回退：无（`requested_version=3.10`，与原厂固件版本一致，`fallback=false`）

## 提取与 rootfs

- 解包工具与方式：python3 全手工解析，无 binwalk/unsquashfs 依赖
  1. `.bin` 偏移 `0x80` 为 uImage 头（MIPS，LZMA 压缩）→ `lzma FORMAT_ALONE` 解出 11.5 MB 内核；
  2. 内核镜像内 `0x3af000` 处为 XZ 流 → 解出 25.8 MB cpio-newc initramfs（1072 个条目、174 个符号链接）；
  3. 按路径规范化（去掉前导 `/`，拒绝 `..` 逃逸，检查符号链接目标不越界）解包得到 rootfs。
- 原始 rootfs sha256：`a094cb81459439960055103ecbd55a41531c2790855e2a5fa6fc28d998413b05`
- 对 rootfs 的改动集（与 `firmware.modifications` 逐条对应）：
  1. 原厂 rootfs 全量提取，**未删改 / 未裁包瘦身**；cpio 中的字符/块设备节点因非 root 未 mknod，容器 `/dev` 由 Docker 提供。
  2. 新增 `/emu/qemu-mipsel-static`（qemu-user 7.2.22，Debian `qemu-user-static` 的 `qemu-mipsel-static`，x86_64 静态，sha256 `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`）；**不注册宿主 binfmt，不使用 `--privileged`/`--cap-add`/`--device`/`--network host`**。
  3. 新增 `/emu/busybox`（x86_64 静态 busybox:musl 1.38.0，sha256 `3d366d1a2e500f188f0fe72e5fa2020db800c3f1654c697e55026c565f642a42`）及 `/emu` 下 applet 符号链接；`PATH` 以 `/emu` 开头。
  4. 原厂 `/bin/busybox` 移至 `/bin/busybox.real`；`/bin/sh` 改为 2 行 shim（`#!/emu/busybox sh` + `exec /emu/qemu-mipsel-static /bin/busybox.real sh "$@"`）。原因：qemu-user 未注册 binfmt 时无法 execve 另一个 MIPS ELF（实测 ENOEXEC），而 `ipcam_cgi` 的 `system()` 需要 `/bin/sh`（漏洞触发链的关键环节）。
  5. 原厂 `/www/ipcam_cgi` 移至 `/www/ipcam_cgi.real`，新增同款 qemu shim（lighttpd mod_cgi 需 execve `/www/camera-cgi/private/factory.cgi`，其为指向 `/www/ipcam_cgi` 的符号链接）。
  6. 原厂 `/bin/lighttpd` 移至 `/bin/lighttpd.real`，新增同款 qemu shim。
  7. 新增 `/emu/ipcam-sock-responder`（自编译 x86_64 静态 C 程序，sha256 `fda5757d871143ef688a853ce2cd5816d96a76f5a251655ce6955309b703d70a`）：监听 `/tmp/ipcamSocket`，读 304 字节 CGI 命令请求后回 304 个零字节并关闭。原因：原厂 `/bin/ipcam` 守护进程依赖 `/dev/mtdblock0-4` flash 内容与摄像头硬件，无硬件时无法初始化（实测零填充 flash 下只执行两条 gpio 命令即进入 sleep 循环，不创建 `/tmp/ipcamSocket`）；而 `ipcam_cgi` 启动时向该 socket 发 304 字节请求，端点不存在时 segfault。CGI 仍从 `/tmp/ipcamConfig.xml` 读配置。
  8. 预置 `/tmp/ipcamConfig.xml`（最小合法配置文档 `<IPCamera></IPCamera>`）。
  9. 预置 `/tmp/lighttpd.conf`：由原厂 `/bin/ipcam` 内嵌的 10286 字节配置模板（编译进 ipcam 的字符串）渲染：`server.port=80`、`auth.backend="htdigest"`、guest 行启用、其余原样（含 `/camera-cgi/private/factory.cgi` => group `sysadmin` 等 `auth.require` 规则）；另追加 1 行 `setenv.add-environment = ( "PATH" => "/emu:/bin:/sbin:/usr/bin:/usr/sbin" )`（仿真支持；真机 PATH 由 init 提供，缺此行时 MIPS busybox sh 会报 `echo: not found`）。
  10. 预置 `/tmp/lighttpd.user`：单行 htdigest 记录 `admin:Network Camera:<md5(admin:Network Camera:1234)>:ffffffff:sysadmin`（原厂由 `/bin/ipcam` 按内嵌格式 `%s:%s:%s:%s:sysadmin` 生成；字段为 用户:realm:MD5摘要:权限位掩码(hex):group，默认管理员 `admin/1234` 取自 ipcam 内嵌默认值）。
  11. 新增 `/entrypoint.sh`（x86 busybox sh，PID1）：创建 `/tmp /var/{log,run,tmp,lock}`；启动 `/emu/ipcam-sock-responder`；`while` 循环运行原厂 `/bin/lighttpd.real`（经 `qemu-mipsel-static`），在 ~1 秒内重启因 qemu-user 偶发 SIGSEGV 退出的 lighttpd（真机由 `/bin/runWebServer.sh` 的 lighttpd-angel 守护）。未运行原厂 `/bin/ipcam`、eventServer、`/etc_ro/rcS` 等。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mipsel`
- 启动方式（entrypoint / PID1）：`/entrypoint.sh`（x86 busybox sh）作为 PID1；
  启动 `/emu/ipcam-sock-responder /tmp/ipcamSocket &`，然后 `while true; do /emu/qemu-mipsel-static -L / /bin/lighttpd.real -f /tmp/lighttpd.conf -m /lib/ -D; sleep 1; done`。
  容器内实际提供 HTTP 服务的是**原厂 lighttpd 二进制**（经 qemu-mipsel 用户态仿真），CGI 为**原厂 `/www/ipcam_cgi`**（经 qemu-mipsel 用户态仿真）。

## 已知偏差与无法仿真部分

（逐条对应 `MANIFEST.emulation.limitations`）
1. qemu-user 用户态仿真，不是整机/内核级仿真：无 guest 内核，无 `/dev/mtdblock*`、`/proc/gpio`，无无线（rt2860v2）、无摄像头模块（mxcam/uvcvideo）、无 GPIO/LED/看门狗等硬件接口。
2. 原厂 `/bin/ipcam` 守护进程未运行（需真实 flash 的 HW info/配置与摄像头硬件）；`/tmp/ipcamSocket` 由最小应答器替代（应答 304 字节零，不解析内容）；`/tmp/ipcamConfig.xml` 为预置最小 `<IPCamera/>` 文档，因此依赖设备配置值的页面/CGI 不会得到真实默认值（工厂测试 `testIperf` 路径不依赖配置值）。
3. 原厂 `/etc_ro/rcS` 未执行（桥接/防火墙/内核模块/服务启动在容器内不可用）；镜像只启动原厂 lighttpd（+ 最小 socket 应答器）。
4. qemu-user 无 binfmt 时不能 execve 另一个 MIPS ELF：`/bin/sh`、`/bin/lighttpd`、`/www/ipcam_cgi` 为 x86 busybox sh shim（exec `qemu-mipsel-static <原厂二进制>`）。shell 内建与 `/emu` 下 x86 applet 可用（`PATH=/emu` 首位），但 `/bin/iperf` 等 MIPS-only 程序被 shell 调起时会因 ENOEXEC 报 `syntax error`（不影响命令注入路径）。
5. qemu-user 下原厂 lighttpd 部分请求响应后偶发 SIGSEGV（`si_addr=0x10`，请求完成后的 select 超时路径），由 entrypoint supervisor 循环约 1 秒内重启；客户端需重试（PoC 已实现）。
6. `/tmp/lighttpd.conf` 相比原厂模板追加 1 行 `setenv.add-environment` PATH；`/tmp/lighttpd.user` 为预置合成凭据（格式按原厂 ipcam 内嵌格式实测还原）。
7. 容器 `/dev`、`/etc/hosts`、`/etc/resolv.conf` 由 Docker 提供；时区 UTC；无 NTP。
8. 默认口令弱（`admin/1234`，原厂默认；401 响应 Digest `realm="Network Camera"`）；`docker run -P` 会把端口发布到宿主全部接口，仅限本地隔离实验，**严禁暴露公网或不可信网络**。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname：未仿真（`/bin/ipcam` 未运行，`/tmp/ipcamConfig.xml` 为最小预置文档，无设备级身份字段）。
- 默认凭据：`admin` / `1234`（原厂默认；Digest 认证，realm `Network Camera`；htdigest 记录位于容器 `/tmp/lighttpd.user`，group `sysadmin` 可访问 `/camera-cgi/private/factory.cgi`）。**仅限受控实验环境**，切勿暴露公网或不可信网络。
- 重置与持久化：无卷持久化，删除并重建容器即回到预置初始态（`/tmp` 下文件由镜像自带）。

## 验证方式与结果

- 固件验收命令：
  `bash /home/wsl/yixuan_skills/vul/kit/scripts/firmware-verify.sh edimax_ic5150w_full:3.10 --project . --update-manifest`
  实测输出末行：`FIRMWARE_VERIFY: PASS checks=4`
- checks 数量与内容：4 条
  - `web-auth-401`：`GET /` → 期望 401，body `401 - Unauthorized`
  - `factory-cgi-auth-401`：`GET /camera-cgi/private/factory.cgi?testIperf=1&host=1.2.3.4&testTime=1` → 期望 401
  - `index-asp-auth-401`：`GET /index.asp` → 期望 401
  - `tcp-80`：80 端口 TCP 可连接
- 结果：4/4 通过；`verification.ok=true`，`checks_total=4`，`checks_passed=4`，`image_digest` 与镜像实际 ID 一致。
- 重启验证：`restart=true`，实测 `restart_ok=true`（容器重启后 checks 仍全部通过）。
- 快速验证命令：
  ```bash
  docker load -i edimax_ic5150w_3.10.tar
  docker run -d --name edimax-ic5150w -p 127.0.0.1:18150:80 edimax_ic5150w_full:3.10
  curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18150/        # 期望 401
  curl -s -o /dev/null -w '%{http_code}\n' \
    'http://127.0.0.1:18150/camera-cgi/private/factory.cgi?testIperf=1&host=1.2.3.4&testTime=1'  # 期望 401
  docker rm -f edimax-ic5150w
  ```
