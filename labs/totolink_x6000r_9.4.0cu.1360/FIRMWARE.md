# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：TOTOLINK / X6000R（硬件型号 IP04499 / C8380R；MediaTek MT7981 SPI 16M256M，OpenWrt
  系 aarch64；固件内 `getSysStatusCfg` 回报 `model=X6000R, hardModel=IP04499, fmVersion=V9.4.0cu.1360`）/
  V9.4.0cu.1360_B20241207
- 原厂固件文件名：`TOTOLINK_C8380R_X6000R_IP04499_MT7981_SPI_16M256M_V9.4.0cu.1360_B20241207_ALL.web`
  （14,156,617 字节；外层官方压缩包 `X6000R_V9.4.0cu.1360_B20241207_ALL.rar` 14,069,243 字节，内含该 .web）
- 固件 sha256：`32f11a6f07b1d8e8598ae1a028d9dca58096a7d3b8e0677f5285db3672e051b6`（.web；**与 CVE 报告
  CVE-2026-156603/156604/156350 中引用的 firmware SHA-256 完全一致**）；rar 的 sha256 为
  `860170d2bd6d3c687a330098beaf13d07799d2fdec5e900b5dad3e5ab7f65c03`
- 获取来源与授权：TOTOLINK 官方下载页 `https://www.totolink.net/home/menu/detail/menu_listtpl/download/id/247/ids/36.html`
  （X6000R → X6000R_Firmware → V9.4.0cu.1360_B20241207，2025-03-28 上传），直链为
  `https://www.totolink.net/data/upload/20250328/7a1a804767bc5b1196c480f62c40a20e.rar`。该站现已改版，直链在
  2026-12-22 实测返回 404；本项目从 Internet Archive 的官方直链快照
  `https://web.archive.org/web/20250729182714id_/https://www.totolink.net/data/upload/20250328/7a1a804767bc5b1196c480f62c40a20e.rar`
  下载，并用 .web 的 sha256 与公开漏洞报告逐字核对一致。公开可下载的厂商固件，仅用于受控环境下的漏洞复现与研究。
- 版本回退：无（`requested_version = V9.4.0cu.1360_B20241207`，`fallback = false`，拿到的就是公告同版本）。

## 提取与 rootfs

- .web 布局：偏移 0 起为设备树 blob（FDT，magic `d00dfeed`，总量 2,945,927 字节，内部 0x2CA918 处还有一个
  嵌入式 FDT）；之后 0 填充到偏移 `0x2E0000`（3,014,656）；随后是 squashfs 4.0（xz 压缩，`bytes_used`=11,110,318
  字节，2723 个 inode）；文件尾部 31,643 字节为 `0xFF` 填充 + OpenWrt `usign` 签名/证书元数据。
- 解包工具与方式：`7-Zip 23.01`（官方静态 `7zz`）解 `.rar`；自写 Python 脚本从 `.web` 偏移 `0x2E0000`
  切出 11,110,318 字节得 `rootfs.squashfs`；再用 PySquashfsImage 0.9.0（自写 `work/extract_rootfs.py`）解出
  2,330 个普通文件、255 个符号链接、136 个目录（1 个设备节点 `/dev/console` 未创建；14 个绝对路径符号链接
  已记录，无越出解包根的相对链接）。
- 原始 rootfs sha256：`44cb6f18ed3993f9b9c6029f9e4b2a68828390dfbd03ad7835379b900c4081f8`
  （即 `.web` 中 squashfs 段按 `bytes_used` 截取的字节哈希）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：

  - 加入 `/emu/busybox`（x86_64 busybox:musl 1.38.0 静态，sha256
    `3d366d1a2e500f188f0fe72e5fa2020db800c3f1654c697e55026c565f642a42`）与 `/emu/bin/` 下 64 个 applet
    符号链接（`sh,mkdir,rm,touch,ls,date,sleep,cat,echo,wget,chmod,...`），供 `/entrypoint.sh` 与
    `system()` shell 使用。rootfs 内 2,330 个普通文件、255 个符号链接除下面明确列出的 `/bin/sh` 外保持
    原厂内容，**未删除、未裁剪任何文件**（未对固件镜像做瘦身）。
  - 加入 `/emu/qemu-aarch64-static`（qemu-user 7.2.22，Debian `qemu-user-static`
    7.2+dfsg-7+deb12u18+b3，x86_64 静态，sha256
    `4f55e2e88dc05dc0f619562d5795b8eb25ed2ad2547504fb4835207a6911c350`），用于运行原厂 AArch64 musl
    二进制 `/usr/sbin/shttpd`、`/usr/sbin/cloudupdate_check`、`/sbin/tcpcheck`、`/sbin/uci`。不注册宿主
    binfmt，不申请 `--privileged` / `--cap-add` / `--device` / `--network host`。
  - `/bin/sh` 由原厂符号链接（`-> busybox`，AArch64）改为 `-> /emu/busybox`（x86_64 busybox sh）。原因：
    qemu-user 在未注册 binfmt_misc 时无法嵌套 execve AArch64 ELF，而 `/usr/sbin/cloudupdate_check` 经
    `system("/bin/sh -c ...")` 执行命令串（CVE-2026-156603 的注入点）；原厂 `/bin/busybox`（AArch64）保留。
  - 加入 `/emu/bin/tcpcheck` 与 `/emu/bin/uci` 两个 shim 脚本
    （`#!/emu/busybox sh` + `exec /emu/qemu-aarch64-static /sbin/tcpcheck|/sbin/uci "$@"`）：libcscommon 的
    `tcpcheck_net` 与 uci 调用是经 `system()` 按 PATH 查找的，在 qemu-user 下需 shim 重新以 qemu 启动原厂
    AArch64 可执行文件。
  - 新增 `/entrypoint.sh`（PID1 手写启动）：`mkdir -p /var/log /var/run /var/lock /var/cste`，删除并重建空会话
    存储 `/var/cste/temp_status`（等价 `/usr/bin/cs_init` 的 `mkdir -p /tmp/cste; touch /var/cste/temp_status`；
    本 rootfs 中 `/var -> tmp`），随后 `exec /emu/qemu-aarch64-static /usr/sbin/shttpd -root /web -ports 80`
    （与厂商 `/etc/init.d/shttpd` 命令行一致）。不执行 OpenWrt `rcS`/procd、`/usr/bin/cs_init`、`mngTimer`，
    也不自动运行 `cloudupdate_check`。
  - 镜像 `FROM scratch`，仅加入上述 `/emu/*`、`/entrypoint.sh` 与 `/bin/sh` 改动；容器运行时 `/dev`、`/proc`、
    `/sys` 与 `/etc/{hosts,hostname,resolv.conf}` 由 Docker 挂载并覆盖 rootfs 同名路径。
  - `etc/config/*` 全部保持原厂值（`etc/config/cloudupdate` 的 `cloud_update_host` 仍是
    `http://update.totolink.cn/device/upgrade/check`）。CVE-2026-156603 复现时由 PoC 经 `docker exec` 在
    **运行期**把该值改指向宿主 mock 服务（只在容器可写层，不改镜像/交付 tar）。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `aarch64`
- 启动方式（entrypoint / PID1）：`CMD ["/entrypoint.sh"]`；脚本先建会话存储，再 `exec` qemu-user 运行原厂
  `/usr/sbin/shttpd -root /web -ports 80`（进程即 PID1，容器退出即服务停止）。容器内服务监听 80/tcp
  （`docker run -P` 随机映射到宿主；每次端口不同，需 `docker port` 现查）。
- 镜像 tag / digest：`x6000r_full:9.4.0cu.1360` /
  `sha256:d851c3087cc898e544f47d05087992b64287260f8eccc3fd80c8ce224575e8b2`；交付 tar
  `x6000r_full-940cu1360.tar` 的 `tar_sha256` / `tar_bytes` 见 `MANIFEST.json`（66,081,792 字节）。

## 已知偏差与无法仿真部分

（逐条对应 MANIFEST `emulation.limitations`）

- qemu-user 用户态仿真，**不是**整机仿真：无 guest 内核、无设备树（`.web` 开头的 FDT 未启动）、无内核模块
  （MT7981 平台 / switch / 无线驱动无法加载）。
- 无 MTD/闪存分区（`/dev/mtd*`、factory/ART 分区）：没有出厂 MAC、序列号、wifi 校准数据；读 `/proc/mtd` 的
  厂商工具（`cs mac` 等）不可用；Web 界面显示的 MAC/配置来自 `etc/config` 的出厂配置值。
- 只启动厂商 Web 服务 `/usr/sbin/shttpd`；OpenWrt `rcS`/procd 与 `/etc/init.d/*` 的其它守护进程
  （dropbear、dnsmasq、odhcpd、easymesh、wifi 等）、`/usr/bin/cs_init`、`/usr/bin/mngTimer` 以及
  `cloudupdate_check` 的周期任务未运行；`/var/cste/temp_status` 由 entrypoint 预创建（设备上由 `cs_init` 创建）。
- `/bin/sh` 被替换为 x86_64 busybox sh（见上）：`system()` 命令串在 x86_64 shell 中执行，且依赖 `/emu/bin`
  的 x86_64 applet 或 `tcpcheck`/`uci` shim。未被 shim 的原厂 AArch64 可执行文件（如 `/sbin/crpc`、
  `/usr/bin/lktos_reload`）在无 binfmt 环境下无法被嵌套 execve，相关命令会失败。
- `cloudupdate_check` 的联网自检 `tcpcheck_net` 对 6 个硬编码公网 DNS IP（8.8.8.8 / 9.9.9.9 / 8.8.4.4 /
  208.67.220.220 / 114.114.114.114 / 208.67.222.222）的 TCP 53 做探测，容器需外网 TCP/53 可达才会进入
  更新检查流程；本次环境实测可达（`tcpcheck` 输出 `8.8.8.8:53 is alive`）。复现时不访问
  `update.totolink.cn`（PoC 把 `cloud_update_host` 运行期指向宿主 mock 服务）。
- 无无线射频、无交换机/PoE 端口、无硬件 ioctl/看门狗/LED：涉及接口、射频、流量统计、云端回调的 handler
  可能失败或返回出厂默认值。
- Docker 运行时挂载 `/dev`（含 `/dev/urandom`，shttpd 启动时据此生成 `session_id`）、`/proc`、`/sys` 与
  `/etc/{hosts,hostname,resolv.conf}`，覆盖 rootfs 同名路径；容器内进程以 root 运行。
- 无持久化卷：容器重启/重建后 `/tmp`（=`/var`）清空，`/var/cste/temp_status` 每次启动重建；运行期对
  `etc/config/cloudupdate` 与 `/var/cste/temp_status` 的改动只在容器可写层，重建容器即回到出厂态。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：**未合成设备身份**。本镜像没有 NVRAM/MTD，也没有改任何配置；
  hostname（`TOTOLINK`）、MAC（`1C:F4:08:53:15:6C` 等）、型号/版本均直接来自固件自带 `etc/config/*`
  原厂值（`getSysStatusCfg` 的 `sn` 字段为空，因为设备上该值来自 factory 分区）。
- 默认凭据：`admin` / `admin`（固件 `etc/config/system` 默认值；**仅限受控实验环境**）；本镜像的 CGI 多数
  handler 仍需会话 token（无会话时返回 `{"errcode":-1,"errmsg":"token invalid"}`），`getSysStatusCfg`
  等少数 handler 未认证可读。
- 重置与持久化：无卷、无持久化；删除容器即重置，`docker restart` 会重跑 entrypoint 并重建会话存储。

## 验证方式与结果

- 固件验收命令：`bash "$KIT/scripts/firmware-verify.sh" x6000r_full:9.4.0cu.1360 --project . --wait 60 --update-manifest`
  （`$KIT` = 插件 kit 目录）
- checks 数量与内容（5 条）：
  1. `web-index`：GET `/index.html` → 200，响应含 `login.html`
  2. `web-root-redirect`：GET `/` → 302
  3. `cgi-device-version`：POST `/cgi-bin/cstecgi.cgi`，body `{"topicurl":"getSysStatusCfg"}` → 200，含 `V9.4.0cu.1360`
  4. `cgi-auth-required`：POST `/cgi-bin/cstecgi.cgi`，body `{"topicurl":"getWizardCfg"}` → 200，含 `token invalid`
  5. `tcp-80`：80/tcp 连通
- 重启验证：`firmware.restart = true`，`docker restart` 后 5 条 checks 全部复测通过（`restart_ok = true`）。
- 最近一次结果：`FIRMWARE_VERIFY: PASS checks=5 manifest=updated`（回写 `verification` 于镜像 digest
  `sha256:d851c3087cc898e544f47d05087992b64287260f8eccc3fd80c8ce224575e8b2`）。
- 快速验证 URL/命令：

  ```bash
  docker run -dP --name x6000r-cve x6000r_full:9.4.0cu.1360
  PORT=$(docker port x6000r-cve 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/index.html"
  curl --noproxy '*' -sS -X POST "http://127.0.0.1:$PORT/cgi-bin/cstecgi.cgi" \
       -H 'Content-Type: application/json' --data '{"topicurl":"getSysStatusCfg"}'
  ```

## 安全声明

- 该镜像运行的是厂商固件二进制（不可信代码），但只通过随机发布的 HTTP 端口提供服务；不要在公网或不可信
  网络上暴露，默认口令弱（`admin`/`admin`），且存在已知漏洞（CVE-2026-156603/156604/156350 等）。
- 镜像内没有挂载宿主目录/凭据，没有 docker.sock，不需要任何特权能力。
