# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：D-Link / DIR-882 A1（MT7621AT，MIPS32 release 2 little-endian，uClibc 1.0.30
  userland）/ 4.0.1
- 原厂固件文件名：`2020.12.19-20.43_DIR_882_MT7621AT_4.0.1_release.bin`（13,208,630 字节）
- 固件 sha256：`8da3d87fe8602d9cd94390359e0a2315f6d61bc5da2f4b412cade955f10352db`
  —— 与公开公告/gist 给出的 4.0.1 镜像哈希完全一致
- 获取来源与授权：D-Link Russia FTP `ftp.dlink.ru/pub/Router/DIR-882/Firmware/` 在本机网络下不可达
  （连接超时），因此取自 Wayback Machine 快照
  `https://web.archive.org/web/20260623143308id_/https://ftp.dlink.ru/pub/Router/DIR-882/Firmware/2020.12.19-20.43_DIR_882_MT7621AT_4.0.1_release.bin`
  （该路径由 Wayback CDX 列表确认）。下载后 sha256 与公告一致，确认为 4.0.1 原厂镜像
  （公开可下载的厂商固件，仅用于受控环境下的漏洞复现与研究）。
- 版本回退：无（`requested_version = 4.0.1`，`fallback = false`：拿到并验证的就是 4.0.1）。

## 提取与 rootfs

- 解包工具与方式：固件是 uImage（头部 name = `DIR_882_MT7621AT`，位于偏移 0）+ 其后的 SquashFS 4.0
  （xz 压缩，superblock 位于偏移 1835008）。用 python3 `struct` 解析 uImage 头部与 SquashFS superblock，
  按 `bytes_used` 切出 `rootfs.squashfs`（sha256 见下），再用 `work/extract_rootfs.py` +
  PySquashfsImage 0.9.0 解出：470 个目录、1,820 个普通文件、278 个符号链接（无越出解包根的相对
  链接），135 个设备节点未创建（容器内 `/dev` 由 Docker 挂载）。
- 原始 rootfs sha256：`2849bc7d30a5bf9f029de8e145a68b2a535ee7055c9fa591520583fef1139387`
  （切出的原厂 squashfs 镜像）
- 关键原厂文件：`/sbin/tr069`（550,808 字节，sha256
  `cdcd6f9025a25dea67c722bc1cad191781c99e73055b677a57bab0a88178556a`，与公告一致，未改动）、
  `/sbin/deuteron`、`/sbin/init` 等保持原厂内容。
- 对 rootfs 的改动集（与 `firmware.modifications` 一致，**未删除、未裁剪任何文件，未做瘦身**）：
  - 加入 `/emu/busybox`（x86_64 busybox:musl 静态，来自 `docker.1ms.run/library/busybox:musl`）及
    `/emu/{sh,mkdir,rm,touch,ls,date,sleep,cat,chmod,httpd,base64,head,wc,sed,awk,grep,tail,id,env,printf,tr,cut,uname,cp,mv}`
    符号链接，供 `/entrypoint.sh` 与 harness 使用。
  - 加入 `/emu/qemu-mipsel-static`（qemu-mipsel 7.2，Debian `1:7.2+dfsg-7+deb12u18+b3`，x86_64 静态，
    sha256 `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`），用于运行原厂
    MIPS32-LE uClibc 二进制 `/sbin/tr069`。不注册宿主 binfmt，不申请 `--privileged` / `--cap-add` /
    `--device` / `--network host`。
  - 新增 `/entrypoint.sh`（PID1 手写启动）：复刻原厂 `/sbin/init` preinit 的一个子集（建立
    `/tmp/var/{log,run,etc}`、`/tmp/etc/default`、`/tmp/config`、`/tmp/mnt`、`/tmp/ppp`、`/tmp/ipsec`、
    `/tmp/resolv.conf.d` 等目录，写最小 `/tmp/hosts`、`/tmp/resolv.conf.d/1.conf`、空的
    `/tmp/etc/default/{passwd,group}`；原厂 `/var`、`/etc/config`、`/etc/passwd`、`/etc/group`、
    `/etc/hosts` 是指向 `/tmp` 的符号链接），然后用 `/emu/qemu-mipsel-static -L /` 启动原厂
    `/sbin/tr069`，最后 `exec /emu/httpd -f -p 80 -h /emu/www`（busybox httpd）保持容器存活。
  - 新增 harness 网页根 `/emu/www`（`index.html` + `cgi-bin/tr069`）：状态页展示固件版本、
    `/sbin/tr069` sha256、tr069 日志存在/大小，供 firmware-verify 验收检查；CGI 仅读取原厂日志文件，
    不含任何厂商业务逻辑。
  - 新增环境开关 `DIR882_ARM_GDBSTUB=1`（可选，默认关闭）：开启时用
    `/emu/qemu-mipsel-static -g 12345 -L / /sbin/tr069` 启动 tr069，使 qemu-user gdbstub 监听
    TCP 12345；CVE-2026-156833 的 PoC 通过它来布置原厂 UDP connection-request 接收路径
    （详见 `REPORT-CVE-2026-156833.md`）。开关不设置时 tr069 正常启动（无 gdbstub）。
  - 镜像是 `FROM scratch`：只加入 `/emu/*` 与 `/entrypoint.sh`；`/dev`、`/proc`、`/sys` 与
    `/etc/{hosts,hostname,resolv.conf}` 由 Docker 运行时提供并遮蔽 rootfs 同路径文件。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mips`（MIPS32 rel2 little-endian，MT7621AT，uClibc 1.0.30）
- 启动方式（entrypoint / PID1）：`/entrypoint.sh` 建 `/tmp` 目录结构 → 后台启动
  `/emu/qemu-mipsel-static -L / /sbin/tr069` → 前台 `exec /emu/httpd -f -p 80 -h /emu/www`。
  原厂 `/sbin/init`、`/etc/init.d/*` 不执行。
- 端口：80/tcp（harness 状态页）；设置 `DIR882_ARM_GDBSTUB=1` 时另有 12345/tcp（gdbstub）；
  复现时另行发布 UDP 端口（容器内 17547/udp，PoC 在此 socket 上收包；见 REPORT）。

## 已知偏差与无法仿真部分

（逐条与 MANIFEST.emulation.limitations 对应；rootfs-userspace 不能为空）

- qemu-user 用户态仿真，不是整机/全系统仿真：没有客户机内核、设备树与内核模块，MT7621 的无线/
  交换机/PPPoE/NAT/硬件加速都不可用。
- 没有 MTD/flash 分区：原厂 `/etc/config`、`/etc/passwd`、`/etc/group`、`/etc/hosts` 是指向 `/tmp`
  的符号链接，由厂商 init 在启动时填充；本镜像只建立最小空 `/tmp` 目录结构，设备配置库
  （dm.bin/默认配置）没有恢复。
- 原厂 D-Link "deuteron" 服务/配置管理器（dmsd/dsysinit/dwatcher）**未启动**：在 qemu-user 下它
  会创建 `/var/run/dmsd.sock` 等文件，但 `/proc/net/unix` 里没有监听 socket，于是 tr069 的配置
  查询失败（日志 `TR069_ConfigGet: Error receive`），tr069 停在未配置重试循环
  （`network down!!`、`Attempt to connect was failed, waiting 10 sec`），不会自行打开 TR-069
  UDP/TCP ConnectionRequest 监听端口。
- 因为 CPE 无法被 provisioning（没有 ACS、没有 STUN 服务器、没有可服务的配置库），
  CVE-2026-156833 的复现通过 qemu-user gdbstub（`DIR882_ARM_GDBSTUB=1`）来布置原厂接收路径：
  在原厂 tr069 进程内调用厂商 uClibc libc 函数创建 `socket(AF_INET, SOCK_DGRAM)` +
  `bind(0.0.0.0:17547)`，把 `FUN_0046e108` 所需的 context 结构写入 `.bss`，然后进入原厂
  `FUN_0046e108`（`recv → FUN_0046d1b0 → stun_udp_conn_req_handle`）；恶意数据报本身经真实 UDP
  socket 到达。这**不是**自然的 ACS-provisioned 路径（TR-069 Annex G / STUN），ACS/STUN 协议
  交互未被演练。
- 没有网络接口/路由/防火墙/NAT/STUN/ACS 服务、没有 dhcp client、没有 PPP、没有 dnsmasq、
  没有 dropbear；只运行原厂 `/sbin/tr069`（可选）与 busybox httpd 状态 harness。
- 容器内进程以 root 运行；无持久化卷（重建容器回到启动态；`/tmp` 在启动时重建）。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：未仿真。设备配置库（dm.bin 等）未恢复，rootfs 内
  `/VERSION` 给出原厂标识（`NAME: DIR_882_MT7621AT`、`VERSION: 4.0.1`、`DATAMODEL: 2.60.0`，
  构建时间 `Sat Dec 19 20:43:33 MSK 2020`）。`/tmp/hosts` 仅写 `127.0.0.1 localhost`。
- 默认凭据：本镜像**没有启动原厂 Web UI**，不提供/不需要任何 Web 登录；harness 状态页
  （80/tcp）无认证，仅用于受控实验环境，**严禁暴露到公网/不可信网络**。rootfs 内原厂
  `/etc/passwd`、`/etc/shadow` 等未被使用（`/etc/passwd` 指向 `/tmp` 的空文件）。
- 重置与持久化：无持久化卷；`docker rm` / 重建容器即回到启动态。

## 验证方式与结果

- 固件验收命令：`bash scripts/firmware-verify.sh dir882_full:4.0.1 --project . --update-manifest`
  （已实测；结果写回 `MANIFEST.json` 的 `images[0].verification`）
- checks 数量与内容：5 条（全部通过）
  - `status-page`：`GET /` → HTTP 200，含 `D-Link DIR-882 A1 firmware 4.0.1`
  - `status-tr069-sha256`：`GET /` → 200，含原厂 tr069 sha256 `cdcd6f90...78556a`
  - `status-cgi-tr069`：`GET /cgi-bin/tr069` → 200，含 `firmware_version=4.0.1`
  - `status-tr069-log-present`：`GET /cgi-bin/tr069` → 200，含 `tr069_log_present=yes`
  - `tcp-80`：TCP 80 可连接
- 重启验证：`restart=true` → 容器重启后重新验收通过（`verification.restart_ok = true`）
- 快速验证 URL/命令：

```bash
docker run -d --name dir882_full -p 127.0.0.1:8080:80 dir882_full:4.0.1
curl --noproxy '*' -s http://127.0.0.1:8080/ | head -20
curl --noproxy '*' -s http://127.0.0.1:8080/cgi-bin/tr069
docker rm -f dir882_full
```
