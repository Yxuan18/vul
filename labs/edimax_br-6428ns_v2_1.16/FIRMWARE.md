# 固件拟真镜像说明（Edimax BR-6428nS V2，firmware v1.16）

本文件与 `MANIFEST.json` 的 `images[role=firmware].firmware / emulation / checks / verification`
字段一致。镜像：`edimax_br6428ns_v2_full:1.16`，
digest `sha256:9cc9f47502994352bf36201642fdbbe25fb20c6692efa1659eb54f3c95909538`；
tarball 位于项目根（tar 校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）。

## 固件来源与校验

- 厂商 / 产品 / 版本：Edimax / BR-6428nS V2（N300 无线路由器，Realtek RTL8196C，MIPS32 大端，uClibc，Web 服务 = Boa 0.94.14rc21 派生的 `/bin/webs`）/ **1.16**（该型号最后一个发布版本）
- 原厂固件文件名：`BR6428NSv2_v1.16.bin`（zip 内，2383874 字节）
- 固件 sha256：
  - `BR-6428nS V2 1.16` 下载 zip `BR6428NSv2_v1.16.zip`：`cc295ca1b392ac43e15cc043407a3c7bec5efc1ebdf1f05e7efedd4cb260e7de`
  - `BR6428NSv2_v1.16.bin`：`93bcbbd9ea689ccbd3e69a835617eddba15dd7cba4233769e30dce2aae69b6c1`（与公开分析给出的哈希一致）
- 获取来源：Edimax 官方固件下载
  `https://download.edimax.com/mw/cufiles/files/download/Firmware/BR6428NSv2_v1.16.zip`
  （Edimax 支持站下载列表 `https://www.edimax.com/edimax/download/ajax_download/get_download_list/2/global/download/br-6428ns_v2/br-6428ns_v2/3/`
   的 Firmware 条目 “To revise CGI Vulnerability (Version : v1.16) 2015-10-12”，2026-12-23 下载）。仅用于本地隔离实验环境。
- 版本回退：无（`requested_version=1.16`，`fallback=false`）

## 提取与 rootfs

- 解包工具与方式：python3 定位 `.bin` 内偏移 0xb0000 的 squashfs 超级块并切出 `rootfs.squashfs`；用自行编译的
  `squashfs-tools 3.4 unsquashfs`（fs 为 **squashfs 2.0 大端**，数据块为裸 LZMA1 `lc=3 lp=0 pb=2`，对 unsquashfs
  打了 LZMA 解压补丁并修复了 modern-glibc 下 `malloc(sizeof(ptr))` 与 `created_inode` 数组越界缺陷）解包：
  299 文件 / 33 目录 / 65 符号链接；`.bin` 内头部（0x0 起）为 Realtek `cr6g` 头部 + 内核。
- 原始 rootfs sha256：`9640c8b7b57166998515c789f523db438b1dd2d3074d23708955d8af004a325d`
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：
  1. 未删改任何原厂文件内容、未裁包瘦身。解包时 29 个原厂设备节点（/dev/mtdblock0、/dev/mtdblock1、/dev/ttyS0、
     /dev/console 等）因非 root 未能 mknod，未落入 rootfs；/dev/mtdblock0 改由 entrypoint 用常规文件模拟。
  2. 新增 `/emu/qemu-mips-static`（qemu-user 7.2.22，Debian qemu-user-static 7.2+dfsg-7+deb12u18+b3 的
     qemu-mips-static，x86_64 静态）；不注册宿主 binfmt，不用 --privileged/--cap-add/--device/--network host。
  3. 新增 `/emu/busybox`（x86_64 静态 busybox:musl 1.38.0，sha256
     `3d366d1a2e500f188f0fe72e5fa2020db800c3f1654c697e55026c565f642a42`），entrypoint 在 `/emu` 建 applet 符号链接、
     并把 `/emu` 放在 PATH 首位。
  4. 原厂 `/bin/sh`（符号链接 → busybox，MIPS）替换为 2 行 exec shim：`#!/emu/busybox sh` + `exec /emu/busybox sh "$@"`
     （原因：qemu-user 未注册 binfmt 时无法 execve 另一个 MIPS ELF；实测 `execve("/bin/sh",...) = ENOEXEC`）。
     原厂 `/bin/busybox` 未改动。
  5. 新增 `/emu/firmware.bin`（= 原厂 `BR6428NSv2_v1.16.bin`），entrypoint 首次启动时写入模拟 flash 偏移 0x10000。
  6. 新增 `/entrypoint.sh`（PID1）：重建 /var 目录；把 `/dev/mtdblock0` 建成 4 MiB 常规文件并写入原厂 flash
     布局（0x6000 起 `/etc/config.bin`，0x10000 起固件镜像）；守护循环启动原厂 `/emu/qemu-mips-static /bin/webs`
     （Boa 0.94.14rc21，80 端口），webs 退出后 1-2 秒重启并记录 `/var/log/webs.exit`；`ulimit -c 0` 关闭 core。
  7. 未运行原厂 `/etc/init.d/rcS`、`/bin/init.sh`、`/bin/init_ap.sh` 等启动脚本；只启动原厂 `/bin/webs`。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mips`（MIPS32 大端，o32，uClibc）
- 启动方式（entrypoint / PID1）：`/entrypoint.sh`（`#!/emu/busybox sh`，x86 busybox）建 /var、模拟 flash、
  守护循环运行 `/emu/qemu-mips-static /bin/webs`，并 `sleep` 保持容器存活；容器内 `EXPOSE 80`。

## 已知偏差与无法仿真部分

（与 `MANIFEST.emulation.limitations` 对应）
1. qemu-user 用户态仿真，不是整机/内核级仿真：无 guest 内核、无 MTD/flash 驱动与 ioctl 语义、无内核模块、无无线
   射频/交换芯片/GPIO/watchdog/LED。
2. `/dev/mtdblock0` 是 4 MiB 常规文件（容器 /dev tmpfs 内），由 entrypoint 按原厂布局初始化
   （0x6000 起 `/etc/config.bin`，0x10000 起固件镜像）；webs 的 apmib 读写落到该文件，真实 MTD 擦除/坏块行为不存在。
3. qemu-user 无法 execve 另一个 MIPS ELF：`/bin/sh` 换成 x86 busybox sh shim；原厂 shell 脚本
   （`/web/FUNCTION_SCRIPT`、`/bin/killapp.sh`、`/bin/reboot.sh` 等）里的 MIPS-only 命令（`/bin/flash`、`/bin/iptables`、
   `/sbin/reboot` 等）会失败并打印 shell 语法/执行错误；常用命令由 `/emu` 的 x86 busybox applet 提供（PATH=/emu 优先）。
4. **未对齐内存访问**：原厂代码存在未对齐访问，qemu-user 直接向 guest 投递 SIGBUS（`BUS_ADRALN`，
   si_addr=0x004dd19b），而真机 MIPS Linux 内核对未对齐访问有内核级修正（`arch/mips/kernel/unaligned.c`）。原厂
   webs 的 SIGBUS handler 打印 `caught SIGBUS, dumping core in /tmp` 后 abort。影响：任何通过标签检查的
   `/goform/formUploadConfig` 上传（包括设备自身导出的合法配置）在返回响应后都会 SIGBUS 终止，随后被守护循环重启。
5. 单进程 webs：崩溃后由 entrypoint 守护循环约 1-2 秒自动重启（真机由 cleanlog.sh/init 逻辑拉起）；重启后配置从
   /dev/mtdblock0 重新加载。flash 内容在容器存活期间保持；删除/重建容器即回到出厂 flash 状态。
6. 容器内 /etc/hosts、/etc/resolv.conf 等由 Docker 挂载覆盖；时区 UTC（无 NTP）；无 br0/eth0 网络接口配置，
   依赖接口状态/无线的页面为默认值。
7. 未启动原厂其它服务（telnetd、upnpd、dhcpd、dnsmasq 等）；`/bin/reboot.sh` 里的 `reboot` 在容器内无
   CAP_SYS_BOOT 权限（返回 EPERM），不会真正重启容器。
8. 容器默认发布端口（`-P`）会把 80 映射到宿主所有接口：该 Web 管理界面默认口令弱（`admin` / `1234`，且在 401
   realm 中明文回显），仅可用于本地隔离实验，严禁暴露到公网或不可信网络。

## 设备身份与默认凭据

- 设备身份：无 NVRAM/序列号/MAC 持久化（`/etc/config.bin` 为原厂出厂配置块，含 SSID `edimax.setup`、管理员
  `admin`/`1234`）；/etc/hosts 等由 Docker 提供；无设备专用密钥。
- 默认凭据：`admin` / `1234`（原厂默认；401 realm 明文回显），仅限受控实验环境。
- 重置与持久化：删除并重建容器即回到出厂 flash 状态（entrypoint 重新从 `/etc/config.bin` + `/emu/firmware.bin`
  初始化 `/dev/mtdblock0`）。

## 验证方式与结果

- 固件验收命令：`scripts/firmware-verify.sh edimax_br6428ns_v2_full:1.16 --project . --wait 60 --update-manifest`
- checks（5 条）：
  1. `web-wizard-detect`：GET /detect.asp → 200 且正文含 `routermode`（未认证 setup-wizard 页）
  2. `web-admin-401`：GET /index.asp → 401（受保护页需认证）
  3. `goform-saveconfig`：POST /goform/formSaveConfig → 200（未认证配置导出）
  4. `goform-setwan-redirect`：POST /goform/setWAN（wanMode=2，小 pppUserName）→ 302
  5. `tcp-80`：TCP 80 可连
- 重启验证：`firmware.restart=true`，已通过（`verification.restart_ok=true`）
- 快速验证：
  `docker run -d --name edimax-br6428ns -p 127.0.0.1:18216:80 edimax_br6428ns_v2_full:1.16` →
  `curl --noproxy '*' http://127.0.0.1:18216/detect.asp`（200）与 `curl -o /dev/null -w '%{http_code}' http://127.0.0.1:18216/index.asp`（401）
