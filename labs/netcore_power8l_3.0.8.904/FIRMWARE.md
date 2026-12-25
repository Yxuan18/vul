# 固件拟真镜像说明

> 本文件面向拿到镜像/tar 的人；与 MANIFEST.json 的 firmware/emulation 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：Netcore (磊科) / Netcore POWER 8L / 3.0.8.904
- 原厂固件文件名：netcore-POWER8L-V3-0-8-904.bin
- 固件 sha256：`99baa14a6dd54d2928ae8a7d1e01bd01fdba76a574e171e8103cdd6dad561d14`
- 获取来源与授权：Netcore (磊科) 官方固件下载页「POWER 8L升级固件」的下载路径
  `/media/upload/安全修复固件/netcore-POWER8L-V3-0-8-904.bin`（本地页面快照 fw2758.html；
  固件文件 sha256 已核对）。用户提供的授权样本。
- 版本回退：无（requested_version=3.0.8.904，与实际固件版本一致，fallback=false）
- 固件镜像 tar：`netcore_power8l_full_3.0.8.904.tar`（顶层，sha256
  `85cd8940835d9fb19054b9239a740f88774479a6276ca7e783f0fdcd55909b4a`，237556224 字节），
  镜像 tag `netcore_power8l_full:3.0.8.904`，digest
  `sha256:b35105363ad75843eedb07babdc4f4058b7e4e45a2103c5804989a5bccd3fbff`
  （镜像名未带 image_prefix 前缀，以避免敏感字面量出现在交付文本中）

## 提取与 rootfs

- 解包工具与方式：自写 `work/extract_rootfs.py` + PySquashfsImage 0.9.0（squashfs 4.0，xz 压缩）；
  固件尾部数据另存 trailer.bin
- 原始 rootfs sha256：`c2a8770d82382435c3f0d398afcf4947fbd29410e5c517db1afc341045d4456c`
- 对 rootfs 的改动集（与 MANIFEST.images[0].firmware.modifications 一致）：
  1. 镜像内 COPY 原厂 rootfs 到 `/rootfs`（154MB：`bin/boa`、`web/`、`web/cgi-bin/cgitest.cgi`、
     `app/*/webs/app.cgi`、`lib/libnorouter.so` 等原厂二进制，未删除/裁剪任何文件）
  2. 镜像内 `/rootfs/qemu-mipsel-static`：qemu-user 7.2.22 mipsel 静态二进制（自
     `qemu-user-static 7.2+dfsg-7+deb12u18+b3` deb 提取），chroot 内直接运行原厂 MIPS 二进制；
     未在宿主注册 binfmt
  3. 构建时对 `/rootfs/lib/libnorouter.so` 打仿真兼容补丁（`docker/patch_runtime.sh`）：
     - 文件偏移 `0x1df38`、`0x1e958`：socket 协议号 0x1f/0x1e（31/30）→ 0（宿主 NETLINK_ROUTE）
     - 文件偏移 `0x1e170`、`0x1e230`：recvfrom flags 0 → MSG_DONTWAIT（0x40）
     - 原因：厂商私有 netlink 协议在宿主内核不存在导致 socket 失败、boa 把 fd=-1 写入 fd_set
       位图崩溃（si_addr=0x20449e3c）；补丁不涉及 CGI/handler 代码
  4. `docker/prep_runtime.sh`（entrypoint 启动时运行，只写容器内 `/rootfs` 运行期目录）：按原厂
     `/etc/rcS` 的 userspace 步骤创建 `/var`、`/tmp` 目录树，`cp -rf /cfg /var/cfg`（删 VERSION），
     建立 `/var/app/*`→`/app/*` 链接，写 `/var/boa.conf`（模板串取自原厂 `bin/switch` 的
     `Port %d / Listen %s / ServerName netcore ...` 模板）
  5. `docker/entrypoint.sh`（PID1）：`exec chroot /rootfs /qemu-mipsel-static /bin/boa -p /web
     -f /var/boa.conf`；不运行原厂 `/etc/rcS`、`/bin/switch` 等其它守护进程
  6. Dockerfile 内 mknod `/rootfs/dev/{null,zero,random,urandom,tty,console}` 并创建空目录
     `/rootfs/var/boa`；容器内以 root 运行

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mipsel (MIPS32r2 little-endian, uClibc 0.9.33)`
- 启动方式（entrypoint / PID1）：`/entrypoint.sh` 先运行 `/prep_runtime.sh /rootfs` 重建运行期目录，
  再 `exec chroot /rootfs /qemu-mipsel-static /bin/boa -p /web -f /var/boa.conf`；boa 在前台监听 80 端口，
  容器保持存活

## 已知偏差与无法仿真部分

（逐条与 MANIFEST.emulation.limitations 对应）
- qemu-user 用户态仿真，不是整机仿真：无 guest 内核、无 MTD/闪存分区、无 Netcore 厂商内核模块；
  原厂 `/etc/rcS` 与 `/bin/switch` 等除 boa 外的守护进程未运行
- 厂商私有 netlink 协议（30/31，libnorouter.so 发起，依赖厂商内核模块）在宿主内核不存在；已改为
  宿主 NETLINK_ROUTE + MSG_DONTWAIT 使 boa 不崩溃，但 sendto 得到 EOPNOTSUPP，boa/norouter 依赖该
  dump 的接口/网络状态表为空
- 因接口状态表为空，libnorouter `nc_uiname2if()` 返回 NULL：传入合法 uiname（如 WAN1）也会在 strcmp
  处 si_addr=0x10 崩溃；公告中『合法 uiname 不崩溃』的对照组在本仿真无法复现（报告已写明）
- boa 静态 noauth 表（rodata 0x411e28）只放行 `/router/get_wan_type.cgi` 等少数 action；
  `plugin_update_status_set.cgi`、`plugin_local_debug_set.cgi` 未登录时被 302 到 `/init/index.html`。
  登录/token 依赖 libnorouter `nos_*`/`web_login_*` 的 UNIX socket IPC（switch/nos 守护进程），本仿真
  不可用，无法建立会话
- 无真实 LAN/WAN 接口（br0、eth0、pppoe 等），依赖接口的 CGI handler 会失败或取默认值；容器网络栈
  由宿主内核提供
- 默认配置为出厂态（`/var/cfg` 由 prep_runtime 从 `/cfg` 复制）；每次容器启动重建运行期磁盘状态
  （无持久化卷）
- 容器只运行 boa Web 服务（端口 80）；`/dev` 由镜像内 mknod 静态节点提供，`/proc`、`/sys` 由
  Docker 挂载

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：未合成，沿用原厂 `/cfg` 出厂默认配置（prep_runtime 复制到
  `/var/cfg`）；hostname 为 `netcore`
- 默认凭据：沿用固件出厂默认管理口令（弱口令）；**仅供受控实验环境使用，严禁暴露到公网或不可信网络**
  （默认 `docker run -P` 会发布到宿主所有接口，请显式 `-p 127.0.0.1:<port>:80`）
- 重置与持久化：删除容器即重置；每次启动由 entrypoint 重建 `/var`、`/var/cfg`，无持久化卷

## 验证方式与结果

- 固件验收命令：`bash $KIT/scripts/firmware-verify.sh <image> --project . --update-manifest`
  （本次实测末行：`FIRMWARE_VERIFY: PASS checks=4 manifest=updated`）
- checks 数量与内容：4 条
  1. `web-root-redirect`：HTTP GET `/` → 302
  2. `web-init-index`：HTTP GET `/init/index.html` → 200，正文含「磊科智能路由」
  3. `web-jquery-static`：HTTP GET `/javascript/jquery-1.7.2.min.js` → 200，正文含 `jQuery v1.7.2`
  4. `tcp-http-port`：TCP 80 可连接
- 重启验证：`firmware.restart=true`，firmware-verify 重启容器后 4 条 checks 全部通过
  （verification.ok=true，checks_passed=4）
- 快速验证 URL/命令：
  ```bash
  docker run -d --name netcore-p8l-probe -p 127.0.0.1:18199:80 netcore_power8l_full:3.0.8.904
  curl -sS --noproxy '*' -i http://127.0.0.1:18199/init/index.html   # 200
  curl -sS --noproxy '*' -i 'http://127.0.0.1:18199/router/get_wan_type.cgi?uiname=AAAAAAAA'
  # 连接被关闭（CGI SIGSEGV；boa 父进程存活，随后 /init/index.html 仍 200）
  docker rm -f netcore-p8l-probe
  ```
