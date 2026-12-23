# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：D-Link / DIR-868L RevB（硬件版本 B1；ARM EABI5 / uClibc 0.9.32.1
  userland）/ 2.05B02
- 原厂固件文件名：`DIR868L_B1_FW205WWb02.bin`（13,615,256 字节；zip 包内文件名）
- 固件 sha256：`545809e9851f26ea349a1681fbff4b1516b1af48d7364ac45b7016c901bdbaa8`
  —— 与公告给出的 2.05B02 WW 镜像 sha256 完全一致
- 获取来源与授权：D-Link 官方 legacy 文件服务器 `legacyfiles.us.dlink.com/DIR-868L/REVB/FIRMWARE/`
  在本机网络下无响应（连接后空回复/超时），因此取自 Softpedia 镜像页
  `https://drivers.softpedia.com/get/Router-Switch-Access-Point/D-Link/D-Link-DIR-868L-RevB1-Router-Firmware-205B02.shtml`
  → `DIR-868L_fw_revB_2-05b02_eu_multi_20161117.zip`（sha256
  `43fa019667a8af43dee18c901beac5206dfe00cda3c2708df1049cc3d2675263`，13,581,763 字节）→ 解出
  `DIR868L_B1_FW205WWb02.bin`；解出镜像的 sha256 与公告的 2.05B02 镜像哈希一致，确认为同版本
  原厂镜像（公开可下载的厂商固件，仅用于受控环境下的漏洞复现与研究）。
- 版本回退：无（`requested_version = 2.05B02`，`fallback = false`，拿到并验证的就是 2.05B02）。

## 提取与 rootfs

- 解包工具与方式：固件是 D-Link `wrgac02` 封装（头部含 `signature=wrgac02_dlink.2013gui_dir868lb`、
  `dev=/dev/mtdblock/7`、`type=firmware`），其后是 SquashFS 4.0（xz 压缩，superblock 位于偏移
  1835160 / 0x1C0098，`bytes_used=11776708`）。用 python3 `struct` 解析 superblock 并按
  `bytes_used` 切出 `rootfs.squashfs`（sha256 见下），再用 `work/extract_rootfs.py` +
  PySquashfsImage 0.9.0 解出：142 个目录、2,099 个普通文件、233 个符号链接（47 个绝对符号链接
  按原样记录；无越出解包根的相对链接），74 个设备节点未创建（容器内 `/dev` 由 Docker 挂载）。
- 原始 rootfs sha256：`6555e3303dd9eb0103d60e03ea4c1743566661c189d500680532628ad8a00d1d`
  （切出的原厂 squashfs 镜像）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：

  - 加入 `/emu/busybox` 与 `/emu/{sh,mkdir,rm,touch,ls,date,sleep,cat,chmod,httpd,base64,head,wc,sed,awk,grep,tail,id,env,printf,tr,cut,uname,cp,mv}`
    符号链接（x86_64 busybox:musl 1.38.0 静态，来自 `docker.1ms.run/library/busybox:musl`），
    供 `/entrypoint.sh` 与 harness 使用。rootfs 内 2,099 个普通文件、233 个符号链接、142 个目录
    保持原厂内容，**未删除、未裁剪任何文件**（未对固件镜像做瘦身）。
  - 加入 `/emu/qemu-arm-static`（qemu-arm 7.2.0，Debian `1:7.2+dfsg-1~bpo11+2`，x86_64 静态，
    sha256 `9f07762a3cd0f8a199cb5471a92402a4765f8e2fcb7fe91a87ee75da9616a806`），用于运行原厂
    ARM uClibc 二进制 `/usr/sbin/xmldb`（及客户端符号链接 `/usr/sbin/xmldbc`）。不注册宿主
    binfmt，不申请 `--privileged` / `--cap-add` / `--device` / `--network host`。
  - 加入 `/emu/bin/`（x86_64 busybox applet 符号链接 + 三个 PATH shim 脚本 `xmldbc`、`xmldb`、
    `phpsh`）：本镜像没有 binfmt_misc，qemu-user 无法嵌套 execve ARM 二进制（宿主内核返回
    ENOEXEC），所以 `/emu/bin/xmldbc`、`/emu/bin/xmldb` 以 `qemu-arm-static -0 <argv0>`
    运行原厂 `/usr/sbin/xmldb`；`/emu/bin/phpsh` 用 x86 busybox ash 执行原厂 `/usr/sbin/phpsh`
    脚本**文本**（该文件是 POSIX sh 脚本，未改动一个字节）。rootfs 内原有 ARM 二进制均未被替换
    或修改。
  - 新增 `/entrypoint.sh`（PID1 手写启动）：清空 `/var/*`（复刻设备上 `/var` 为 ramfs，见
    `S10init.sh`），照 `S19init.sh` 建 `/var/{etc,log,run,sealpac,tmp,servd,...}`，照
    `S20init.sh` 启动 `xmldb -d -n $(cat /etc/config/image_sign)` 并等待 `/var/run/xmldb_sock`，
    再用原厂 `xmldbc` 建立 DS-Lite WAN 运行时节点（`/runtime/inf:1/uid=WAN-2`、
    `/runtime/inf:1/inet/ipv4/ipaddr=192.0.2.2`、`/runtime/inf:1/inet/ipv4/ipv4in6/mode=dslite`，
    与公告 PoC 场景 A 相同），最后 `exec busybox httpd -f -p 80 -h /emu/www`。
    不执行厂商 `rcS` 的其余脚本、不加载内核模块。
  - 新增 harness 网页根 `/emu/www`（`index.html` + 4 个 CGI：`/cgi-bin/status`、`/cgi-bin/aftr`、
    `/cgi-bin/helper-store`、`/cgi-bin/dslite`）与 `/emu/wwan-dhcp6c.sh.tmpl`：把「上游 DHCPv6
    服务器下发 option 64（AFTR-Name）」这一步暴露成 HTTP。CGI 用 base64 解码输入值，再以原厂
    `dhcpc6.php` 生成的 dhcp6c 回调脚本同一格式（模板取自 `/etc/services/DHCPC/dhcpc6.php` 的
    `fwrite` 文本）写 `/var/servd/WAN-2-dhcp6c.sh` 并以环境变量 `new_aftr_name=<值>` 运行它
    （等价 dhcp6c 收到 DHCPv6 Reply 后的回调），或直接调用原厂 `xmldbc -P inet6_dhcpc_helper.php`
    / `phpsh IPV4.DSLITE.php`。harness 不含任何厂商逻辑；被执行的漏洞链全部是原厂
    `/usr/sbin/phpsh`、原厂 PHP 脚本（`inet6_dhcpc_helper.php`、`IPV4.DSLITE.php`）与原厂
    `xmldb` 二进制。
  - 镜像 `FROM scratch`，仅加入 `/emu/*` 与 `/entrypoint.sh`；容器运行时 `/dev`、`/proc`、`/sys`
    与 `/etc/{hosts,hostname,resolv.conf}` 由 Docker 挂载并覆盖 rootfs 同名路径。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `arm (ARMv7 EABI5, uClibc 0.9.32.1)`
- 启动方式（entrypoint / PID1）：`CMD ["/entrypoint.sh"]`。entrypoint 先起原厂 `xmldb`
  （qemu-arm 用户态，daemon 模式），等待 `/var/run/xmldb_sock`，用原厂 `xmldbc` 建立 runtime
  树，然后 `exec busybox httpd -f -p 80 -h /emu/www`（成为 PID1，容器退出即服务停止）。
  容器内服务监听 80/tcp（`docker run -P` 随机映射到宿主；每次实例不同，用 `docker port` 现查）。
- 镜像 tag / digest：`dir868l_full:2.05b02`（实际镜像名带插件配置前缀）/
  `sha256:e658cadc634430567cc4fd0e4286d2ef27cb6ff81f0ff934598accbe4b3f2f6f`；
  交付 tar 的 `tar_sha256` / `tar_bytes` 见 `MANIFEST.json`。

## 已知偏差与无法仿真部分

（逐条对应 MANIFEST `emulation.limitations`）

- qemu-user 用户态仿真，**不是**整机仿真：无 guest 内核、无设备树、无内核模块（无线 / 交换 /
  防火墙 / PPPoE 等驱动无法加载）。
- 无 MTD/闪存分区（`/dev/mtd*`、factory、devconf）：依赖厂商 nvram 工具（`devconf`/`devdata`）
  的路径不可用；镜像内配置是固件自带 `/etc/config` 默认值，运行时 `/runtime` 树由 entrypoint
  通过原厂 `xmldbc` 手工建立（`uid=WAN-2`、`ipaddr=192.0.2.2`、`mode=dslite`）。
- 只启动原厂 XML 配置守护进程 `/usr/sbin/xmldb`（qemu-user）与 harness 的 busybox httpd
  （80/tcp）；原厂 `/sbin/httpd`、`/htdocs/cgibin` Web UI、`servd`/`event` 服务、dhcp6c、PPP、
  dnsmasq、无线、防火墙等其他守护进程均未启动。
- qemu-user 在没有 binfmt_misc 时无法嵌套 execve ARM 二进制（宿主内核返回 ENOEXEC），所以原厂
  shell 脚本用 x86_64 busybox ash 执行，PATH 前部 `/emu/bin` 提供 x86 busybox applet 与
  `xmldbc`/`xmldb`/`phpsh` shim；被执行的脚本文本与原厂 PHP 未被修改，原厂 ARM 二进制 `xmldb`
  通过 qemu-arm-static 运行。原厂 ARM 的 `ip`/`event`/`gethostip` 等命令在生成脚本里被调用时会
  失败（不是漏洞链的一部分）。
- **真实 DHCPv6 报文交换（dhcp6c 与上游 DHCPv6 服务器）没有在本镜像/本流程中跑**：AFTR-Name
  （DHCPv6 option 64）的值由 harness 以「dhcp6c 回调脚本 + `new_aftr_name` 环境变量」这一步
  注入（对应公告 rehost 场景 B），未验证 DHCPv6 协议栈 / option 解析本身。
- 无无线射频、无硬件 ioctl/看门狗/LED；DS-Lite 隧道命令（`ip -6 tunnel add` 等）在容器内不会
  成功（无 CAP_NET_ADMIN / 无隧道支持），注入的 shell 命令在 `ip` 命令失败的同一行仍然执行。
- Docker 运行时挂载 `/dev`、`/proc`、`/sys` 与 `/etc/{hosts,hostname,resolv.conf}`，覆盖 rootfs
  同名路径；容器内进程以 root 运行。
- 无持久化卷：容器重启/重建后 `/var/*` 清空（entrypoint 启动即清），运行时树与 `/var/servd`
  回调脚本由 entrypoint / harness 重新生成，状态回到初始态。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：**未合成设备身份**。本镜像没有 NVRAM/MTD，也没有改任何
  设备配置；hostname（来自固件 `etc/defnodes/defaultvalue.xml`：`dlinkrouter`）、型号
  `DIR-868L`、硬件版本 `B1`、镜像标识 `wrgac02_dlink.2013gui_dir868lb` 均为固件自带值。
- 默认凭据：本镜像**没有启动原厂 Web UI**，因此不需要/不提供 Web 登录；harness 的 HTTP 服务
  无认证（仅研究用。**严禁暴露到公网/不可信网络**）。
- 重置与持久化：无卷、无持久化；`docker restart`/删除容器后由 entrypoint 重新初始化。

## 验证方式与结果

- 固件验收命令：`bash "$KIT/scripts/firmware-verify.sh" <镜像名> --project . --wait 60 --update-manifest`
  （`$KIT` = 插件 kit 目录）
- checks 数量与内容（7 条）：
  1. `harness-index`：GET `/` → 200，响应含 `DIR-868L`
  2. `harness-status`：GET `/cgi-bin/status` → 200，含 `image_sign=wrgac02_dlink.2013gui_dir868lb`
  3. `harness-firmware-version`：GET `/cgi-bin/status` → 200，含 `firmware=2.05b02`
  4. `harness-status-xmldb`：GET `/cgi-bin/status` → 200，含 `inf1_mode=dslite`
  5. `harness-aftr-benign-delivery`：POST `/cgi-bin/aftr`，body `MTkyLjAuMi4x`（base64 的
     `192.0.2.1`）→ 200，响应含 `runtime node /runtime/inf:1/inet/ipv4/ipv4in6/remote`
  6. `harness-aftr-benign-stored`：GET `/cgi-bin/status` → 200，含 `inf1_remote=192.0.2.1`
  7. `tcp-80`：80/tcp 连通
- 重启验证：`firmware.restart = true`，`docker restart` 后 7 条 checks 全部复测通过
  （`restart_ok = true`）。
- 最近一次结果：`FIRMWARE_VERIFY: PASS checks=7 manifest=updated`（回写 `verification` 于镜像
  digest `sha256:e658cadc634430567cc4fd0e4286d2ef27cb6ff81f0ff934598accbe4b3f2f6f`）。
- 快速验证 URL/命令：

  ```bash
  docker run -dP --name dir868l-cve "$IMG"
  PORT=$(docker port dir868l-cve 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' "http://127.0.0.1:$PORT/cgi-bin/status"
  printf 'MTkyLjAuMi4x' | curl --noproxy '*' -X POST --data-binary @- "http://127.0.0.1:$PORT/cgi-bin/aftr"
  ```

## 安全声明

- 该镜像运行的是厂商固件二进制（不可信代码），只通过随机发布的 HTTP 端口提供服务；harness 无
  认证，**不要在公网或不可信网络上暴露**，且该镜像包含已知未认证命令注入漏洞
  （CVE-2026-156590 的复现用途）。
- 镜像内没有挂载宿主目录/凭据，没有 docker.sock，不需要任何特权能力。
