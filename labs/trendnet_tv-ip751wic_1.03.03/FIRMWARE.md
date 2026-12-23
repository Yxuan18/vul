# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：TRENDnet / TV-IP751WIC（Wireless Cloud Camera，H/W V1.0R；MIPS32
  little-endian r1，uClibc 0.9.28，原厂 Linux 2.6.21）/ **1.03.03**
- 原厂固件文件名：`tvip751wic_v1.03.03.bin`（4,194,304 字节）
- 固件 sha256：`dff0aca30a4796ae40b471cf389048288cebc6ccb66c95efe9fcc24705a5cb20`
  —— 与公开公告 `Zimo-666/cves` 的
  `trendnet-tv-ip751wic/01-landap-auth-base64-stack-overflow` 给出的固件哈希一致
- 获取来源与授权：TRENDnet 官方下载服务器目录
  `https://downloads.trendnet.com/TV-IP751WIC/Firmware/` 下的两个 zip 都包含同一固件
  （解包后逐字节相同）：
  - `https://downloads.trendnet.com/TV-IP751WIC/Firmware/FW_TV-IP751WIC(1.03.03).zip`
    （4,371,157 字节，zip sha256 `44c6ea1245e60ff8d528ade0c58e5fdf85b2004754f834f72883937d579fae76`）
  - `https://downloads.trendnet.com/TV-IP751WIC/Firmware/FW_TV-IP751WIC_V1(1.03.03).zip`
    （4,371,072 字节，zip sha256 `4951580389311cb530a025982ee5f7cebcbf81131b785764cb99450008efde71`）
  两个 zip 内还有同一个 905,698 字节的 `Firmware Upgrade Procedure.pdf`（sha256
  `9f87a456b436b539d1ee06eb188bb6318a7d8df0f6af27345185d6b11b352f0d`）。固件为公开可下载的厂商
  发布物，仅用于受控环境下的漏洞复现与研究。
- 版本回退：无（`requested_version = 1.03.03`，`fallback = false`；两个 1.03.03 zip 的固件
  sha256 完全相同）

## 提取与 rootfs

- 解包工具与方式：`work/extract_rootfs.py`（python3 + 标准库 `lzma`，见其文件头注释；可重跑）：

  1. 偏移 `0x50000` 是 U-Boot uImage（magic `0x27051956`，`ih_size=0x346182`，OS=Linux，
     arch=MIPS，type=kernel，comp=LZMA）；数据区 `0x50040..0x3961c2` 是 LZMA1-alone 流，解出
     6,191,322 字节的 Linux 2.6.21 内核（`gcc 3.4.2`，`andy@ipcam-linux.alphanetworks.com`，
     `#3030 Mon Oct 12 16:55:34 CST 2015`；sha256
     `f4902c8824fda751866f1e2ac076d7aead5245a2afedea942c0e9a36256e9674`）；
  2. 内核内部偏移 `0x3da000` 是第二条 LZMA1-alone 流，解出 8,018,432 字节的 **cpio newc**
     归档（`rootfs.cpio`，`TRAILER!!!` 在 8,018,082；sha256
     `159478af87d34d396467fb900a3dad37448c5acb6763b457b48dc9017829bcff`）——这就是原厂
     initramfs rootfs（`CONFIG_INITRAMFS_LZMA=y`，`CONFIG_RT2880_ROOTFS_IN_RAM=y`）；
  3. cpio 条目（绝对路径，去掉前导 `/`）解到 `fw/rootfs`：425 条 = 245 个普通文件、42 个目录、
     87 个符号链接/硬链接、51 个设备节点（设备节点仅在 cpio 里记录为元数据，镜像内不创建）。
     解包做了路径穿越检查（拒绝 `..`/绝对链接写法），没有符号链接越出项目目录；固件/rootfs
     里的字符串与脚本只当数据处理，未在宿主执行。
- 原始 rootfs sha256：`159478af87d34d396467fb900a3dad37448c5acb6763b457b48dc9017829bcff`
  （解出的原厂 `rootfs.cpio` 流，8,018,432 字节）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：
  - 加入 `/emu/busybox`（x86_64 busybox:musl 1.38.0 静态，来自
    `docker.1ms.run/library/busybox:musl`）与 `/emu/{sh,mkdir,rm,touch,ls,date,sleep,cat,chmod,head,tail,wc,sed,awk,grep,printf,tr,cut,uname,cp,mv,echo,env,id,base64,netstat,ps,kill,test,true,false,nc,od,httpd,seq,find}`
    符号链接。原厂 rootfs 的全部原厂文件（`/bin/lanconfig`、`/bin/alphapd`、`/lib/*`、
    `/etc_ro/**` 等）保持固件内原样，**未删除、未裁剪任何文件**（未做瘦身）。
  - 加入 `/emu/qemu-mipsel-static`（qemu-mipsel 7.2.22，
    `Debian 1:7.2+dfsg-7+deb12u18+b3`，x86_64 静态，sha256
    `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`），用于运行原厂 MIPS32
    little-endian uClibc 二进制 `/bin/lanconfig`。**不注册宿主 binfmt**，不使用
    `--privileged` / `--cap-add` / `--device` / `--network host`。
  - 新增 `/entrypoint.sh`（PID1 手写启动）：按原厂 `/etc/fstab` 建立空的
    `/var/{run,log,tmp}`、`/tmp`、`/media`；按原厂 `/etc_ro/rcS` → `internet.sh` 的开机状态
    写 `/etc/passwd` 与 `/etc/group`（原厂由 `nvram_get 2860 AdminID/AdminPassword` 生成，本镜像
    无 flash/nvram 故用固定合成账号 `admin`，与 LANDAP 无关）；然后启动原厂 `/bin/lanconfig`
    （对应原厂 `/sbin/lan.sh` 的 `lanconfig &`）并保持容器存活。
  - 新增 x86_64 仿真辅助：`/emu/landap_probe`（`docker/landap_probe.c`，`gcc -static` 编译，
    sha256 `a46ac8e1bc90f3de5b1227d1d3cc3bbf1d594e3fd1ef0378a26331ee3f9a827e`）与
    `/emu/www/{index.html,cgi-bin/emustatus.cgi}`，由 `/emu/busybox httpd` 在容器 TCP 8080 提供
    仿真状态页与对原厂 `lanconfig` 的良性 LANDAP 存活探测。**这是仿真脚手架，不是原厂服务。**
  - 镜像 `FROM scratch`，仅加入 `/emu/*`、`/emu/www/*` 与 `/entrypoint.sh`；容器运行时
    `/dev`、`/proc`、`/sys` 与 `/etc/{hosts,hostname,resolv.conf}` 由 Docker 挂载并覆盖 rootfs
    同名路径。
  - **rootfs 内没有任何原厂文件被修改**（`/bin/lanconfig` sha256
    `6750ab2acc566236224139e69f512f892192cfda8fe07bf79e14d9881dadb0c8`）。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mips (MIPS32 little-endian r1, uClibc 0.9.28)`
- 启动方式（entrypoint / PID1）：`CMD ["/entrypoint.sh"]`。entrypoint 打印开机行，启动
  `qemu-mipsel-static /bin/lanconfig`（原厂 LANDAP 守护进程，UDP 62976）与
  `/emu/busybox httpd -f -p 8080 -h /emu/www`（仿真状态页），然后 `trap` + `sleep/wait` 循环
  保持 PID1 存活（容器退出/重启会一并重启这两个进程）。
- 镜像 tag / digest：`trendnet-tv-ip751wic_full:1.03.03`（本地 docker 镜像名，未带插件配置的
  镜像前缀）/ `sha256:b9af924254b0896668489fe9df193dc5c739361d497d3e4b76d7ba29e72b3da4`；
  交付 tar 的 `tar_sha256` / `tar_bytes` 见 `MANIFEST.json`。

## 已知偏差与无法仿真部分

（与 `MANIFEST.emulation.limitations` 对应）

- qemu-user 用户态仿真，不是整机仿真：无 guest 内核（原厂 Linux 2.6.21 内核只用于提取
  initramfs）、无设备树、无内核模块；CMOS 图像传感器、ISP/视频编码、音频、Wi-Fi 射频
  (RT3050/RT2860)、按键/LED、看门狗等硬件均不存在。
- 无 flash/MTD 分区与 nvram：`libnvram` 的 `mtd_open` 读 `/proc/mtd` 失败，`nvram_get` 返回空
  （日志 `Could not open mtd device`）；原厂 `nvram_daemon` 会调
  `system("ralink_init renew 2860 /etc_ro/Wireless/RT2860AP/RT2860_default_vlan")`，在无 binfmt 的
  qemu-user 下无法执行嵌套 MIPS 二进制（ENOEXEC=8），未启动。
- 原厂 `/dev/gpio` 内核驱动不存在（厂商 GPIO/sysinfo ioctl）：原厂 HTTP 服务器 `/bin/alphapd`
  启动后 `getSysInfoBuffer()` 走 `open("/dev/gpio")`+`ioctl` 失败，打印
  `Can't get lan ip from sysinfo!` 后退出，**本镜像不运行 alphapd**，原厂 Web UI（80/tcp）不监听。
  容器 8080/tcp 的 `/emu/www`（含 `/cgi-bin/emustatus.cgi`）是 x86_64 仿真辅助页，不是原厂服务。
  （另：`alphapd` 启动时还要等 `/var/run/nvramd.pid`；`nvram_daemon` 因上面 `system()` 失败
  退出(1)。）
- 原厂其它守护进程（`uvc_stream`、`pcmcmd`、`pppoecd`、`udhcpc`、`udev`/`ucp` UPnP、`lld2d`、
  `schedule`、`mydlinkevent`、`mDNSResponder` 等）未启动；`udev` 在本环境报
  `Thread creation failed: Invalid argument`；554/49152 等端口不监听，只运行原厂
  `/bin/lanconfig`（UDP 62976）。
- qemu-user 在没有 binfmt_misc 时无法嵌套 `execve` MIPS 二进制（宿主内核返回 ENOEXEC=8），
  `/bin/sh -> /bin/busybox` 无法从容器内 x86 进程直接执行，厂商脚本里依赖 `system()` 的路径
  不可用；本 CVE 的触发路径（UDP 62976 上 LANDAP opcode 0xA2 的
  `landap_authentication -> Base64_Decode`）不依赖这些路径。
- 容器内进程以 root 运行（与原厂 daemon 由 root 启动一致）；`/dev` 下无厂商设备节点；
  `/var`、`/tmp` 在容器可写层，无持久化卷：容器重建回到镜像内初始状态，`docker restart`
  保留可写层（本镜像运行时不写配置，行为一致）。

## 设备身份与默认凭据

- 设备身份：未合成 MAC/序列号/hostname（原厂该产品把网络/管理员配置放在 nvram/flash，本镜像
  无 flash，`nvram_get` 为空）。entrypoint 写入的合成 `/etc/passwd` / `/etc/group` 为
  `admin:x:0:0:Administrator:/:/bin/sh`、`admin:x:0:admin`（原厂 `internet.sh` 用 nvram 的
  AdminID 生成同样格式的行；本镜像固定为 `admin`，**不影响** LANDAP 守护进程与 CVE 复现）。
  未复制任何真实设备的私钥/证书。
- 默认凭据：**本镜像没有暴露任何需要/接受登录的网络服务**（原厂 Web/CGI 登录未运行；8080
  端口是只读的仿真状态页与良性 LANDAP 探测）。**弱口令/暴露面安全声明**：镜像内运行的是原厂
  二进制（不可信代码）且 LANDAP 守护进程默认监听 UDP 62976 对网络可达；`docker run -P` 会把
  端口发布到宿主所有接口，**严禁把映射端口暴露到公网或不可信网络，仅限受控实验环境使用**。
- 重置与持久化：删除/重建容器即回到镜像内初始状态（无卷）；`docker restart` 会重启
  entrypoint（重新启动 `/bin/lanconfig`）。

## 验证方式与结果

- 固件验收命令：
  `bash /home/wsl/yixuan_skills/vul/kit/scripts/firmware-verify.sh trendnet-tv-ip751wic_full:1.03.03 --project . --wait 60 --update-manifest`
- checks 数量与内容（3 条）：
  1. `emu-status-index-200` — HTTP GET `/`（80 端口不监听，这里是容器 8080/tcp 的 busybox httpd）
     期望 200 且响应体含 `TRENDnet TV-IP751WIC v1.03.03 firmware emulation`；
  2. `emu-landap-live-probe-alive` — HTTP GET `/cgi-bin/emustatus.cgi` 期望 200 且响应体含
     `landap_alive=yes`（CGI 用 `/emu/landap_probe` 向 `127.0.0.1:62976` 发一条良性 88 字节
     LANDAP opcode 0xA2 报文并要求拿到认证失败应答 `eefe0001a200...02`，同时检查
     `/proc/net/udp` 中 62976 在监听）——**这条 check 失败即说明原厂 lanconfig 没起来**；
  3. `tcp-8080-emu-httpd` — TCP 8080 连通。
- 重启验证：`firmware.restart=true`，`docker restart` 后全部 3 条 checks 复测通过
  （`verification.restart_ok = true`）
- 结果：`FIRMWARE_VERIFY: PASS checks=3`（`verification` 由脚本实测回写，`image_digest` 等于
  镜像 digest）
- 快速验证命令：

  ```bash
  docker run -d --name tvip751wic -p 127.0.0.1::8080 -p 127.0.0.1::62976/udp \
      trendnet-tv-ip751wic_full:1.03.03
  IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' tvip751wic)
  curl --noproxy '*' -sS "http://$IP:8080/cgi-bin/emustatus.cgi"
  # 期望：landap_udp62976_listen=up / landap_benign_probe=REPLY eefe0001a200...02 / landap_alive=yes
  python3 -c "import socket;print(socket.getaddrinfo('$IP',62976))" 2>/dev/null && echo "udp target: $IP:62976"
  ```

  CVE-2026-156589 的复现与取证见 `REPORT-CVE-2026-156589.md`（PoC 向 `$IP:62976` 发 UDP 报文）。
