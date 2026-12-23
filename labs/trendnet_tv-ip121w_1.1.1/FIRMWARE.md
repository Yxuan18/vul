# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：TRENDnet / TV-IP121W SecurView Wireless Day/Night Internet Camera
  （Hardware A1.xR；ARMv5 little-endian，uClibc 0.9.28 userland）/ 1.1.1 Build 36
- 原厂固件文件名：`FW_TV-IP121W_1.1.1-36_20130325_r1252.pck`（2,689,344 字节；来自官方 zip
  `FW_TV-IP121W_A1(1.1.1.36).zip`，3,199,673 字节）
- 固件 sha256：`9488aae3a562b5a7bd52670d6a3f5cf351343701e1478a4c3e8274355f32768e`
  （zip sha256 `24898c6fb60db19d4414b54f74094d3634532a761c9b7390b183b243e2fca75f`）——
  两个哈希与公开公告 `Zimo-666/cves` 中给出的哈希完全一致
- 获取来源与授权：TRENDnet 官方下载服务器目录
  `https://downloads.trendnet.com/TV-IP121W/Firmware/` →
  `https://downloads.trendnet.com/TV-IP121W/Firmware/FW_TV-IP121W_A1(1.1.1.36).zip`
  （公开可下载的厂商固件，仅用于受控环境下的漏洞复现与研究）
- 版本回退：无（`requested_version = 1.1.1 Build 36`，`fallback = false`）

## 提取与 rootfs

- 解包工具与方式：`.pck` 文件是 ARM 内核（ARM 指令从偏移 0 开始，gzip 内核在 0x7e40）+
  gzip 压缩的 rootfs 流（gzip 头名 `rootfs`，文件偏移 0xa6480，`zlib.decompressobj(16+MAX_WBITS)`）。
  解出 5,550,080 字节的 **Minix v1** 文件系统镜像（superblock 在偏移 0x400，magic `0x138f` =
  30 字符文件名，1024 字节 zone，1824 inode、5420 zone、inode 表在 block 4）。用
  `work/minix_extract.py`（按 Linux `fs/minix` 语义写的最小 Minix v1 读取器：7 直接 + 1 间接 +
  1 双重间接 zone）解出 14 个顶层条目（`/bin`、`/sbin`、`/lib`、`/etc`、`/server`、`/tmp`、
  `/usr`、`/mnt`、`/var`、`/dev`、`/proc` 等）。内核部分未使用。
  - 解包没有越出项目目录的符号链接（`var/{lock,tmp,log,run} -> /tmp` 是固件内部的绝对链接，
    容器内指向容器自己的 /tmp）
- 原始 rootfs sha256：`d5cbbc77cda235d3daf61f94e328a6bdb13c3c98c276b55623bb1030635c043a`
  （解出的 Minix v1 rootfs 镜像，5,550,080 字节）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：
  - 加入 `/emu/busybox` 与 `/emu/{sh,mkdir,rm,touch,ls,date,sleep,cat,chmod,base64,head,wc,sed,awk,grep,tail,id,env,printf,tr,cut,uname,cp,mv,dirname,basename,md5sum,od,dd,true,false}`
    符号链接（x86_64 busybox:musl 静态，来自 `docker.1ms.run/library/busybox:musl`）。原厂 rootfs
    的全部普通文件、符号链接与目录保持固件内原样，**未删除、未裁剪任何文件**（未做瘦身）。
  - 加入 `/emu/qemu-arm-static`（qemu-arm 7.2.0，Debian `1:7.2+dfsg-1~bpo11+2`，x86_64 静态，
    sha256 `9f07762a3cd0f8a199cb5471a92402a4765f8e2fcb7fe91a87ee75da9616a806`），用于运行原厂
    ARM uClibc 二进制 `/server/httpd`。不注册宿主 binfmt，不使用 `--privileged` / `--cap-add` /
    `--device` / `--network host`。
  - 新增 `/entrypoint.sh`（PID1 手写启动）：建立 `/tmp` 等运行目录；直接使用 rootfs 内随固件发布
    的 `/tmp/config`（`usr.ini`、`url.ini`、`httpd.ini` 等，与 `/etc/factory_default.tgz` 逐字节
    一致）作为出厂配置——设备上这一步由 `/etc/rc.d/init.d/initcfg.sh` 的 `/sbin/bkcfg` 从 flash
    分区取出 `/tmp/config.tgz` 再 `tar zxvf` 完成，本镜像无 flash/MTD，故未运行 `bkcfg`；随后
    `cd /server` 并 `exec /emu/qemu-arm-static -0 httpd /server/httpd 80`（对应原厂
    `/etc/rc.d/init.d/http.sh` 的 `cd /server; ./httpd $port`，port 取自 `net.conf` 的
    `Http Port = 80`）。不执行原厂 rcS 的其余守护进程（camsvr、rtspd、ddns、upnp、syslogd 等）。
  - 镜像 `FROM scratch`，仅加入 `/emu/*` 与 `/entrypoint.sh`；容器运行时 `/dev`、`/proc`、`/sys`
    与 `/etc/{hosts,hostname,resolv.conf}` 由 Docker 挂载并覆盖 rootfs 同名路径。
  - **rootfs 内没有任何原厂文件被修改**：`/server/httpd`、`/lib/libweb.so`、`/tmp/config/*`、
    `/etc/factory_default.tgz`、`/server/cgi-bin/**` 均为原厂内容。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `arm (ARMv5 little-endian, uClibc 0.9.28)`
- 启动方式（entrypoint / PID1）：`CMD ["/entrypoint.sh"]`。entrypoint 打印开机行（读
  `/etc/info.conf` 的 Version=1.1.1 Build=36 与 `/tmp/config/usr.ini`），然后
  `exec qemu-arm-static -0 httpd /server/httpd 80`（PID1 即原厂 httpd 进程，容器退出即服务停止）。
  容器内服务监听 80/tcp（`docker run -P` / `-p 127.0.0.1::80` 随机映射到宿主；每次实例不同，
  用 `docker port` 现查）。
- 镜像 tag / digest：`trendnet-tv-ip121w_full:1.1.1.36`（实际 docker 镜像名带插件配置的镜像前缀）/
  `sha256:a10d4798a0636b122102e02292932ceac773422b205945ac1867f1b21a6751cf`；
  交付 tar 的 `tar_sha256` / `tar_bytes` 见 `MANIFEST.json`。

## 已知偏差与无法仿真部分

（与 `MANIFEST.emulation.limitations` 对应）
- qemu-user 用户态仿真，不是整机仿真：无 guest 内核、无设备树、无内核模块；CMOS 图像传感器、
  视频编码、音频、Wi-Fi 射频、按键/LED、看门狗等硬件均不存在。
- 无 flash/MTD 分区：原厂 `initcfg.sh` 用 `/sbin/bkcfg` 从 flash 读取 `/tmp/config.tgz` 再解到
  `/tmp/config`；本镜像直接使用 rootfs 中随固件发布的 `/tmp/config`（内容与
  `/etc/factory_default.tgz` 一致），未运行 `bkcfg`。
- 只启动原厂 Web 服务器 `/server/httpd`（qemu-user 运行）；原厂其它守护进程（camsvr、rtspd、
  ddns、upnp、syslogd 等）未启动，554/16000 等端口不监听。
- qemu-user 在没有 binfmt_misc 时无法嵌套 execve ARM 二进制（宿主内核返回 ENOEXEC=8）：对
  `/cgi/*` 路径，httpd 通过认证与授权后会尝试 execve 原厂 ARM CGI，日志打印
  `[ERROR] execve(...) failed on 8` 并返回 HTTP 404。本镜像未加 CGI 包装层，故原厂 CGI 不能
  实际执行；静态文件与认证/授权判定不受影响。
- 容器内进程以 root 运行（与原厂 httpd 由 root 启动一致）；`/dev` 下无厂商设备节点。
- 无持久化卷：容器重启/重建后 `/tmp` 在容器可写层（重启保留可写层，重建回到镜像内出厂
  `/tmp/config` 状态）。

## 设备身份与默认凭据

- 设备身份：沿用原厂 rootfs 内的 `/etc/hostname`（`pl1029`）、`/etc/hosts` 与
  `/tmp/config/net.conf`（出厂 IP `192.168.10.30/24`、`Http Port = 80`、`RTSP Port = 554` 等）；
  未合成 NVRAM/序列号/MAC（net.conf 出厂无 `mac addr`，原厂 `initcfg.sh` 读 flash 失败即跳过
  `ifconfig hw ether`；本镜像无 flash，故未设置 MAC）。未复制任何真实设备私钥/证书。
- 默认凭据：原厂出厂配置 `/tmp/config/usr.ini` 中两条硬编码 HTTP Basic 账号：
  - `admin` / `admin`（常规管理员，显示在 Web UI）
  - `maker` / `ftvsbannedcode`（隐藏制造账号，`url.ini` 授予 `/maker/`、`/cgi/maker/`、
    `/index.html`；用户管理 UI `user.cgi`/`pwdgrp.cgi`/`user.asp` 不包含该账号）
  以上为固件原样内容（未新增/未改口令）；**仅限受控实验环境，严禁把映射端口暴露到公网或不可信
  网络**。
- 重置与持久化：删除/重建容器即回到镜像内出厂 `/tmp/config` 状态（无卷）；`docker restart`
  保留可写层（本镜像运行时不写配置，行为一致）。

## 验证方式与结果

- 固件验收命令：`bash /home/wsl/yixuan_skills/vul/kit/scripts/firmware-verify.sh
  <镜像> --project . --wait 60 --update-manifest`
- checks 数量与内容：7 条 —— 无凭据 `/index.html` 401（含 `401 Unauthorized` 正文）、
  出厂 admin `admin:admin` 200（含 `rdr.cgi`）、硬编码 maker 账号
  `productmaker:ftvsbannedcode` 200（含 `rdr.cgi`）、maker 凭据访问 admin 专属 `/warn.js` 401、
  无凭据 `/cgi/maker/unittest.cgi` 401、maker 凭据 `/cgi/maker/unittest.cgi` 404（授权通过后
  execve 受 qemu-user 限制）、`tcp 80` 连通
- 重启验证：`firmware.restart=true`，`docker restart` 后全部 7 条 checks 复测通过
  （`verification.restart_ok = true`）
- 结果：`FIRMWARE_VERIFY: PASS checks=7`（`verification` 由脚本实测回写，`image_digest` 等于
  镜像 digest）
- 快速验证命令：

  ```bash
  docker run -d --name tvip121w -p 127.0.0.1::80 trendnet-tv-ip121w_full:1.1.1.36
  PORT=$(docker port tvip121w 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' -sS -o /dev/null -w 'noauth -> %{http_code}\n' "http://127.0.0.1:$PORT/index.html"
  curl --noproxy '*' -sS -o /dev/null -w 'maker  -> %{http_code}\n' \
       -u productmaker:ftvsbannedcode "http://127.0.0.1:$PORT/index.html"
  ```

  期望：`noauth -> 401`，`maker  -> 200`。
