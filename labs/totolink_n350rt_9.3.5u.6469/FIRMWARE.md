# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：TOTOLINK / N350RT（硬件型号 C8351R / IP04423；MediaTek MT7628NN，
  MIPS32r2 小端，uClibc 0.9.33.2）/ `V9.3.5u.6469_B20251023`
- 官方下载页：`https://www.totolink.vn/product/n350rt.html` → Firmware → `N350RT_V9.3.5u.6469_EN.zip`
  （16,654,052 字节，sha256 `efc24685f47a005f8fb0826ab2d27f98ea4e7577c5c2951cf1a4fc4ed09f9dd0`）
  - zip 内只有一个可执行升级工具：
    `C8351R_N350RT_V9.3.5u.6469_Upgrade_B202603201832.exe`（16,653,834 字节，sha256
    `4c9a214bb217745f49a52062a2267ecb84baa301761449cda5829c54faf99734`，Windows PyInstaller onefile）。
  - 该 exe 的 PyInstaller 归档里嵌着固件本体 `.web`（zlib 流位于 exe 偏移 0x1f340c，解出 3,862,087 字节）：
    `TOTOLINK_C8351R_N350RT_IP04423_MT7628NN_SPI_4M32M_V9.3.5u.6469_B20251023_ALL.web`，
    sha256 `3a1c229b224b6781025b17ed5ebfadbce0e361bffc44cfd0a6e3967178d02ab5`
- 原厂固件 sha256（`MANIFEST.firmware.sha256`）：`3a1c229b224b6781025b17ed5ebfadbce0e361bffc44cfd0a6e3967178d02ab5`
- rootfs sha256（`MANIFEST.firmware.rootfs_sha256`）：`9b3e1b42b0b02735a729902a1bbfee3124536595a37f8ea88cdd2873982b2d23`
  （2,817,815 字节，squashfs 4.0 / xz，位于 `.web` 偏移 0xfef30）
- 授权：公开可下载的厂商固件，仅用于受控环境下的漏洞复现与研究。
- **版本回退（`fallback = true`）**：用户/公告点名的 `9.3.5u.6466_B20250825`（及同包中的
  `9.3.5u.6468_84ad6c0_B20250827_TMP`）已不在官方下载站：下载中心现列 9.3.5u.5812、9.3.5u.6095 与最新的
  9.3.5u.6469 三档；对猜名的 6466/6468 文件直链请求均落回站点 404（HTTP 302）；archive.org 当日不可用，
  公开检索/GitHub 只提到 6466 文件名而无镜像。改用同型号同分支最新可得的 V9.3.5u.6469_B20251023
  （`requested_version = 9.3.5u.6466_B20250825`，`fallback_reason` 见 MANIFEST）。
  三条漏洞代码路径在该版本中经反汇编确认存在并全部动态复现成功（差异见下面“已知偏差”）。

## 提取与 rootfs

- 解包工具与方式：
  - 用 Python 3 `zlib` 扫描 PyInstaller exe，定位并解出 `.web` 固件镜像（3,862,087 字节）；
  - 在 `.web` 中按 `hsqs` 魔数定位 squashfs 4.0（xz）并切出 `rootfs_6469.squashfs`（2,817,815 字节）；
  - 用自写 `work/tools/extract_rootfs.py` + PySquashfsImage 0.9.0 解出：80 个目录、470 个普通文件、
    216 个符号链接（脚本按 squashfs inode 恢复权限位与符号链接目标；无越界链接；不创建设备节点）。
- 对 rootfs 的改动集（与 `firmware.modifications` 一致；**未删除、未裁剪任何原厂文件**，未做瘦身裁包）：

  - 加入 `/emu/busybox`（x86_64 静态 busybox 1.38.0-3+b2，Debian `busybox-static`，sha256
    `7608fb9732b11e9cd0f7cdeaa537ca61a4991907b83b2fdf6fcdcb577f07d932`）与 44 个 `/emu/<applet>` 符号链接
    （sh、ash、mkdir、ls、cat、sed、awk、killall、md5sum 等），以及 `/emu/qemu-mipsel-static`
    （qemu-user 7.2.22，Debian `qemu-user-static` 7.2+dfsg-7+deb12u18+b3，x86_64 静态，sha256
    `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`）。
    `/bin/sh`、`/bin/ash` 符号链接改指向 `/emu/busybox`（MIPS uClibc ELF 在未注册宿主 binfmt 时不能直接
    `execve`；本镜像刻意不在宿主注册 binfmt）。
  - 新增 `/lib/libnvram_hook.so`（自写 freestanding MIPS LE uClibc 兼容共享库，zig 0.17.1
    `cc -target mipsel-linux-musleabi -nostdlib -fPIC -shared -ffreestanding`，sha256
    `25a34661b4a39ab41877af04bd902955c69eaa3a008a648eee6d14eb45d22987`）：实现原 `/lib/libshared.so` 的
    `nvram_get`/`nvram_safe_get`/`nvram_set`/… 符号，把 NVRAM 存在容器本地文件 `/var/nvram.db`（NUL 分隔
    `name=value`），因为原库通过 `/dev/nvram` ioctl（0x28/0x1e/0xa/0x14/0x18）读写物理 flash，容器内没有。
    用 `patchelf --add-needed libnvram_hook.so`（置于首个 `DT_NEEDED`）链入三个原厂二进制：
    `/www/cgi-bin/cstecgi.cgi`（`e518a0b0...` → `c6fd1e97...`）、`/usr/sbin/nvram`（`5c8f4180...` →
    `0e5dbbb1...`）、`/usr/sbin/custom_info_to_nvram`（`2abdb9f6...` → `bffeeddc...`）。
    其它原厂二进制（含 `/usr/sbin/lighttpd`，sha256 `bb0ee32b0933ebd887a21560825215742c78aad7719cf3dd745f854cf7b91bbd`）
    保持原样。
  - 新增 `/nvram_defaults.txt`（12,300 字节，sha256
    `60470bff44c5bebe6ca159d7b14c316b6fa1047677ac799533fb550089a8a983`）：从原厂 `/lib/libshared.so` 的
    `router_defaults` / `tables_defaults` 表提取 734 项出厂 NVRAM 初值，并按 `/etc_ro/custom.conf` +
    `custom_info_to_nvram` 的规则做过定制项替换（等价出厂首启）。关键值：`http_username=admin`、
    `http_passwd=admin`、`lan_ipaddr=192.168.0.1`、`cookie_key=0`、`ntp_server0/1/2` =
    `pool.ntp.org` / `cn.pool.ntp.org` / `europe.pool.ntp.org`。容器每次启动复制到 `/var/nvram.db`。
  - 新增 `/entrypoint.sh`（PID1，1,656 字节，sha256
    `ee3d789089676df17f7a5edd33ed4dde7ca938190209dd10ec3c2bd3da620e2d`）：创建厂商 init 脚本会建的
    `/var/{lock,run,log,tmp,lib,lib/misc,state,private,empty,spool,locks}` 与 `/tmp/{var,hashes,modem,ppp,rc_notification,rc_action_incomplete}`、
    `/home/root`、`/etc/{ssl,storage,Wireless}`；把 `/etc_ro/{ethertypes,protocols,services,shells,profile,ld.so.conf,mdev.conf}`
    软链到 `/etc/` 并拷贝 `/etc_ro/ld.so.cache`；软链 `/etc/mtab → /proc/mounts`；复制 `/nvram_defaults.txt`
    到 `/var/nvram.db`；`rm -f /var/kkkkkk`；照原厂 `/lighttp/lighttpd.conf` 生成 `/tmp/lighttpd.conf`
    （只改 `cgi.assign` 为 `/emu/qemu-mipsel-static`、`.cgi` 走 qemu、`.sh` 走 `/emu/busybox`，并追加
    `setenv.add-environment` 的 PATH）；最后
    `exec /emu/qemu-mipsel-static /usr/sbin/lighttpd -D -f /tmp/lighttpd.conf`（监听 80）。
  - 镜像 `FROM scratch`，仅加入 `/emu/*`、`/lib/libnvram_hook.so`、`/nvram_defaults.txt`、`/entrypoint.sh`
    （Dockerfile 另有 `EXPOSE 80`，供 `docker run -P` 映射端口）。容器运行时 `/dev`、`/proc`、`/sys` 与
    `/etc/{hosts,hostname,resolv.conf}` 由 Docker 挂载并覆盖 rootfs 同名路径。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mipsel`
- 启动方式（entrypoint / PID1）：`CMD ["/entrypoint.sh"]`，脚本准备完环境后 `exec` qemu-user 运行原厂
  `/usr/sbin/lighttpd -D -f /tmp/lighttpd.conf`（进程即 PID1，容器退出即服务停止）；lighttpd 按原厂配置以
  CGI 方式启动 `/www/cgi-bin/cstecgi.cgi`（同样经 qemu-user）。容器内 80/tcp（`docker run -P` 随机映射到宿主；
  本流程测试固定用 `-p 127.0.0.1:18100:80`）。
- 镜像 tag / digest：`n350rt_full:9.3.5u.6469`（完整标签带插件配置的镜像前缀）/
  `sha256:fe9ec9c4455e1f2bc11bf643fbeba02e8d089ff9f04c342423ee66991c45bced`；
  交付 tar `n350rt_full-935u6469.tar` 的 `tar_sha256` / `tar_bytes` 见 `MANIFEST.json`。
- 一键启动与端口：见 `README.md`。

## 已知偏差与无法仿真部分

（逐条对应 MANIFEST `emulation.limitations`）

- qemu-user 用户态仿真，**不是整机仿真**：无 guest 内核、无 bootloader、无设备树、无 MT7628NN 平台/
  交换机/无线/USB 驱动与内核模块。
- 无 MTD flash 与 `/dev/nvram`：NVRAM 由 `/lib/libnvram_hook.so` 以容器本地文件 `/var/nvram.db` 模拟，
  初值为 libshared 出厂表 + custom.conf 规则还原的 734 项（等价出厂首启）。在设备上 NVRAM 持久于 flash，
  容器内为文件、跨容器重建不保留。
- 只启动厂商 Web 栈（`lighttpd` + `cstecgi.cgi`）；`/etc/init.d` 的其它守护进程（udhcpd、dnsmasq、telnetd、
  upnpd、igmp 等）不运行，网络/接口/流量统计类 handler 可能失败或返回默认值；本次复现涉及的
  dispatcher / NVRAM handler 不受影响。
- 无射频、无以太端口、无硬件 ioctl/看门狗/LED：`portLinkStatus`、uptime 等为容器/宿主派生值
  （uptime 取自容器 `/proc/uptime`）。
- Docker 挂载 `/dev`、`/proc`、`/sys` 与 `/etc/{hosts,hostname,resolv.conf}` 覆盖 rootfs 同名路径；
  进程以 root 运行在容器内。
- 原厂 `/lighttp/lighttpd.conf` 在镜像内不改，运行时由 entrypoint 复制/改写为 `/tmp/lighttpd.conf`
  （仅 CGI 启动器与 PATH 适配 qemu-user）。
- 无持久化：`/var`、`/tmp` 都在容器内；每次启动重建 `/var/nvram.db` 并删除 `/var/kkkkkk`，状态回到出厂
  （CVE-2026-158535 的链因此从出厂 `admin/admin` 开始、用 `setPasswordCfg` 置空口令进入空口令态）。
- 厂商 `notify_rc()` 会写 `/tmp/rc_notification/*` 并给 PID 1 发 SIGUSR1，导致模拟的 lighttpd 做 graceful
  自重启（日志 `graceful shutdown started` → `server started`）；PoC 有重试容忍。
- 与 6466 的差异（版本回退附带）：6469 出厂 `http_passwd = admin`（非空），因此 CVE-2026-158535 的
  `/var/kkkkkk` 需要先把口令置空才建立（见报告 §2）；CVE-2026-158533 的 `loginAuth` 栈布局比 gist 记的
  36 字节缓冲大（PoC 用 600 字节覆盖保存的 `ra`）；CVE-2026-158534 的 `getNtpCfg` 缓冲反汇编为 128 字节
  （gist 记 132 字节）。
- 弱默认口令 `admin/admin`：镜像只发布在 `127.0.0.1`。**严禁把该镜像暴露到公网或任何不可信网络。**

## 验证方式

```bash
docker load -i n350rt_full-935u6469.tar
docker run -d --name n350rt_emul -p 127.0.0.1:18100:80 n350rt_full:9.3.5u.6469
bash "$KIT/scripts/firmware-verify.sh" n350rt_full:9.3.5u.6469 --project . --wait 90 --update-manifest
```

- 该命令用 `docker run -itdP` 起临时容器（依赖 Dockerfile 的 `EXPOSE 80`），核对容器镜像 ID 与 MANIFEST
  `digest` 一致，按 `MANIFEST.images[0].checks` 逐条 HTTP/TCP 探测，并在 `firmware.restart = true` 时
  `docker restart` 后复测；实测末行：`FIRMWARE_VERIFY: PASS checks=6 manifest=updated`，
  `verification.restart_ok = true`。
- 6 条 checks：`GET /`（200，含 `login.html`）、`GET /login.html`（200，含 `login`）、
  `POST /cgi-bin/cstecgi.cgi {"topicurl":"getLanCfg"}`（200，`token invalid`）、
  `POST {"topicurl":"getInitCfg"}`（200，`V9.3.5u.6469`）、
  `POST {"topicurl":"getSysStatusCfg"}`（200，`hardModel`）、`tcp-80`。
- 每条漏洞的最终判定用 `repro-verify.sh`（一体化抓包 + nonce 绑定），见各 `REPORT-CVE-*.md`。
- 手动探活：`curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18100/` 应为 200；
  `curl --noproxy '*' -sS -H 'Content-Type: application/json' -d '{"topicurl":"getSysStatusCfg"}' http://127.0.0.1:18100/cgi-bin/cstecgi.cgi`
  应返回含 `"model": "N350RT"`、`"fmVersion": "V9.3.5u.6469"` 的 JSON。
