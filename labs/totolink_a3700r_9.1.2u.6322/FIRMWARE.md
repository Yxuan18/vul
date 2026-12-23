# 固件拟真镜像说明（TOTOLINK A3700R V9.1.2u.6322_20220609）

> 本文档面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[0].firmware` / `emulation` 字段一致。
> 镜像标签：`totolink_a3700r_full:9.1.2u.6322`；digest：`sha256:00ef17b8959aeaed67fa3b598d3506475108973130f60357746a0afd15aa27ba`
> tar：`totolink_a3700r_full-912u6322.tar`（37,015,040 字节，sha256 `98380c9f5c1caef1aeea20c10c51ddb5518fc2e0b58a00ab51dba1011f90f28d`）

## 固件来源与校验

- 厂商 / 产品 / 版本：TOTOLINK / A3700R / 9.1.2u.6322_20220609
- 原厂固件文件名：`TOTOLINK_A3700R_V9.1.2u.6322_20220609.web`
- 固件 sha256：`626ecf27334aed28bff5d49e5fa719296642aeef4908d990753dbf3e5f088f06`（9,259,468 字节；`.web` 容器内偏移 0x15f29c 起为 7,821,104 字节的 squashfs 4.0 xz rootfs）
- 获取来源与授权：TOTOLINK 台湾支持页 https://www.totolink.tw/support_view/A3700R 的“相關軟體”条目“A3700R 高功率雙頻Giga無線路由器 V9.1.2u.6322_20220609（發佈日期 2023-10-26）”链接到 Google Drive 文件 id `167IEsqV5CRZm1x2tXkgRUaHHlj78boGC`；下载得到 zip 包装（9,165,441 字节，sha256 `037b01bf4090d9acffef2d49dcd1542c2fa7cb12eaadac3c2e948528eaecac0f`），解压后即上面的 `.web`，sha256 与公开分析一致。仅用于授权范围内的漏洞验证与复现。
- 版本回退：无（`requested_version=9.1.2u.6322_20220609`，`version=9.1.2u.6322_20220609`，`fallback=false`）

## 提取与 rootfs

- 解包工具与方式：`work/extract_rootfs.py`（python3 + PySquashfsImage 0.9.0）从 `.web` 偏移 0x15f29c 取 squashfs 4.0（xz）解出 rootfs，共 87 个目录、634 个普通文件、257 个符号链接；无删除、无裁剪。
- 原始 rootfs sha256：`1645390dcd5b5e7a67874981f58e01991dc26c50133deb79ac11e9dd2eb8fa88`（`work/rootfs.squashfs`，7,821,104 字节）
- 对 rootfs 的改动集（与 `MANIFEST.json` `firmware.modifications` 一致）：
  - 新增 `/emu/busybox` 与 `/emu/<applet>` 符号链接（x86_64 busybox:musl 1.38.0 静态）以及 `/emu/qemu-mipsel-static`（qemu-user 7.2，Debian qemu-user-static 7.2+dfsg-7+deb12u18+b3，x86_64 静态，sha256 `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`）；不注册宿主 binfmt，不用 `--privileged`/`--cap-add`/`--device`/`--network host`。
  - 新增 `/lib/libnvram_hook.so`（用 zig 0.17.1 `cc -target mipsel-linux-musleabi` 编译的自由站立 MIPS LE 共享库，sha256 `d8061d15c744aab4f3a9748326e4c202e45db92f1f5286f5ff3df0bb8817ba28`）：导出 `nvram_get_`/`_nvram_set`/`nvram_commit`/`nvram_clear`/`nvram_getall`，以文本文件 `/var/nvram.db`（每行 `name=value`，64 KiB 预算，临时文件 + rename 持久化）替代原厂 `/dev/nvram` 字符设备 ioctl（0x28/0xa）——qemu-user 下没有该设备。
  - 新增 `/nvram_defaults.txt`（942 行 `name=value`，sha256 `ae21b1da2e04dae2a9ae0c12adb9b0442ecdb73bcb5a31c5c3f5a62981fd9f67`）：由 `work/gen_nvram_defaults.py` 从原厂 `/lib/libshared.so` 的出厂默认值表 `router_defaults`（853 项）+ `tables_defaults`（98 项）提取；entrypoint 启动时重置 `/var/nvram.db`，再跑原厂 `/usr/sbin/custom_info_to_nvram /etc_ro/custom.conf` 得到 943 项（`lan_ipaddr=192.168.0.1`、`dhcp_start=192.168.0.2`、`telnet_key_custom=KL@UHeZ0` 等，与设备出厂态一致）。
  - 用 `patchelf --add-needed libnvram_hook.so` 给 5 个用 NVRAM 的原厂二进制的 DT_NEEDED 列表首位加入 `libnvram_hook.so`（该 uClibc 0.9.33.2 的 ld.so 未编译 LD_PRELOAD 支持，只能 DT_NEEDED 预加载），仅改 DT_NEEDED、未改代码：
    - `www/cgi-bin/cstecgi.cgi`：`fbe20976…` → `91690a2c6720b6a843742de0d2035195edcc11cf97e881083103014808166821`
    - `www/cgi-bin/infostat.cgi`：`703668ef…` → `ea044ef58fff715f4678a1086e3bcfd11b138621a15a17733c1bcea730e6bd3a`
    - `sbin/rc`：`051517a1…` → `25dc59add30b8f0b876152e5a249d5b6c1f735b0e8e674f1fb52f4e662abc1b2`
    - `usr/sbin/nvram`：`e353f128…` → `09ef6c3d11c22fe84579c9d89fb4a1b0157bed4ac37280dd96026eca632979ce`
    - `usr/sbin/custom_info_to_nvram`：`d145ba7f…` → `8dbb3443632c07de796152b96473daf54b3e7aa6927b474b9c58cde83abdee7f`
  - 新增 `/entrypoint.sh`（PID1，sha256 `0b26115e3192903799dad706492ea85004f8e793c5abec062acaa651caa4baaf`）：等价原厂 `/sbin/dev_init.sh` + `/sbin/rc` 的用户态部分——重建目录/链接（`/var/{lock,log,run,tmp,state,lib,private,empty}`、`/tmp/rc_notification`、`/tmp/rc_action_incomplete`、`/home/root/.ssh`、`/etc/storage`、`/etc/ssl`、`/etc/Wireless`、`/dev/pts`、`/etc/{ethertypes,protocols,services,shells,profile,ld.so.conf,mtab}`→`/etc_ro/…`、`/home/admin`、`/etc/ld.so.cache`←`/etc_ro/ld.so.cache`、空 `/etc/resolv.conf`），清空 `/tmp/rc_notification/*`、`/tmp/rc_action_incomplete/*`，重置 `/var/nvram.db` 并跑 `custom_info_to_nvram`。
  - 把原厂 `/bin/sh`、`/bin/date` 两个符号链接（原指向 MIPS busybox）改指向 `/emu/busybox`（x86_64）：qemu-user 把 execve 直接交给宿主内核，未注册 binfmt 时 MIPS ELF 不能作为独立进程被 exec，而 vendor CGI 的 `system()`/`popen()` 需要 `date`（如 `action=telnet` 的 date 码校验）、`md5sum` 等 helper。
  - entrypoint 由原厂 `/lighttp/lighttpd.conf` 生成 `/tmp/lighttpd.conf`：把 `cgi.assign` 的解释器从 `""` 改为 `/emu/qemu-mipsel-static`（lighttpd 以“解释器 + 脚本”方式 exec CGI），并追加 `setenv.add-environment = ( "PATH" => "/emu:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" )`，然后启动原厂 `/usr/sbin/lighttpd -f /tmp/lighttpd.conf -D`。
  - entrypoint 的 PID1 最小 rc 通知循环：`trap '' USR1`，每秒扫描 `/tmp/rc_notification/*`（原厂 CGI 的 `notify_rc()` 写该目录并 `kill(1,SIGUSR1)`），对 `restart_telnetd`/`run_telnetd` 运行原厂 applet `/emu/qemu-mipsel-static /sbin/run_telnetd`，其它通知只记录日志；不执行原厂 `/sbin/rc init`。
  - 容器运行时 `/dev`、`/proc`、`/sys` 与 `/etc/{hosts,hostname,resolv.conf}` 由 Docker 挂载覆盖 rootfs 同名路径；镜像 FROM scratch，只额外含 `/emu/*`、`/lib/libnvram_hook.so`、`/nvram_defaults.txt`、`/entrypoint.sh`。

## 仿真方式与保真等级

- fidelity：rootfs-userspace
- emulation.mode / arch：qemu-user / mipsel
- 启动方式（entrypoint / PID1）：`/entrypoint.sh` 为 PID1——初始化目录与 NVRAM，启动原厂 lighttpd 作为子进程（80 端口提供原厂 `/www` 与 `/cgi-bin/*` CGI，CGI 以 `qemu-mipsel-static` 为解释器运行），主循环轮询 rc 通知目录并处理 `restart_telnetd`，同时守护 lighttpd 存活。
- 适用端口：`docker run -p 127.0.0.1:8080:80 -p 127.0.0.1:2323:23 ...`（80 = lighttpd Web/CGI；23 = telnetd，仅在触发后出现）。

## 已知偏差与无法仿真部分

（与 `MANIFEST.json` `emulation.limitations` 对应）
- qemu-user 用户态仿真，不是整机仿真：无 guest 内核、无 MTD/闪存（`/dev/mtd*`、`/dev/nvram` 不存在，NVRAM 由 `libnvram_hook.so` 的文件数据库替代）、无内核模块。
- 无无线射频、无交换机/Wi-Fi 驱动、无 LED/按键、无硬件 ioctl：依赖这些的 handler/rc applet 可能失败或返回默认值；本次复现只涉及 Web CGI 与 rc 通知路径。
- 不执行原厂 `/sbin/rc init` 与 `/sbin/dev_init.sh`：网络接口、路由、DHCP 服务器、无线、防火墙均未启动；仅由 entrypoint 手工重建用户态目录/链接并启动原厂 lighttpd。
- qemu-user 下 execve 直接转给宿主内核（未注册 binfmt_misc），MIPS ELF 不能作为独立进程被 exec：`/bin/sh`、`/bin/date` 指向 x86 busybox，lighttpd 以 `/emu/qemu-mipsel-static` 作为 CGI 解释器，CGI 内 `system()`/`popen()` 调用的 helper 走 `/emu` busybox；`/usr/sbin/lktos_reload` 等原厂 MIPS 可执行文件在 `system()` 下无法真正运行，rc applet 里通过 shell 调 MIPS applet（如 `killall`/`rm`）也会失败（见下）。
- telnetd 路径：原厂 `/sbin/run_telnetd` 执行 `killall`/`rm` 失败（MIPS applet 被 sh 当脚本解析：`line 1: syntax error: unexpected "("`），随后 `execve("/usr/sbin/telnetd")` ENOEXEC 回退到 `/bin/sh`（x86 busybox，argv[0]=telnetd）→ busybox telnetd applet 监听 23 端口，发送的协商字节 `ff fb 01 ff fb 03 ff fd 1f` 与原厂一致，但服务端实现是 x86 busybox telnetd 而非原厂 MIPS binary；telnetd 后的登录认证逻辑未按原厂二进制复现。
- entrypoint 的 rc 通知循环只处理 `restart_telnetd`/`run_telnetd`（其它通知写日志）；原厂 `/sbin/rc` 的 apply-domain/lktos_reload 链路（`/tmp/apply.domain` unix socket 与 apply 服务）未实现，故 `setStaticDhcpRules` 等经 lktos_reload 下发配置的路径只做到 CGI 写入 NVRAM。
- 容器内时区为 UTC（设备为 CST），`action=telnet` 的 `code=date '+%m%d%Y'` 取容器 UTC 日期（PoC 同时尝试本地/UTC 日期）。
- Docker 运行时挂载 `/dev`、`/proc`、`/sys` 与 `/etc/{hosts,hostname,resolv.conf}`，覆盖 rootfs 同名路径；容器重启不清空容器文件系统（`/tmp` 等保留），entrypoint 启动时主动清理 `/tmp/rc_notification/*`、`/tmp/rc_action_incomplete/*` 并重置 NVRAM。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：NVRAM 来自原厂 `libshared.so` 默认值表 + `/etc_ro/custom.conf`（不合成/不写死随机值）；MAC/序列号来自 NVRAM 默认值（无 MTD/factory 分区可读）。
- 默认凭据：Web 管理页 `admin` / `admin`（原厂登录接口 `loginAuth` 明文比对，实测可登录取得 token）；**这是原厂弱默认口令**。本镜像仅限受控实验/隔离网络使用，**严禁把 80/23 端口暴露到公网或不可信网络**（CVE-2026-156605 触发后 23 端口 telnetd 会起来，CVE-2026-156585 等未授权接口会改写设备状态）。
- 重置与持久化：删除并重建容器即回到出厂态（entrypoint 每次启动都重置 `/var/nvram.db` 并清 rc 通知目录）。

## 验证方式与结果

- 固件验收命令：`bash /home/wsl/yixuan_skills/vul/kit/scripts/firmware-verify.sh totolink_a3700r_full:9.1.2u.6322 --project . --wait 60 --update-manifest`
- checks 数量与内容（5 条，全部通过）：`web-index`（GET / → 200 且含 `/login.html`）、`web-login-page`（GET /login.html → 200 且含 `login-box`）、`cgi-initcfg-unauth`（POST `{"topicurl":"getInitCfg"}` → 200 且含 `A3700R`）、`cgi-auth-required`（POST `{"topicurl":"getWanCfg"}` → 200 且含 `token invalid`）、`tcp-80`（连通）。
- 重启验证：`firmware.restart=true` → `docker restart` 后重跑 5 条 checks 全部通过（`verification.restart_ok=true`）；验证结果已由 `firmware-verify.sh --update-manifest` 回写 `MANIFEST.json`（`image_digest` 与镜像 digest 一致）。
- 快速验证 URL/命令：
  ```bash
  docker run -d --name a3700r_test -p 127.0.0.1:8080:80 -p 127.0.0.1:2323:23 totolink_a3700r_full:9.1.2u.6322
  curl --noproxy '*' -s http://127.0.0.1:8080/ | head -c 100            # 跳转 /login.html 的引导页
  curl --noproxy '*' -s -X POST -H 'Content-Type: application/json' \
       --data '{"topicurl":"getInitCfg"}' http://127.0.0.1:8080/cgi-bin/cstecgi.cgi  # => "model": "A3700R"
  curl --noproxy '*' -s -X POST -H 'Content-Type: application/json' \
       --data '{"topicurl":"getWanCfg"}' http://127.0.0.1:8080/cgi-bin/cstecgi.cgi   # => token invalid
  ```
