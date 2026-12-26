# 固件拟真镜像说明

本文件面向拿到镜像/tar 的人；与 `MANIFEST.json` 的 `images[role=firmware]` 中
`firmware` / `emulation` / `checks` / `verification` / `slimming` 字段一致。

## 固件来源与校验

- 厂商 / 产品 / 版本：D-Link / DIR-1260（`DIR_1260_MT7621D_NON4RU`，MT7621D，MIPS32 rel2
  little-endian，uClibc 1.0.38 userland）/ **4.5.2**
- 原厂固件文件名：`2026.06.19-16.06_DIR_1260_MT7621D_NON4RU_4.5.2_release.bin`
  （15,054,697 字节）
- 固件 sha256：`a7455b914543860feb722b982a7afc510d3857575acace4774b7801cd037e3a3`
- 获取来源与授权：D-Link 官方 Russia FTP
  `https://ftp.dlink.ru/pub/Router/DIR-1260/Firmware/2026.06.19-16.06_DIR_1260_MT7621D_NON4RU_4.5.2_release.bin`
  （目录 `/pub/Router/DIR-1260/Firmware/`，2026-06-23，14M）；厂商公开发布的固件，仅用于受控
  环境下的漏洞复现与研究。
- 版本回退：无（`requested_version = 4.5.2`，`fallback = false`；CVE 描述为 “up to 4.5.2”，
  本交付锁定该范围上限版本）。

## 提取与 rootfs

- 解包工具与方式：python3 `struct` 解析 → uImage 头在偏移 0（`DIR_1260_MT7621D`，MIPS32-LE
  内核镜像 3,395,960 字节）→ SquashFS 4.0（xz，block 524288）在偏移 **3407872**，
  `bytes_used = 11646778`；切出原厂 squashfs 字节段并计算 sha256 =
  `e5a406e788c2380ff9d5d664499366103536e70ceb8f9ffa7728b430a02eff12`（`firmware.rootfs_sha256`）；
  再用 PySquashfsImage 解出 rootfs（543 目录、1917 文件、287 符号链接；137 个设备节点未创建；
  0 个越出解包根的符号链接）。解包脚本在构建期 `tools/extract_rootfs.py`（已随 `_build` 归档，
  不随交付保留）。
- 解包根一致性：重新解包一遍与镜像内 `/` 原始 rootfs 做 `diff -r --no-dereference`，0 字节差异；
  提取内容的确定性哈希（路径+内容/链接目标排序后 sha256）= `82c8cd2647b642d63daa9820cf134f543bf688acd5070c0f69f557c35baf990a`。
- 对 rootfs 的改动集（与 `firmware.modifications` 一致；**原厂 rootfs 未被修改/裁剪/删除**）：

  1. 加入 `/emu/qemu-mipsel-static`（qemu-mipsel 7.2.22，Debian `1:7.2+dfsg-7+deb12u18+b3`，
     x86_64 静态，sha256 `695eaf6c502c7e6615199dd8e01979ee43c04f2d74d08bb4eb3534630e56f5ff`），
     用于在 qemu-user 下运行未修改的 MIPS32-LE 原厂二进制 `/usr/sbin/deuteron` 与
     `/usr/sbin/anweb`；不注册宿主 binfmt_misc，不申请 `--privileged` / `--cap-add` / `--device` /
     `--network host`。
  2. 加入 `/emu/busybox`（x86_64 busybox 1.35.0 静态，Debian `1:1.35.0-4+deb12u1+b1`，
     sha256 `3d9f2889d6782537624a4e1a10e68a2ddd53e0ee8bac02676f27308f42ec6bf6`）作为容器 shell /
     entrypoint 工具；不替换任何原厂文件。
  3. 加入 `/entrypoint.sh`（PID1）：清空并重建 `/tmp` 目录骨架（原厂 rootfs 的 `/var -> /tmp/var`，
     `/etc/{default,hosts,ppp,resolv.conf.d,...}` 是指向 `/tmp` 的符号链接；真实设备上 `/tmp` 是
     ramfs，容器重启保留 overlay 层，所以启动时先 `rm -rf /tmp/var` 避免残留 pid/flock 让 deuteron
     以 “Another process is already running” 退出），然后以 `/emu/qemu-mipsel-static` 启动未修改的
     `/usr/sbin/deuteron -f`（DMSD/Dsysinit/Dwatcher 三合一，创建 `/var/run/dmsd.sock`）与
     `/usr/sbin/anweb -D -m 80,443s -i 81`（civetweb Web 服务；`/cpe`、`/cpex`、`/login` JSON-RPC
     转发给 DMSD）；不执行原厂 `/sbin/init`、`d_init` 及其 init 脚本，不加载内核模块。
  4. 加入 `/emu/harness/cgi-bin/blocked.cgi`（x86 busybox sh harness 脚本，**不是原厂代码**）与
     `/entrypoint.sh` 启动的 x86 `busybox httpd`（8080/tcp，文档根 `/emu/harness`）：若
     SafeDNS 启用前置文件 `/tmp/safedns_config`（真实设备上由 deuteron 的 safedns 模块写入）不存在，
     则写一份最小合成配置（`{"default_token":12345,"domain":"example.com","iface":"br0","device":{}}`），
     然后 `exec /emu/qemu-mipsel-static /srv/anweb/blocked.cgi`（原厂 SafeDNS 拦截页 CGI）。
     存在原因：MIPS 版 anweb 在 qemu-user 下 fork/exec 目标架构 CGI 会 `Exec format error`
     （嵌套 execve → ENOEXEC，无宿主 binfmt_misc），原厂 anweb 自身请求 `/blocked.cgi` 返回
     HTTP 500；harness 只提供 CGI 环境变量并调用原厂二进制，**响应页面字节全部来自原厂
     `/srv/anweb/blocked.cgi`**。
  5. 镜像 `FROM scratch`：只有 `/` 的原厂 rootfs 加上 `/emu/*`、`/emu/harness/*`、`/entrypoint.sh`；
     `/dev`、`/proc`、`/sys` 与 Docker 提供的 `/etc/hosts` 等由运行时挂载；原厂 rootfs
     （543 目录、1917 文件、287 符号链接）保持原样，未删除、未裁剪任何文件。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `mips (MIPS32 rel2 little-endian, MT7621D, uClibc 1.0.38)`
- 镜像 tag / digest：`dir1260_full:4.5.2` /
  `sha256:71c67ef819bed339079db76c96daa21247fd4ba58856a3b425091149efd58edc`
  （实际仓库名带配置前缀；MANIFEST 的 `tag` 不带前缀，`digest` 为准）
- 启动方式（entrypoint / PID1）：`CMD ["/emu/busybox","sh","/entrypoint.sh"]`。镜像 EXPOSE
  80、443、81、8080；`docker run -P` 会随机映射（`docker port <容器名> 80/tcp` 现查）。
  容器约 3–6 秒后可用。

## 已知偏差与无法仿真部分

（逐条对应 MANIFEST `emulation.limitations`）

- qemu-user 用户态仿真，**不是**整机仿真：无 guest 内核、无设备树、无内核模块
  （MT7621D 无线/交换/NAT/PPPoE/硬件加速不可用）。
- 无 MTD/闪存分区（mtd*、factory、devconf）：配置库用镜像自带的原厂出厂
  `/etc/deuteron/dm.bin`；原厂 `/sbin/init` + `/sbin/d_init` 启动流程不执行，entrypoint 只重建
  `/tmp` 目录骨架。
- 只启动 `/cpe` 路径需要的两个原厂守护进程：`/usr/sbin/deuteron`（DMSD/Dsysinit/Dwatcher）与
  `/usr/sbin/anweb`（civetweb）。tr069、dnsmasq、dropbear、iptables/防火墙、wifi、PPP、USB
  与其它 dsysinit 管理的服务**未启动**。
- qemu-user 下没有真实网络接口/netlink，deuteron 的 device watcher 动作（LinkUp/SSIDChanged 等）
  与防火墙/WAN 配置操作是空操作；`/var/run/dmsd.sock` 上的 DMSD JSON-RPC（`/cpe` 用到）正常。
- 无无线射频、无硬件 ioctl/看门狗/LED；容器内进程以 root 运行；无持久化卷
  （`docker restart` 保留容器 overlay，但 entrypoint 每次启动清空 `/tmp/var`；删除容器重建回到出厂
  `dm.bin` 状态）。
- anweb 在容器内绑定 80、443/tls、81（intercept）、4445 与 SafeDNS intercept 5353/5454；
  `firmware-verify` 只做 80 上的 HTTP 探测与 80/81/443 的 TCP 连通（443 内容、intercept 与
  SafeDNS 端口未验证）。
- 原厂时区文件 `/tmp/localtime` 故意不创建（0 字节的 TZif 文件会触发 deuteron 子进程的 GLib
  `init_zone_from_iana_info` 断言崩溃）；因此日期/时区行为与真机不同。
- anweb 的 CGI 执行路径在 qemu-user 下不可用：原厂 anweb 的 `GET /blocked.cgi` 返回 HTTP 500
  `CGI program "/srv/anweb/blocked.cgi" failed`（`execle(blocked.cgi): Exec format error`）。
  SafeDNS 拦截页因此改成由披露的 harness 暴露（x86 busybox httpd 8080/tcp →
  `/emu/harness/cgi-bin/blocked.cgi` → qemu-mipsel 原厂 `/srv/anweb/blocked.cgi`，配一份合成
  `/tmp/safedns_config`），不是 anweb 自带 CGI 处理器。
- anweb 的 `sysutils` ping/traceroute 的 `popen("/bin/sh -c ...")` 在 qemu-user 下无法执行
  （同样的嵌套 execve ENOEXEC 限制）：`sysutils` 请求能到达 `action_work_handler` 并返回空结果，
  因此 ping/traceroute 与注入命令的输出在本仿真中不可观察。
- `/cpe` 的 `Login` 校验对象是原厂出厂 datamodel（CountryCode RU、Language rus、DeviceName 空）；
  镜像没有合成 NVRAM/MAC/序列号。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：**未合成设备身份**。镜像没有 NVRAM/MTD，也没有改设备配置；
  hostname（固件 `/etc/hostname` = `DIR_1260_MT7621D_NON4RU`）、型号 `DIR-1260`、
  `DeviceID: DIR_1260_MT7621D_NON4RU`、`CountryCode: RU`、`Language: rus` 均为固件出厂值。
- 默认凭据：原厂 rootfs 的 `/etc/shadow` 中 root 与所有账户都是 `*`（无口令哈希）；
  出厂 datamodel 里没有设置管理员口径的 Web 口令，原厂 Web UI 的 `POST /login?` 正常登录流程未
  验证。镜像的 80/tcp 是原厂 anweb（**无认证的 `/cpe` 接口即是 CVE-2026-159295 的漏洞对象**），
  8080/tcp 是 harness（无认证）。**严禁暴露到公网/不可信网络**；`docker run -P` 会把端口发布到
  宿主所有接口，本地验证请显式绑 `127.0.0.1`。
- 重置与持久化：无持久化卷；`docker restart` 后 `/tmp/var` 重建（状态回到初始），删除并重建容器
  回到出厂 `dm.bin`。

## 瘦身审计（slimming）

- profile：`firmware-lossless`；`rootfs_unchanged: true`（只瘦承载层/构建残留，未裁剪原厂 rootfs）
- before_bytes：69,924,925（初始镜像：同一 rootfs/emu/harness/entrypoint + 构建期残留 `/build`
  下的固件 `.bin` 与解包脚本）
- after_bytes：54,866,447（最终镜像：`FROM scratch` + 原厂 rootfs + `/emu/*` + `/emu/harness` +
  `/entrypoint.sh`，去掉 `/build`）
- methods：`scratch-carrier,drop-build-leftovers`
- 审计由 `slim-audit.sh --role firmware --rootfs-unchanged` 在最终镜像 `firmware-verify` 通过后写入；
  `verified_digest` = 镜像 digest。

## 验证方式与结果

- 固件验收命令：`bash "$KIT/scripts/firmware-verify.sh" <镜像名> --project . --wait 60 --update-manifest`
  （`$KIT` = 插件 kit 目录）
- checks（8 条，全部通过，且 `firmware.restart=true` 重启后复测通过）：
  1. `anweb-root-redirect`：GET `/` → 303（重定向到 `/wizard/index-wizard.html`）
  2. `anweb-wizard-page`：GET `/wizard/index-wizard.html` → 200，响应含 `wizardCtrl`
  3. `cpe-getconfig-model`：POST `/cpe`（GetConfig `Device.DeviceInfo.`）→ 200，响应含 `DIR-1260`
  4. `cpe-login-wrong-password`：POST `/cpe`（Login root + 错误口令）→ 200，响应含 `10001`
  5. `blocked-cgi-harness`：GET 8080 `/cgi-bin/blocked.cgi?redirecturl=/portal/index.html`
     → 403，响应含 `getLocation('/portal/index.html')`
  6. `tcp-80` / 7. `tcp-81` / 8. `tcp-443`：TCP 连通
- 最近一次 `FIRMWARE_VERIFY: PASS checks=8`（`verification.verified_at` 见 MANIFEST）。
- 快速验证 URL/命令（容器起后）：
  `curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:<80映射>/wizard/index-wizard.html`
  ；`curl --noproxy '*' -s -X POST -H 'Content-Type: application/json' --data-binary '{"jsonrpc":"2.0","id":1,"method":"GetConfig","params":{"ParameterNames":["Device.DeviceInfo."],"IgnoreAccessError":true}}' http://127.0.0.1:<80映射>/cpe`
- CVE 验证：三条 CVE（CVE-2026-159295 PASS、CVE-2026-159294 PASS、CVE-2026-156215 UNVERIFIED）
  均在本镜像 digest 上验证（`cves[].verified_on`），详见各自 `REPORT-CVE-*.md`。
