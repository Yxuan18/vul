# 固件拟真镜像说明

本文件面向拿到镜像 / tar 的人，内容与 `MANIFEST.json` 中 `images[]` 的 `role=firmware` 条目
（`firmware` / `emulation` / `checks` / `verification` / `tar_sha256`）一致。

镜像：`<image_prefix>/velop_ln1100_full:1.0.9.216616`（MANIFEST 中 tag 写作
`velop_ln1100_full:1.0.9.216616`），digest
`sha256:c8804b6c8112f0f5bf1787fd22514614e845606cd532b895402c929597bd93d4`，126,252,443 字节。
顶层 tar：`<image_prefix>-velop_ln1100_full-109216616.tar`，130,919,424 字节，sha256
`5146c1899fa203b1ffcb40e038ee376472a23c25b49cbbaaecec35fbd4cd29ad`（校验和以 `MANIFEST.json`
的 `tar_sha256` / `tar_bytes` 为准）。

## 固件来源与校验

- 厂商 / 产品 / 版本：Linksys / Velop LN11（LN1100，平台 `elm`，UI 自称
  "Linksys Velop Micro-Mesh 6"）/ **1.0.9.216616**
- 原厂固件文件名：`FW_LN11_1.0.9.216616_prod.signed.img`
- 固件 sha256：`6416afddd2a27ff2609cd1e867d6d197e8663c8f40955d4cb3ffba982e4fd8a3`
  （40,632,320 字节，HTTP 200，Last-Modified 2025-08-07）
- 获取来源与授权：Linksys 官方固件下载地址
  `https://downloads.linksys.com/support/assets/firmware/FW_LN11_1.0.9.216616_prod.signed.img`
  （厂商公开发布的固件镜像；仅用于本地受控实验环境，再分发须遵守厂商许可）
- 版本回退：无（请求版本 = 实际版本 = 1.0.9.216616，`requested_version: 1.0.9.216616`，
  `fallback: false`）。另有一份 2.0.8.216608 的对照镜像（`velop_ln1100_full:2.0.8.216608`，
  digest `sha256:718dd2fd34b951255616a0a20fcfb6113b857969fce491d0d14e00bd89cfa9bb`）只留在构建
  归档 `linksys_velop_ln1100_1.0.9.216616_build/`，不在 `MANIFEST.images[]` 里，也不是本交付登记的 tar。

## 提取与 rootfs

- 解包工具与方式：UBI 卷解析 `work/ubi_extract.py`（自写：扫描 `UBI#` EC 头，PEB=131072，
  重组 vol-1，输出 `vol-1.bin`）→ `PySquashfsImage 0.9.0`（squashfs 4.0，xz）
  经 `work/extract_rootfs.py` 解出 rootfs（452 目录 / 4,590 文件 / 798 符号链接，保留权限与
  符号链接，跳过设备节点）→ `work/wrap_arm_elfs.py` 做 qemu 包装（见改动集）。固件与解包产物
  全程当**数据**处理，未在宿主执行固件脚本。
- 原始 rootfs sha256：`db656d1c78bed52ceb91b5404754004fe16d3c912663b5e940bd4e917c1dc778`
  （固件 vol-1 squashfs 镜像 `vol-1.bin`，34,029,568 字节）
- 对 rootfs 的改动集（与 `firmware.modifications` 一致）：
  1. 引入 `/emu/qemu-arm-static`（qemu-user 7.2.0，x86_64 静态，sha256
     `9f07762a3cd0f8a199cb5471a92402a4765f8e2fcb7fe91a87ee75da9616a806`）与 `/emu/sh`
     （busybox:musl 静态 sh，作包装脚本解释器）；
  2. 构建期把 rootfs 内全部 ARM ELF 程序（452 个）及指向它们的符号链接（294 个，如 busybox
     applet）替换为 `#!/emu/sh` 包装脚本 `exec /emu/qemu-arm-static -0 <guest-path> <guest-path>.arm "$@"`；
     原 ELF 保留为 `<name>.arm`；共享库与 `/lib/ld-musl-armhf.so.1` 未改动；
  3. 新增 `/entrypoint.sh`（PID1 手写启动脚本：syslogd → `syscfg_create` → `syseventd` →
     `apply_system_defaults` → 合成身份/口令 → 厂商 Lua 生成 `/etc/lighttpd.conf` →
     lighttpd 1.4.39；不执行 `/etc/system/sysinit`、`/etc/system/wait` 与 `/etc/init.d/service_*`
     完整 init）；
  4. syscfg 配置存储使用文件回退 `/tmp/syscfg.db` + SysV shm（设备无 flash 分区时的回退路径），
     不使用 MTD 分区；`/tmp/.htpasswd` 由 entrypoint 用 syscfg 的 `http_admin_password` 生成
     （`admin:admin`，固件 `/etc/system_defaults` 默认值）；
  5. 启动时写入合成 `device::*` 身份：`device::serial_number`、`device::uuid`、`device::mac_addr`
     每次启动随机生成（MAC 使用本地管理前缀 `02:`）；`manufacturerURL` / `deviceType` /
     型号描述 / 硬件版本取自 `/etc/system_defaults`；`fwup_firmware_version` /
     `fwup_firmware_date` 取自 `/etc/version` 与 `/etc/builddate`；
  6. 镜像 `FROM scratch`，仅额外加入 `/emu/sh`、`/emu/qemu-arm-static`、rootfs 与 `/entrypoint.sh`；
     未删除或裁剪 rootfs 内任何文件（不做瘦身）。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`（原厂完整 rootfs + 用户态仿真；**不是**整机/内核级仿真）
- emulation.mode / arch：`qemu-user` / `arm`
- 启动方式（entrypoint / PID1）：`/entrypoint.sh`（`#!/emu/sh`）作为 PID1；初始化并后台拉起
  厂商原版服务（syslogd → `syscfg_create` → `syseventd` → `apply_system_defaults` → 写身份/口令 →
  `/usr/bin/lua /etc/init.d/service_httpd/lighttpd-rainier-conf.lua` 生成 `/etc/lighttpd.conf` →
  `/usr/sbin/lighttpd -f /etc/lighttpd.conf`，含 `/JNAP/` CGI → `/usr/sbin/jnap` 与 `/www/ui/local`
  Web UI），随后以 `sleep` 循环保持容器存活；`docker restart` 会重新执行同一启动流程。
  `EXPOSE 80 443 8080 11161 52000 10000`，`docker run -dP` 即可（不需要 `--privileged`、
  不注册宿主 binfmt、无额外凭据/挂载）。

## 已知偏差与无法仿真部分

（逐条对应 `MANIFEST.emulation.limitations`）
1. qemu-user 用户态仿真，不是整机仿真：无 guest 内核、无设备树、无内核模块（IPQ 平台驱动、
   NSS/ECM、Wi-Fi qca 驱动等无法加载）；
2. 无 MTD/闪存分区（`/dev/mtd*`、syscfg 分区、factory/ART 分区）：syscfg 走 `/tmp` 文件回退；
   `device::serial_number` / `uuid` / `mac_addr` 为每次启动随机合成的本地管理值（MAC 前缀
   `02:`），不是工厂分区数据；
3. 无无线射频与蓝牙 HCI / Bluetopia 协议栈：BLE GATT 服务（btsetup 的 `00002080/2081/2082`）
   无法注册，CVE-2026-156256 的 BLE 链路在本镜像中不可运行；Wi-Fi / WPS / SmartConnect / mesh
   功能不可用（镜像里保留真实的 `/usr/bin/btsetup`、`/usr/bin/btjnap`，但无 HCI 时不能建链）；
4. 不是完整设备 init：只启动 syslogd、syseventd、lighttpd（含 `/JNAP/` CGI 与 Web UI）；
   `/etc/system/sysinit`、`/etc/system/wait`、`/etc/init.d/service_*` 不逐个执行；
5. 网络接口 / raw socket / 多播 / 硬件 ioctl / 看门狗 / 按键 LED 等不可用或未仿真；容器内以
   root 运行；
6. HTTP 80 → HTTPS 308 的 `Location` 用 Host 头端口拼接，`docker -P` 随机端口映射下指向 80 的
   宿主端口；HTTPS 使用固件自带自签证书 `/etc/certs/server.pem`；`firmware-verify.sh` 仅支持
   明文 HTTP，443 端口只做 TCP 连通验证（HTTPS 登录页另用 `curl -k` 单独验证：200 / 16,989 字节）；
7. 默认凭据为固件默认 `admin/admin`（`http_admin_is_default=1`，`smart_mode::mode=0` 出厂未配置
   态）；容器重建或重启后配置与随机身份重置（无持久化卷）。

未覆盖的已知功能缺口：固件升级 / flash 操作（`fwupdate` 等）、SmartConnect 互联、固件
`vol-0`（FDT，未解析）。6 条 CVE 的 PASS/PCAP 证据来自 `role=repro` 镜像
（`velop_ln1100_btsetup:1.0.9.216616`，digest `sha256:81e444d4…`），**不是**在本固件镜像上重跑
所得 —— `cves[].verified_on` 均指向 repro 镜像 digest；本固件镜像用于「真实环境外观」（真实 Web UI /
JNAP / CGI / lighttpd），不承载 BLE 复现结论。

## 设备身份与默认凭据

- NVRAM/MAC/序列号/hostname 生成规则：`device::serial_number` = `LN11` + 随机 9 位大写 hex，
  `device::uuid` = 容器启动时的随机 UUID，`device::mac_addr` = `02:00:` + 随机 3 字节（本地管理
  MAC，首字节 bit1 置位，避免与真实设备冲突）；型号描述 / 硬件版本（`Linksys Velop Micro-Mesh 6`
  / `1.0`）取自 `/etc/system_defaults`；固件版本 / 日期取 `/etc/version`
  （`1.0.9.216616`）与 `/etc/builddate`（`2025-05-15 00:37`）；首次启动为出厂未配置态
  （`smart_mode::mode=0`）。
- 默认凭据：Web UI / JNAP / CGI 均为 **`admin` / `admin`**（固件 `/etc/system_defaults` 的默认
  口令 `http_admin_password`，sha256-crypt；`http_admin_is_default=1`）；JNAP 头
  `X-JNAP-Authorization: Basic YWRtaW46YWRtaW4=`，CGI 用 HTTP Basic `admin:admin`。
  **弱口令警告**：该口令是厂商固件默认值、极易被猜到；`docker run -dP` 会把端口发布到宿主所有
  接口，**严禁把本镜像直接暴露在公网或不可信网络**，仅限本地受控实验环境（必要时用
  `127.0.0.1` 绑定端口）。
- 重置与持久化：无持久化卷。syscfg 存于容器内 `/tmp/syscfg.db`（文件回退）；`docker rm` 重建
  容器或 `docker restart` 后配置与随机身份回到初始值（`admin/admin`、新的 serial/uuid/mac）。

## 验证方式与结果

- 固件验收命令：`scripts/firmware-verify.sh <image_prefix>/velop_ln1100_full:1.0.9.216616 --project . --wait 60 --update-manifest`
  （脚本先核对镜像实际 ID 与 `MANIFEST` 中 firmware 条目 digest 一致，再启动临时容器 `-P`
  按 `checks` 逐条探测，必要时重启复测，最后原子回写 `verification`）。
- checks 数量与内容（12 条，`images[role=firmware].checks`）：
  HTTP：`web-http-redirect`（80 `/` → 308）、`web-ui-11161-index`（11161 `/` → 200，含
  `Linksys Smart Wi-Fi`）、`jnap-get-device-info`（80 `POST /JNAP/` → 200，含
  `"firmwareVersion": "1.0.9.216616"`）、`jnap-check-admin-password-ok`（admin → `"result": "OK"`）、
  `jnap-check-admin-password-wrong`（错口令 → `_ErrorUnauthorized`）、
  `http-smartconnect-8080-forbidden`（8080 `/` → 403）、`http-10000-forbidden`（10000 `/` → 403）、
  `http-52000-redirect`（52000 `/` → 308）；
  TCP：`tcp-https-443`、`tcp-smartconnect-8080`、`tcp-10000`、`tcp-52000`。
- 实测结果：`FIRMWARE_VERIFY: PASS checks=12 manifest=updated`；`verification.checks_total =
  checks_passed = 12`，`verification.results` 12 条全部 `ok:true`，`verified_at =
  2026-12-22T15:42:26Z`，`verification.image_digest` 等于该镜像 digest。
- 重启验证：`firmware.restart=true`，`firmware-verify.sh` 在首轮通过后 `docker restart` 容器并
  重跑全部 12 条 checks，全部通过，`verification.restart_ok = true`（重启会重新分配宿主随机端口，
  脚本每次重新读取 `docker port`；容器内重新生成随机 serial/uuid/mac）。
- 快速验证 URL/命令（tar 恢复后）：
  ```bash
  # 校验 tar（sha256/字节数以 MANIFEST.json 为准）
  sha256sum <image_prefix>-velop_ln1100_full-109216616.tar
  # 130919424 bytes, sha256 5146c1899fa203b1ffcb40e038ee376472a23c25b49cbbaaecec35fbd4cd29ad
  docker load -i <image_prefix>-velop_ln1100_full-109216616.tar
  docker run -dP --name velop-full <image_prefix>/velop_ln1100_full:1.0.9.216616
  docker port velop-full
  H=$(docker port velop-full 443/tcp | head -1 | sed 's/.*://')
  curl -sk -o /dev/null -w '%{http_code} %{size_download}\n' \
       "https://127.0.0.1:$H/ui/1.0.99.216616/dynamic/login.html"     # 200 16989 <title>Linksys Smart Wi-Fi</title>
  # JNAP（容器 80 端口也可直接 POST /JNAP/）：
  H80=$(docker port velop-full 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' -s -X POST -H 'X-JNAP-Action: http://linksys.com/jnap/core/GetDeviceInfo' \
       -H 'X-JNAP-Authorization: Basic YWRtaW46YWRtaW4=' -H 'Content-Type: application/json' \
       -d '{}' "http://127.0.0.1:$H80/JNAP/" | head -20
  ```
