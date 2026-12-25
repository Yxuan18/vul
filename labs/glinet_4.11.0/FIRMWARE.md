# 固件拟真镜像说明

> 本文件面向拿到镜像/tar 的人；与 MANIFEST.json 的 `image.firmware` / `image.emulation` 字段一致。
> 镜像不是整机仿真，只做原厂 rootfs 的用户态仿真（`rootfs-userspace` / `qemu-user`），已知缺口逐条列在下面。

## 固件来源与校验

- 厂商 / 产品 / 版本：GL.iNet / GL-MT3000（Astra Dual-Band Wi-Fi 6 Travel Router）/ 4.11.0（release3, 编译时间 2026-09-24）
- 原厂固件文件名：`mt3000-4.11.0_release3-1147-0924-1790238340.tar`（sysupgrade tar，内含
  `sysupgrade-glinet_gl-mt3000/{CONTROL,kernel,root}`）
- 固件 sha256：`7f0cf627d6ad778c11ae0fefe668ac3c6eedd3164f6c215281649b2656afcc0e`
  （同版本 `.img` 为 `377f918aba31263b61165a355148c22d0b951a9944ee19eb24f20547644563d1`，未用于本镜像）
- 获取来源与授权：GL.iNet 官方下载站，链接来自官方 firmware API
  （`https://firmware-api.gl-inet.com/cloud-api/model/info?model=mt3000` 的 RELEASE 条目）：
  `https://fw.gl-inet.com/firmware/mt3000/release/mt3000-4.11.0_release3-1147-0924-1790238340.tar`
  公开固件，仅用于漏洞复现研究；固件与解包结果按不可信数据处理，未在宿主执行其中任何脚本。
- 版本回退：无（请求 4.11.0，拿到 4.11.0；`fallback: false`）
- 选择 4.11.0 的依据：厂商 4.11.2 release note 写明修复 `vdb-submit-1112997`（对应 CVE-2026-156901），
  4.11.0 / 4.11.1 为受影响版本区间。

## 提取与 rootfs

- 解包工具与方式：`tar` 解开 sysupgrade 包 → `unsquashfs 4.5.1`（squashfs-tools 1:4.5.1-1, Debian bookworm）
  解开 `sysupgrade-glinet_gl-mt3000/root`（squashfs，aarch64）→ 4962 文件 / 279 目录 / 717 符号链接；
  `kernel` 是 FIT 镜像（`0xd00dfeed`），qemu-user 不引导它。符号链接逐条检查，原厂 rootfs 里的绝对/相对
  符号链接均指向 rootfs 内部（无指向项目外的逃逸链接）。
- 原始 rootfs sha256（squashfs 镜像 `root`）：`cc731ef40523100b12fc3228ec607a9727c4b253e33b9a3e030fc71b2f10843c`
- 对 rootfs 的改动集（与 MANIFEST `image.firmware.modifications` 一致）：
  1. 新增 `/usr/bin/qemu-aarch64-static`（QEMU user-mode 7.2.22，x86_64 静态，
     sha256 `4f55e2e88dc05dc0f619562d5795b8eb25ed2ad2547504fb4835207a6911c350`）——
     在 x86_64 容器里跑 aarch64 原厂用户态。
  2. 新增 `/usr/local/lib/lua/5.4/lab/cloud_bridge.lua` —— **LAB** HTTP 桥接：替代 GL.iNet 云 MQTT 传输，
     用固件自带 `/usr/bin/eco`（lua-eco 4.1.10）运行，监听 8080；静态托管原厂 `/www`；并把
     `POST /sys/<model>/<version>/<mac>/command/<feature>/<command>/request` 的 JSON 负载按
     gl-cloud `handle_request()` 的方式派发到厂商原始 `cloud.astrowarp` 模块
     （`g_commands[feature][command](payload)`）。
  3. 新增 `/usr/local/lib/lab/x86_64/busybox`（x86_64 静态 BusyBox 1.35.0，
     sha256 `3d9f2889d6782537624a4e1a10e68a2ddd53e0ee8bac02676f27308f42ec6bf6`）及
     `/usr/local/lib/lab/x86_64/bin/*` applet 链接（id cat echo ls sh ash printf head tail grep sed awk wc
     env printenv whoami hostname uname sleep）—— LAB 垫片，见「已知偏差」里的 binfmt 说明。
  4. 把 `/bin/sh` 符号链接从原厂 aarch64 busybox 改指向上述 LAB x86_64 busybox（原因同上）。
  5. 镜像配置（`docker import --change`）：`ENTRYPOINT /usr/bin/qemu-aarch64-static /usr/bin/eco
     /usr/local/lib/lua/5.4/lab/cloud_bridge.lua`；`ENV PATH=/usr/local/lib/lab/x86_64/bin:...`；
     `EXPOSE 8080/tcp`；`WORKDIR /`。
  6. **没有修改或删除任何厂商文件**：`/usr/local/lib/lua/5.4/cloud/astrowarp.lua`（含
     `commands.astrowarp.virtual_ip_info`）、`cloud/utils.lua`、`/usr/bin/eco`、`/usr/bin/lua5.4`、
     `/www/*`、`/etc/config/*` 与厂商 squashfs 内容逐字节一致。

## 仿真方式与保真等级

- fidelity：`rootfs-userspace`
- emulation.mode / arch：`qemu-user` / `aarch64`
- 启动方式（PID1）：`/usr/bin/qemu-aarch64-static /usr/bin/eco /usr/local/lib/lua/5.4/lab/cloud_bridge.lua`
  （x86_64 qemu 进程作为 PID1，运行 aarch64 原厂 `eco` Lua 运行时与 LAB 桥接；容器 `docker run -itdP` 即可，
  不需要 `--privileged` / `--cap-add` / `--device` / `--network host`，不依赖宿主 binfmt_misc）
- 容器内以 uid 0 运行（等同路由器 root）；端口 8080 由 `-P` 随机发布到宿主。
- 端到端链路：HTTP `POST /sys/.../command/astrowarp/virtual_ip_info/request`（LAB）→
  厂商字节码 `commands.astrowarp.virtual_ip_info(payload)`（原样）→ `os.execute(string.format("iptables -t nat
  -A %s -d %s -j DNAT --to-destination %s", chain, virtualIp, ip))` → `/bin/sh -c` → 注入命令在容器 rootfs
  以 uid 0 执行。

## 已知偏差与无法仿真部分

（逐条与 MANIFEST `image.emulation.limitations` 对应）
- **未引导厂商内核**：qemu-user 仅用户态；MT7981 设备树/kernel、内核模块（mt_wifi、nf_tables/netfilter、
  MPTCP/mptun）、netlink、MTD/NVRAM、无线射频与硬件 ioctl 全部不可用。
- **无 netfilter**：unprivileged 容器里没有 netfilter 权限，漏洞处理器里的 netfilter 命令会失败
  （日志可见），但注入的 shell 命令照常执行，不影响漏洞判定。
- **/proc/gl-hw-info 缺失 → 未运行厂商 gl-cloud 守护进程**：真机设备身份来自 `/proc/gl-hw-info/*`，
  unprivileged 容器无法扩展 procfs；因此 `/usr/bin/gl-cloud`（MQTT 客户端）没有运行，其传输层由 LAB HTTP
  桥接替代（主题布局与派发调用与 gl-cloud 一致）。
- **未连接 GL.iNet 云端**：`api.gl-inet.cn` / `api.goodcloud.xyz` 的 auth 与 TLS MQTT broker 是封闭 SaaS 端点，
  镜像不联系它们；攻击路径用同主题/同负载经 LAB 桥接注入。
- **嵌套 execve 限制（LAB 垫片）**：qemu-user 无法（在无宿主 binfmt_misc 时）嵌套 execve aarch64 二进制，
  因此 `/bin/sh` 与 PATH 前置都是 x86_64 BusyBox。注入 shell 里 shell 内建与垫片 applet（id/cat/echo…）可执行，
  厂商 aarch64 二进制（如 netfilter CLI）在该 shell 内会报 Exec format error（BusyBox ash 回退成当脚本解析 → syntax error）。
- **无 ubusd / procd / oui-httpd / nginx**：只启动 LAB 桥接（托管原厂 `/www` 静态文件 + 云命令端点）。
  没有厂商 Web UI 的登录后端与已认证 RPC；`GET /` 只是原厂静态页（`Admin Panel`）。
- **无硬件外设**：无无线/以太网口、LED、按键、看门狗、GPIO。
- **状态持久化**：容器可写层改动在删除容器后丢失（重建容器即回到出厂 rootfs 状态）；未持久化任何卷。
- **保真等级声明**：rootfs 完整性 = 厂商 squashfs 全量；执行完整性 = 仅用户态仿真，**不是**整机/内核级完整仿真。

## 设备身份与默认凭据

- 合成身份（LAB 桥接内定义）：model=`MT3000`、version=`4.11.0`、mac=`02:00:00:00:00:01`
  （本地管理地址，首字节 bit1 置位，避免与真实设备冲突）；MQTT 主题前缀
  `/sys/MT3000/4.11.0/02:00:00:00:00:01/`。hostname 沿用原厂 `/etc/config/system` 配置（未改）。
- 默认凭据：**无 Web 登录后端**（未运行 oui-httpd/nginx），容器以 uid 0 运行，
  8080 端口的云命令端点**没有认证**（对应漏洞语义：云端命令通道）。
- 重置与持久化：删除容器即重置（无命名卷）；容器内的 `/tmp`、`/www` 写入（例如 PoC 生成的
  `lab_proof_*.txt`）随容器销毁消失。
- **安全声明**：该镜像为受控实验环境，服务无认证、容器为 root。默认 `docker run -P` 会发布到宿主所有接口，
  **严禁暴露到公网或不可信网络**，仅在本机/隔离实验网内使用。

## 验证方式与结果

- 固件验收命令：`bash <kit>/scripts/firmware-verify.sh <镜像> --project . --wait 60 --update-manifest`
  （<kit> 为 vul 插件 kit 目录；<镜像> 是 `docker load` 后 `docker images` 里 `gl-mt3000:4.11.0` 那一行）
- checks 数量与内容：5 条 ——
  1. `vendor-webui-root`：`GET /` 200 且含 `Admin Panel`（原厂 `gl_home.html`）
  2. `vendor-webui-robots`：`GET /robots.txt` 200 且含 `User-agent`（原厂静态文件）
  3. `lab-bridge-health`：`GET /health` 200 且含 `gl-cloud-lab-bridge`
  4. `astrowarp-virtual-ip-info-endpoint`：`POST /sys/MT3000/4.11.0/02:00:00:00:00:01/command/astrowarp/virtual_ip_info/request`
     body `{"astrowarp":{"virtual_ip_info":{"data":[]}}}` → 200 且含 `"code":0`
     （真实调用厂商 `commands.astrowarp.virtual_ip_info`）
  5. `tcp-bridge-8080`：TCP 8080 连通
- 重启验证：`firmware.restart=true`；`firmware-verify.sh` 先跑全部 checks 通过，`docker restart` 后复测仍通过
  （`verification.restart_ok=true`）。
- 实测末行：`FIRMWARE_VERIFY: PASS checks=5 manifest=updated`
- 快速验证 URL/命令：

  ```bash
  docker load -i gl-mt3000_4.11.0_firmware.tar
  IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'gl-mt3000:4.11.0' | head -1)
  docker run -itdP --name gl-mt3000 gl-mt3000:4.11.0
  PORT=$(docker port gl-mt3000 8080/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' "http://127.0.0.1:$PORT/health"
  curl --noproxy '*' "http://127.0.0.1:$PORT/" | head -c 200
  ```

## 复现构建（可重跑）

构建材料不随交付保留（`clean-delivery.sh` 归档到兄弟目录 `<项目>_build/`：`docker/`、`fw/`、`work/`）。
构建步骤：`docker/build-image.sh`（在含 unsquashfs + qemu-user-static + busybox-static 的 builder 容器内运行）
→ 生成 `docker/rootfs.tar` → 宿主机 `docker import --change ...`（命令见该脚本末行与 MANIFEST 改动集）。
反汇编对比可复现：固件 Lua 5.4.7 的字节码头与上游 Lua 5.4.7 有 1 字节差异（`dumpHeader` 不写 LUAC_INT/NUM，
只写 `0x00`），将字节 15 替换为 `int64(0x5678)+double(370.5)` 即可被上游 `luac5.4 -l -l` 读取
（用于读 `cloud/astrowarp.lua` 的 `commands.astrowarp.virtual_ip_info`）。
