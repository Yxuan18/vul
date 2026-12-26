# VULN-mw5360-83-stkof-samba-username —— Netis MW5360 V1.0.1.7563 未授权 smbUsername 栈缓冲区溢出（cscripts samba.sh createSambaAccount）（复现报告）

## 1. 结论

**复现结果：PASS**

- 目标：Netis Systems MW5360 4G LTE Router，固件 V1.0.1.7563
  （镜像 digest `sha256:5c7166bbbf3e0e7c88cf9bd294a8323d1c5148f0be3089709d6fc4891f413ebc`）
- 漏洞：厂商 `/bin/script/*.sh` 全是指向 `/bin/script/cscripts`（MIPS32-LE ELF，173.2 KB）的
  符号链接。`samba.sh` 分支 `call_samba`（0x41de68）在 `smbEnabled==1 && smbAccount==1` 时
  读取 `smbUsername`（oid 0x1ca，32 字节字符串）并调 `createSambaAccount`（0x41dd20）。该
  函数在 0x41dde0 处执行

      sprintf(buf_fp_0x2c, "%s::0:0:%s:/:/bin/sh", username, username);

  `buf` 是位于 `$fp+0x2c` 的 0x28 字节栈缓冲区（到保存的 `$ra` `$fp+0x54` 只有 0x28 字节，
  到保存的参数指针 `$fp+0x58/$fp+0x5c` 只有 0x2c 字节），输出长度 = 2×len(username)+16。
  字段本身允许 31 字节用户名 → 78 字节输出，直接踩坏保存的 `$ra` 与参数指针，进程崩溃
  —— **CWE-121**（Stack-based Buffer Overflow）。
- 入口：未认证 `POST /cgi-bin/skk_set.cgi`，表单
  `smb_set=1&smbEnabled=1&smbAccount=1&smbUsername=base64("A"×31)`（`smbUsername` 是
  type 0x10，表单提交 base64；`smb_set` 动作随后调 `/bin/script/samba.sh`，见 libapmib.so
  的脚本名表）。全程不带 Cookie，`skk_get.cgi?...app=routerState` 返回 `"login_flag":"0"`。
- 证据：
  - `evidence/VULN-mw5360-83-stkof-samba-username.pcap` —— 84 帧，47104 字节，sha256
    `ebb1d89e9fa39c78e37a2afba73f859baa8406966302c0c9feffbe62c57fd785`，
    本次运行 nonce `RV-bfc8fbbb812da721813aa77b`（PCAP 原始字节中出现 4 次，HTTP 请求头
    `X-Repro-Nonce` 携带）
  - `poc/vuln-mw5360-83-stkof-samba-username.py` —— 独立可跑，末行 `REPRO_VERDICT: PASS ...`
  - 本报告
- CVSS 3.1：`AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **7.5 (High)**
  （网络可达、无需认证、无需交互；直接效果是进程崩溃/拒绝服务；被踩的 `$ra` 受攻击者数据
  影响，进一步控制流利用见 §7）

## 2. 前置条件与边界

- **无需认证**：PoC 从始至终不带 Cookie，`skk_get.cgi?...app=routerState` 返回
  `"login_flag":"0"`。`skk_set.cgi` 在默认 MIB 下的未授权可达性与 VULN-mw5360-11、34、36 一致。
- **字段**：`smbUsername` 是 32 字节字符串（mib_table：oid 0x1ca，type 0x10 base64，
  pMib+0x5dbf，size 0x20）。31 字节用户名 base64 后 44 字符，Base64decode→写 MIB 不截断，
  `call_samba` 的 `apmib_get(0x1ca)` 读进 `$fp+0x28` 的 0x20 字节缓冲区后原样进 `sprintf`。
- **门开关**：`call_samba` 先读 `smbEnabled`（oid 0x1c8）与 `smbAccount`（oid 0x1c9），
  两个都为 1 才进 `createSambaAccount`（0x41dfc4/0x41dfdc 分别判断）。同一 POST 一并写入。
- **溢出算术**：`sprintf` 输出 = len(username) + 6（`::0:0:`）+ len(username) + 10
  （`:/:/bin/sh`）= 2L+16，再加结尾 NUL。buf 起于 `$fp+0x2c`，保存的 `$ra` 在
  `$fp+0x54`（偏移 0x28=40）→ L ≥ 12 即覆盖 `$ra` 的最低字节；L ≥ 13 覆盖到参数指针
  （偏移 0x2c=44）。L=31 时写 78 字节，覆盖到 `$fp+0x2c+78=$fp+0x7a`，越过保存的
  `$fp`/`$ra`/参数指针。
- **与 VULN-mw5360-82 的关系**：同一字段、同一函数，但 82 是**命令注入**（`smbpasswd -a -s %s`
  未加引号，13 字节载荷在返回前先执行了 `ls`），83 是**栈缓冲区溢出**（`sprintf` 无长度
  检查，31 字节用户名使进程在进入 shell 命令前就 signal 11）。两者修复点不同（转义 vs 边界
  检查），PoC 与证据各自独立。
- **lab 的 binfmt 限制（lab 特有，必须披露）**：本镜像容器里 vendor `samba.sh`（cscripts 的
  ELF，`e_ident[8]=1`）不能被 `/bin/sh` 直接 exec —— qemu-mipsel 的 binfmt_misc magic 要求
  `e_ident[8]=0`。PoC 因此直接执行同一个厂商脚本：

      docker exec <容器> /hostbin/busybox timeout 12 \
          /qemu-mipsel-static /bin/script/samba.sh

  容器通过 `docker ps --format '{{.Names}} {{.Ports}}'` 按端口反查得到；这是 lab 的
  观测/触发手段，不是攻击面的一部分。
- **影响边界**：本报告只证明栈溢出导致的确定性崩溃（qemu-user 报 `uncaught target signal 11
  (Segmentation fault) - core dumped`）。没有构造控制流 hijack / RCE；在真实设备（有 ASLR）
  上该溢出至少是远程 DoS（守护/cgi 进程被 shell_exec 拉起，崩溃只影响该次脚本执行，但可
  反复触发）。

## 3. 复现环境

- 镜像：`docker images` 自发现 `netis-mw5360:1.0.1.7563`
  （镜像 digest `sha256:5c7166bbbf3e0e7c88cf9bd294a8323d1c5148f0be3089709d6fc4891f413ebc`）
- 固件：Netis MW5360 V1.0.1.7563，`/bin/netis.cgi` sha256
  `2dd2ebf0a577d1d196d2768bbb4f9a2ba6a52bacb23cef6e5729421996c2025f`；
  `/bin/script/samba.sh` → `cscripts`
- 容器启动：

      docker run -itdP --name mw5360_w7d <镜像>
      PORT=$(docker port mw5360_w7d 80/tcp | sed 's/.*://')

- 验证器：`repro-verify.sh`（dumpcap 在 `lo0` 上按 `--capture-port $PORT` 被动抓包）
- 依赖：python3 标准库；docker CLI（lab 内 `docker exec` 触发 `/qemu-mipsel-static`）

## 4. 可重跑步骤

    cd /Users/xuan/SEC/chat/netis_mw5360_1.0.1.7563
    export PATH=/Users/xuan/SEC/chat/netis_mw5360_1.0.1.7563_build/work/bin:$PATH
    docker rm -f mw5360_w7d >/dev/null 2>&1
    IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'netis-mw5360:1\.0\.1\.7563$' | head -1)
    docker run -itdP --name mw5360_w7d "$IMG"
    PORT=$(docker port mw5360_w7d 80/tcp | sed 's/.*://')
    REPRO_NONCE=RV-bfc8fbbb812da721813aa77b \
      python3 poc/vuln-mw5360-83-stkof-samba-username.py --target http://127.0.0.1:$PORT
    bash $KIT/scripts/repro-verify.sh poc/vuln-mw5360-83-stkof-samba-username.py \
      --target http://127.0.0.1:$PORT --cve VULN-mw5360-83-stkof-samba-username \
      --iface lo0 --capture-port $PORT --max-secs 60

## 5. 判定依据

- 静态：
  - `call_samba` 0x41de68：`apmib_get(0x1c8)` 0x41dee0、`apmib_get(0x1c9)` 0x41def4、
    `apmib_get(0x1ca, smbUsername)` 0x41dff0、`apmib_get(0x1cb)` 0x41e004、
    `createSambaAccount` 0x41e01c。
  - `createSambaAccount` 0x41dd20：`sprintf($fp+0x2c, "%s::0:0:%s:/:/bin/sh", username, username)`
    0x41dde0（格式串 0x4293ac）；随后 `RunSystemCmd` 0x41de48 是否到达取决于参数指针是否
    已被踩坏。
  - MIB 描述表（libapmib.so）：oid 0x1ca `smbUsername`，type 0x10，偏移 0x5dbf，size 0x20。
- 动态（本次运行 PCAP 绑定）：
  - 帧数 84，字节数 47104，sha256 `ebb1d89e9fa39c78e37a2afba73f859baa8406966302c0c9feffbe62c57fd785`，
    nonce `RV-bfc8fbbb812da721813aa77b` 在 PCAP 原始字节中出现 4 次。
  - 对照：`smbUsername="smbuser"`（7 字节，2×7+16=30 < 40，不碰 `$ra`）时 `samba.sh` 正常
    结束，输出只有 `nmbd/smbd: not found`，无 signal。
  - `skk_set.cgi` 响应 `["SUCCESS"]`；`skk_get.cgi` 回显
    `"smbUsername":"QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQQ=="`（= base64("A"×31)），
    证明 31 字节值确实写进 oid 0x1ca。
  - 触发后 `docker exec ... /qemu-mipsel-static /bin/script/samba.sh` 输出
    `qemu: uncaught target signal 11 (Segmentation fault) - core dumped`（进程在
    `createSambaAccount` 的 sprintf/返回路径崩溃，未走到 `smbpasswd`）。

## 6. 对照表

| 步骤 | 输入 | 观测 | 结论 |
|---|---|---|---|
| 未认证 | 无 Cookie GET routerState | HTTP 200 `"login_flag":"0"` | 免认证可达 |
| 对照（良性） | `smbUsername=base64("smbuser")` + 跑 samba.sh | 正常结束，无 signal 11 | 7 字节不溢出 |
| 回读 | `smbUsername=base64("A"×31)` 后 skk_get | `"smbUsername":"QUFB…"`（31 字节） | 字段绑定 oid 0x1ca |
| 触发 | 跑 samba.sh | `qemu: uncaught target signal 11 ... core dumped` | 2×31+16=78 字节踩坏栈 → CWE-121 成立 |

## 7. 没测/边界

- 未构造控制流利用：`$ra` 与参数指针的覆盖内容受 `sprintf` 的重复结构（username 出现两次、
  中间固定 `::0:0:`、尾部 `:/:/bin/sh`）与 31 字节上限约束，本轮未尝试在 qemu-user（无
  ASLR）里把它变成 RCE；仅按已观测到的确定性崩溃定级为 High（DoS）。
- 未在真机（非 qemu-user lab）上验证；lab 里 vendor 脚本由 qemu-mipsel-static 直接拉起。
- 未验证真实设备上 `smb_set` 动作是否确实以 `{"/bin/script/samba.sh", NULL}` 形态调
  shell_exec（依赖 libapmib.so 的脚本名表 + skk_set 表项；lab 的 binfmt 限制使该链路无法
  直接观测）。
- 未测试更短（12 字节）用户名的覆盖效果（只覆盖 `$ra` 最低字节）。

## 8. 参考

- 厂商固件 rootfs：`/bin/script/cscripts`（samba.sh → cscripts）
- libapmib.so：MIB 描述表（oid 0x1ca `smbUsername`）与脚本名表（`/bin/script/samba.sh`）
- 插件验证器：`repro-verify.sh`（严格 PASS + nonce 绑定）
