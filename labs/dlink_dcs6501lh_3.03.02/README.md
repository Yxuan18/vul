# D-Link DCS-6501LH（DCS6501LHCx）REVC1 固件 V3.03.02 —— qemu-user 仿真镜像 + 漏洞复现合集

本目录是**交付物**：一个跑厂商原版二进制（`aoni_ipc` 等，MIPS32 LE）的 Docker 仿真镜像说明，
以及在该环境里对 NVD 检索 DCS-6501LH 所得 **9 个 CVE 全部 9 条**的复现结果
（CVE-2026-145893 先做，其余 8 条随后补齐）。

## 目录

```
README.md                        本文件（索引导航）
REPORT-CVE-2026-<编号>.md        复现报告：结论、证据、步骤、边界（每条一个）
poc/cve-2026-<编号>.py           PoC（末行 REPRO_VERDICT: PASS|FAIL）
evidence/CVE-2026-<编号>.pcap    真实抓包（dumpcap，一条一个）
evidence/SHA256SUMS              全部 pcap 的校验和（sha256sum -c 可验）
```

镜像 tar（`*-dlink-dcs6501lh-3.03b02.tar` + 同名 `.sha256`）与构建材料（Dockerfile、解包出的
rootfs/JFFS2、原始固件、逆向脚本）按交付规范**不放在本目录**：镜像 tar 在 `/home/kali/ai/` 下，
构建材料归档在 `../dlink_dcs6501lh_3.03.02_build/`。

### 复现结果索引（9/9 PASS）

| CVE | 漏洞（一句话） | 目标端口 | 前置状态 / 配置改动 | 报告 | PoC | PCAP 帧数 |
|---|---|---|---|---|---|---|
| CVE-2026-145893 | StreamProxy `ExecuteOneAccept` Content-Length body 栈溢出 | 7000 | 无（默认配置） | `REPORT-CVE-2026-145893.md` | `poc/cve-2026-145893.py` | 82 |
| CVE-2026-145894 | StreamProxy `GetContentlen` Content-Length 头栈溢出 | 7000 | 无 | `REPORT-CVE-2026-145894.md` | `poc/cve-2026-145894.py` | 24 |
| CVE-2026-145890 | RTSP `RTSPServerParseMessage` 请求头堆越界写 | 554 | 无 | `REPORT-CVE-2026-145890.md` | `poc/cve-2026-145890.py` | 60 |
| CVE-2026-145891 | RTSP Digest `uri` 参数非法 free | 554 | 无 | `REPORT-CVE-2026-145891.md` | `poc/cve-2026-145891.py` | 56 |
| CVE-2026-145892 | RTSP Digest `username` 栈溢出（pc=ra=0x41414141） | 554 | 无 | `REPORT-CVE-2026-145892.md` | `poc/cve-2026-145892.py` | 56 |
| CVE-2026-125079 | 媒体服务硬编码凭据 `admin` / `174250` | 554 | `[Mydlink] oob_switch=1` + 重启（关闭 RTSP LAN 过滤） | `REPORT-CVE-2026-125079.md` | `poc/cve-2026-125079.py` | 30 |
| CVE-2026-151306 | RTSP `User-Agent: Rtp Rtsp Client` 认证绕过 | 554 | `[Mydlink] oob_switch=1` + 重启 | `REPORT-CVE-2026-151306.md` | `poc/cve-2026-151306.py` | 44 |
| CVE-2026-151308 | 生产测试服务缺失认证（读设备口令等） | 8090 | `[Production] Enable=1` + 重启 | `REPORT-CVE-2026-151308.md` | `poc/cve-2026-151308.py` | 66 |
| CVE-2026-113735 | 可预测 root 口令 `MD5("DCS-6501LH-"+MAC)[:8]` + Telnet | 23 | 生产服务 cmd5 写入 root hash（`[Production] Enable=1`）；`/mnt/sd_card/telnet_open` 存在 → 厂商代码 boot 时自动拉起 telnetd（`--privileged` + devpts） | `REPORT-CVE-2026-113735.md` | `poc/cve-2026-113735.py` | 66 |

说明：
- 「前置状态 / 配置改动」是复现时在容器 `/fw/mnt/conf/SystemConfig.ini` 里改的项（改完
  `docker restart`）；默认配置下这些功能/会话不暴露，报告里如实写了。
- 145892 / 145894 另外做了 gdbstub（`qemu-mipsel-static -g 12345`）崩溃点实测：
  SIGSEGV、`pc = ra = 0x41414141`（145893 报告里也有同样的 gdbstub 证据）。
  用到的 GDB RSP 客户端脚本在构建材料里：`../dlink_dcs6501lh_3.03.02_build/scratch/gdb_proof2.py`。
- 145890 / 145891 是 glibc `abort()`（堆检查失败），没有指令指针控制，报告里不宣称 RCE。

---

## 1. 导入镜像

```bash
# tar 文件：*.tar（文件名以 dlink-dcs6501lh-3.03b02.tar 结尾），旁边有 .sha256
sha256sum -c <tar文件>.sha256
docker load -i <tar文件>
# 镜像名不写死，自发现：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '3.03b02' | head -1)
# 本次交付的镜像 id：sha256:4cd4bd2faeed7978eba48db3954ee0396a479732a13334b2f5004444dfca2a1c（257 MB）
docker image inspect "$IMG" --format '{{.Id}}'
```

## 2. 启动

```bash
docker run -d --name dcs6501lh-lab \
    -p 127.0.0.1:1554:554 -p 127.0.0.1:16000:6000 -p 127.0.0.1:17000:7000 \
    "$IMG"
docker logs dcs6501lh-lab        # 等到出现 "listening TCP sockets in the container netns"
docker port dcs6501lh-lab        # 用 -P 启动时端口每次会重新分配，用这个命令查
```

（容器内监听：554 = RTSP（tcp6），6000，7000 = mydlink StreamProxy。
本例用固定映射；用 `-P` 请以 `docker port` 为准。）

### 一键验证

```bash
docker logs dcs6501lh-lab | sed -n '/listening TCP sockets/,$p'
#   应看到 00000000:1770 (6000)、00000000:1B58 (7000)、...:022A (554) 状态 0A (LISTEN)
docker exec dcs6501lh-lab ps aux | grep aoni_ipc      # 进程存活
IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' dcs6501lh-lab)
python3 poc/cve-2026-145893.py --target http://$IP:7000   # 复现 CVE（会打崩 aoni_ipc）
```

- 默认**没有认证/口令**（StreamProxy 是明文 HTTP；RTSP 默认无鉴权）。这是漏洞复现环境，
  严禁暴露公网，只在本机/隔离网络用。

### 各 CVE 的配置状态（复现前按表改，改完 `docker restart`）

| 需要改的项 | SystemConfig.ini 里的行 | 用途 |
|---|---|---|
| `oob_switch=1` | `[Mydlink]` 下 `oob_switch = 0` → `1` | 关闭 RTSP LAN IP 过滤（默认 LAN 访问 `live/profile.*` 得 454）→ 125079、151306 |
| `[Production] Enable=1` | `[Production]` 下 `Enable = 0` → `1` | 开启生产测试服务 TCP 8090 及生产模式相关行为 → 151308、113735 |
| telnetd 自动拉起 | `touch /fw/mnt/sd_card/telnet_open` + `--privileged` 容器启动时挂 devpts/`/dev/ptmx` | 113735 的 telnet 登录（厂商 `mydlink_open_telnet` 只在**该文件存在**时 `socket_system("telnetd &")`，与公告措辞相反） |

### 已知现象（不是镜像坏了）

- 日志里每秒一次 `[pf_ptz_driver_get_run_status:366] ioctl error`（PTZ 电机驱动不在）；
  `ble_hci_dev_init() ERROR`、`Mydlink Agent is not working ... burn the private key`
  —— Ingenic 硬件/BT/密钥在仿真里不存在，不影响各端口监听与漏洞复现。
- chroot 内 `/proc` 是空目录（qemu-user 不能 mount），读 `/proc` 的逻辑全都会失败。
- 触发 `aoni_ipc` 的 SIGSEGV 后，它的信号处理器会让 `socket_system_server` 调 `/sbin/reboot`，
  仿真里 `/proc/jz/watchdog/reset` 不存在，`/sbin/reboot` 报错退出，于是 `aoni_ipc` 直接死掉、
  端口变 refused，容器本身不会重启；`docker restart` 可恢复。
- binfmt_misc 在容器里通常不可用，日志里会有一行说明；qemu-user 自己处理子进程 execve，不影响。
- 抓包注意：PoC 结束后建议等 2 秒再 `capture-pcap.sh stop`（`timeout 2 tail -f /dev/null`），
  否则 `timeout --signal=INT` 包装下的 dumpcap 可能在收到包前就被 INT，报 0 包。

---

## 3. 镜像里有什么 / 怎么跑起来的

- 基础：debian:trixie + `qemu-user-static`（`/usr/local/bin/qemu-mipsel-static`），约 257 MB
- `/fw/` = 从同版本 SD 全量镜像解出的 SquashFS rootfs（原样）
- `/fw/mnt/mtd/` = 解密 OTA 包 `mtd.bin`（JFFS2 userdata：`aoni_ipc`、`socket_system_server`、
  `liblvaudioproc.so.tar.gz` 等）
- `/fw/mydlink/` = 解密 OTA 包 `mydlink.bin`（JFFS2 userdata2）
- `/fw-original/` = 原始固件两个 `.bin` + `aoni_ipc.vendor`（未改动的 `aoni_ipc`）
- `entrypoint.sh`：准备 `/fw/dev` 节点、`/mnt/conf/passwd`，尝试 binfmt_misc，然后
  `chroot /fw /qemu-mipsel-static /bin/busybox sh /lab_boot.sh`，等监听端口出现后把
  `/proc/net/tcp`/`tcp6` 打进 `docker logs`
- `lab_boot.sh`（在 chroot 内，对应设备 `/etc/init.d/rcS` + `/mnt/mtd/boot.sh` 的用户态部分）：
  1. 解 `liblvaudioproc.so.tar.gz` 到 `/tmp/lib`（`/usr/lib/liblvaudioproc.so` 是指向它的符号链接）
  2. `ifconfig lo up`；起 `/mnt/mtd/socket_system_server`
  3. 直接起 `/mnt/mtd/aoni_ipc`（**不**起 `/mnt/mtd/daemon`：它循环跑 `aoni_ipc.sh start`，
     该脚本用 `pgrep` 查 `/proc` 判活；chroot 里 `/proc` 空，`pgrep` 永远说没运行，
     daemon 会重复拉起 aoni_ipc 并在若干次后把 `/mnt/mtd/aoni_ipc` 删掉）

### 3.1 镜像里对 `aoni_ipc` 的一处 4 字节 lab patch（如实说明）

`aoni_ipc` 的 `main()`（0x44b06c）在 Ingenic T31 HAL/ISP 初始化失败时走
`bltz $v0, 0x44b120`（vaddr 0x44b084，文件偏移 0x4b084）→ 打印 `System Hal init error, reboot`
→ `system("reboot")` → 返回 -1。ISP 初始化需要 `/dev/isp-m0`、`/dev/ipu`、`/dev/avpu`、
`/dev/tx-isp` 与厂商内核模块（tx-isp-t31.ko 等），qemu-user 下不可能存在。

镜像构建时把该 `bltz` 指令的 4 个字节改成 `00 00 00 00`（NOP），其余字节未动：
- 原版 `aoni_ipc` sha256 `8f010ddcdf27853e3048971e770611d5261b8caa5f53ce8e6b96393b54a2c559`
  （保留在 `/fw-original/aoni_ipc.vendor`）
- 打过 patch 的 sha256 `0f7c1a265effe86a8b9b240336e7fb8e4d2c27a780ae1c75605698a905bda1b7`
  （构建时有断言：这 4 字节为 0、与 vendor 只差 3 个字节、sha256 相等，否则构建失败）

改完后 `aoni_ipc` 正常走完用户态初始化并**持续运行**（不再 2 秒后 SIGSEGV）。
最初的版本曾因构建里 `printf '\x00...'` 在 dash 下写成了字面 `\x00` 文本（16 字节）导致
SIGSEGV（`s0` 被破坏，`pc=0x44b0ac`），已改用 `dd if=/dev/zero count=4` 并加断言修正。

---

## 4. 漏洞复现摘要（每条的完整证据见各自报告）

- **CVE-2026-145893**：向 TCP 7000 发 `POST` + `Content-Length: 4000` + 1500 字节 `'A'`，
  `ExecuteOneAccept` 把 1024 字节栈缓冲区写穿、saved `$ra` 被覆盖为 `0x41414141`；
  gdbstub 实测 `pc = ra = 0x41414141`，`aoni_ipc` 退出、端口 refused；
  `Content-Length: 64` 对照不崩。
- **CVE-2026-145894**：TCP 7000，请求带 `Content-Type` 头，`Content-Length: ` 行 200 个 `'A'`
  写穿 `GetContentlen` 的 32 字节栈缓冲区；gdbstub 实测 `pc = ra = 0x41414141`。
- **CVE-2026-145890**：TCP 554，`OPTIONS` + 32 个请求头 → 276 字节堆对象越界写，响应状态行
  被堆指针字节覆盖，随后 glibc `double free or corruption` 中止；31 个头的对照返回 200 且存活。
- **CVE-2026-145891**：TCP 554，`TEARDOWN /live/echoshow/video` 的 Digest `uri="/x"`
  （不含 `rtsp://`）→ 非堆指针被 `free()` → glibc `free(): invalid pointer` 中止；
  对照 `uri` 带 `rtsp://` 返回 401 且存活。
- **CVE-2026-145892**：TCP 554，Digest `username` 400 个 `'A'` 覆盖 `ValidateAuthorizationHeader`
  的 saved `$ra`；gdbstub 实测 `pc = ra = 0x41414141`；短用户名对照返回 401 且存活。
- **CVE-2026-125079**：`oob_switch=1` 后，`/live/profile.0` 上无凭据 → 401 挑战，
  `admin`/`111111` → 401，`admin`/`174250`（编译进二进制的回退口令）→ **200 OK**。
- **CVE-2026-151306**：`oob_switch=1` 后，无凭据 + `User-Agent: Rtp Rtsp Client` 的
  PLAY/PAUSE/TEARDOWN 全部 200 OK；普通 UA 同样请求 401。
- **CVE-2026-151308**：`[Production] Enable=1` 后，无凭据连 TCP 8090 发 6 条只读命令，
  拿到 `rtspUrl`（含 `admin:174250`）、`ap_pwd`、版本等；另补测写命令 cmd 14（写 SN）：
  无凭据写 `LAB-SN-0001` → 回读确认并落盘 `SystemConfig.ini` / `DevImportId.ini`。
- **CVE-2026-113735**：`MD5("DCS-6501LH-12:32:45:78:45:22")[:8] = 7b4e9a9a` → crypt hash 与
  设备 `/mnt/conf/passwd` 一致（`8w1qkd5Xyt3BU` / `kTa2qTS9.dSbE` 两个随机 salt 实例均吻合）；
  `/mnt/sd_card/telnet_open` 存在时厂商代码 boot 自行拉起 telnetd（无文件时不起，已实测公告方向写反）；
  Telnet 上 `root`/`7b4e9a9a` 登录成功、`id` 输出 `uid=20803(root)`；错误口令被拒。

---

## 5. 固件与提取（环境来源）

- **用户提供的 OTA 包** `DCS6501LHCx_FW303B02.bin`：7,845,602 B，
  sha256 `cf07d4ff85901ab80e6dfbd2df4857a7555603e2bd0992eeb24865a966c9189d`
  （D-Link 官方 zip `DCS6501LH_REVC_FIRMWARE_303B02.zip` 内的 .bin 与此相同）
  = gzip → tar（`FW.fec.signature` 256 B + `FW.fec.swap` 7,843,856 B 密文）
- **验签**：`openssl dgst -sha512 -verify public.key -signature FW.fec.signature FW.fec.swap`
  → `Verified OK`（`public.key` 取自 JFFS2 的 `/mnt/mtd/public.key`，RSA-2048）
- **解密**（key/iv 从 `aoni_ipc` 的 `fw_upgrade_decode_check_new` @0x4a6280 逆向：
  key 字符串 vaddr 0x6bf7b0 = `B0769FBFD2F68619`，iv vaddr 0x6bf7c4 = `F9A0E5A05330F99A`，
  各 16 个 hex 字符，OpenSSL 命令按 0 字节补齐到 16 字节）：

```bash
openssl enc -d -aes-128-cbc -K B0769FBFD2F68619 -iv F9A0E5A05330F99A -p \
    -in FW.fec.swap -out fw_dec.tar.gz
# tar 内容：dlink_DCS-6501LH_temp.txt, update.sh, u-boot-with-spl.bin,
#           mtd.bin (JFFS2 userdata, 8,126,464 B), mydlink.bin (JFFS2 userdata2, 1,572,864 B)
```

- **rootfs/kernel 来自同版本 SD 全量镜像**：
  `DCS6501LHCx_FW303B02_SD.zip` → `DCS6501LHCx_FW303B02_SD.bin`（16,025,960 B，
  sha256 `fdaf265736eab61ec8b5e4849db6c75129cb5123bdb271603eab191f636b8471`，明文）
  - 0x1F8918：SquashFS 4.0 xz rootfs，4,257,568 B（277 inodes）
  - 0x3BE8C：uImage 内核 `Linux-3.10.14__isvp_swan_1.0__`
  - 0x60893C：JFFS2 userdata
  - u-boot 分区表 `mtdparts=jz_sfc:256k(boot),1792k(kernel),4608k(rootfs),7936k(userdata),1536k(userdata2),256k(userdata3)`
- 提取产物哈希（与公开研究交叉核对一致）：
  `rootfs/bin/busybox` sha256 `aa380fa2ed91caf2c8841c3121492754725ebb7e1df1eb6382d6ec0876f07200`，
  `mnt/mtd/aoni_ipc` sha256 `8f010ddcdf27853e3048971e770611d5261b8caa5f53ce8e6b96393b54a2c559`
- **踩坑**：SD 镜像 userdata 的 JFFS2 里 inode 3 被复用（`aoni_ipc` 之后被
  `client-ca.crt.pem` 覆盖），jefferson 会抽错；解密的 `mtd.bin` 没有复用问题，
  `aoni_ipc` 取自它。

---

## 6. 边界：这个环境不展示什么

- 不是真机：qemu-user 只跑用户态，**没有** Ingenic T31 内核/驱动（avpu.ko、tx-isp-t31.ko、
  audio.ko、sensor_*.ko、aic8800 WiFi/BT），所以 ISP/V4L2/GPIO/sysfs、`/proc/jz/*`、
  `/dev/watchdog`、NAND/MTD 挂载、SD 卡、PTZ 电机都不存在
- `/proc` 在 chroot 内为空；依赖它的逻辑（`pgrep` 等）都不可用
- 各 CVE 的复现都只在 qemu-user 仿真里做过，未在真机验证、未测其它固件版本；
  部分漏洞有前置状态（见上表），默认配置下不一定暴露。
- 145892 / 145893 / 145894 只做到崩溃/指令指针控制，未做 RCE；145890 / 145891 是 glibc abort；
  151308 补测了写命令 cmd 14（写 SN）与 cmd 5（写 MAC），未测重启/复位等破坏性写命令；
  113735 的 telnetd 自动拉起需要 `/mnt/sd_card/telnet_open` 文件（已实测：厂商逻辑是「存在才拉起」，
  与公告「不存在才拉起」相反；无文件时不启动），真机上谁创建该文件未复现。
- RTSP `DESCRIBE`/`SETUP` 取流在仿真里测不成：没有 Ingenic 硬件编码帧 →
  `RTSPAddStreamToSession` 从不调用、会话无 stream → DESCRIBE 400（日志 `No Stream Added to this
  session`）、SETUP 459；RTSP over HTTP 的服务端口在此配置下未启动（GET 554 无响应）。
- 未测 Web 管理界面、录像/云功能、HTTP media CGI（`/ACVS-H264.cgi` 6000/7000）、ONVIF 等。
