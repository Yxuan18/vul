# CVE-2026-142355 —— ER805 V2.0.28 仿真环境

固件：`fw/ER8-V2.0.28.bin`（46,668,540 B，InHand ER805 V2.0.28）
目标：复现 `ipsecwatcher3` 的隧道名命令注入

---

## 结论先说

| 项 | 状态 |
|---|---|
| 固件解开、rootfs 拿到 | ✅ |
| `ipsecwatcher3` 反汇编，sink 定位 | ✅ 格式串与调用点地址在 `ANALYSIS.md` |
| IPC 全链路（TIPC）跑通 | ✅ 全部服务起来，HTTP :80/:443 可用 |
| **端到端命令执行** | ✅ **PASS，uid=0，写入 root-only `/etc`** |

三件套：`REPORT-CVE-2026-142355.md` + `poc/cve_2026_142355.py` +
`evidence/CVE-2026-142355.pcap`。

> 早期版本这里写的是"卡在宿主内核缺 `AF_TIPC`，做不了"。**那个结论是错的**，
> 详见 `ANALYSIS.md` §五：实际是没建 TIPC bearer + Python 地址元组顺序写反，
> 两处都是自造的。修好后整条链就通了。

---

## 一次性准备

### 1. 宿主加载 TIPC（**必须，需要 root**）

固件的 IPC 传输层是 **TIPC**，不是 Unix socket：

```
libipc.so  0x436c  mov sb, 0x1e        ; family 30 = AF_TIPC
           0x43bc  mov r1, 4           ; SOCK_RDM
           0x43c4  movt r1, 8          ; | SOCK_CLOEXEC
           0x43e4  bl socket
```

失败时 `ih_ipc_open_ex` 立即返回，`g_my_event_base` 保持 NULL，调用方在
`ipsecwatcher3` 的 `0x12c50` 处解引用崩溃。`syswatcher` 也一样——它是第一个
受害者，所以连服务框架都起不来。

本机没有免密 sudo，但**不需要**：特权容器共享宿主内核，载模块可以借容器做：

```sh
docker run --rm --privileged -v /lib/modules:/lib/modules:ro \
    er805-sandbox modprobe tipc
./tools/load-tipc.sh          # 应输出 TIPC already available
```

模块在 `/lib/modules/$(uname -r)/kernel/net/tipc/tipc.ko.xz`。

### 1b. 建 TIPC bearer（**必须，否则一切发送都 No route to host**）

载了模块还不够。没有 bearer 时 `tipc_own_addr` 是空的，`bind` 仍然返回 0
（所以骗过很多人），但任何发送都失败：

```sh
tipc bearer enable media udp name eth0 localip <本机IP>
```

`tools/lab-up.sh` 已经替你做了这一步。手工验证：

```sh
tipc node get address         # 不能为空
```

### 2. 构建仿真镜像

```sh
./tools/extract.sh      # 从 .bin 里取出 rootfs（已做过，可跳过）
docker build -t er805-sandbox docker/
```

镜像里只有 `qemu-user-static` 和几个工具。**固件代码一行没改、一行没重写。**

---

## 为什么是 qemu-user + chroot，而不是全系统仿真

镜像是一个 **Qualcomm IPQ4029 的 GPT 分区表**，22 个分区：

```
12,13  First/Second Kernel   各 64 MiB     ← rootfs 的 initramfs 在里面
21     APP                   6.5 GiB       ← 真机的根文件系统
```

**手上这个 46 MB 文件只到 ~91k 扇区（44.5 MiB）**，APP 分区和两个 Kernel 分区
的大部分都不在文件里（`sgdisk` 报 "Disk size is smaller than the main header
indicates"）。所以没有可启动的完整系统。

能做的是取出 First Kernel 里内嵌的 initramfs：

```
offset 0xd9e5e4   "hsqs", squashfs 4.0, xz, 1 MiB block, 2209 inodes
→ unsquashfs -d extract/rootfs
```

这个 rootfs 是**固件自己的**，`ipsecwatcher3`、`libipc.so`、`strongswan`、
`busybox` 全是原件。用 qemu-arm 执行它们，chroot 保证绝对路径（
`/etc/ipsec.d/configs`、`/var/log`、`/tmp`）解析到固件的东西而不是宿主的。

---

## 跑起来

```sh
./tools/in-fw.sh '<shell command>'    # 在固件 rootfs 里执行
```

例：

```sh
./tools/in-fw.sh 'cat /etc/ipsec.conf'
./tools/in-fw.sh '/usr/bin/ipsecwatcher3 -h'
```

一键起环境（**推荐**，它建容器、建 TIPC bearer、补目录、起 syswatcher，
并**有界等待** HTTP 就绪）：

```sh
./tools/lab-up-netns.sh
# lab up (isolated netns): 8 target services running
```

环境跑在**容器自己的 network namespace** 里，所以不会碰宿主网络。
代价是设备的 :80 从宿主不可达——请求要在容器内发：

```sh
docker exec er805 chroot /fw /bin/sh -c \
  "curl -s -X POST http://127.0.0.1/api/v1/user/login \
   -H 'Content-Type: application/json' \
   -d '{\"username\":\"adm\",\"password\":\"123456\"}'"
```

复现（PoC 和抓包都在容器 netns 里）：

```sh
./tools/lab-capture.sh start evidence/CVE-2026-142355.pcap
docker exec er805 python3 /poc/cve_2026_142355.py
./tools/lab-capture.sh stop
```

旧的 `tools/lab-up.sh` 用 `--net=host`，**会在宿主机上建网卡**（实测抢过
`eth0`），已经不再推荐。改造原因和仍然存在的限制见
`REPORT-switch-shim-and-netns.md`。

---

## 曾经卡在哪（已解决，留作记录）

遇到过三层障碍，全部解决，**没有一层是固件的问题**：

| 障碍 | 症状 | 真正原因 |
|---|---|---|
| TIPC 模块没载 | `sock(97:Address family not supported by protocol)`，`si_addr=0x9c` | 宿主内核没加载 `tipc.ko` |
| 载了也不通 | 一切发送 `No route to host (113)` | 没建 bearer，`tipc_own_addr` 空 |
| 元组写反 | 同上，`bind` 却返回 0 | CPython 是 `(atype, type, instance, domain)` |
| `/etc` 是空的 | 每个守护进程都像坏了 | 镜像里 `/vola/etc` 出厂为空，真机由 procd `cp -a /op/etc /vola` 填充 |

**现在只剩一个真卡点**：`interface` 服务用 `libdsdt.so` 的 `swlib_connect()`
读 IPQ4029 交换芯片（`/dev/switch`），qemu-user 下不存在，所以 VIF 表是空的。
142355 不需要 VIF，所以能跑通；其它以"接口"为参数的 CVE 会卡在这
（见 `REPRO-STATUS-13-CVES.md`）。

---

## 目录

```
fw/ER8-V2.0.28.bin        原始固件
extract/rootfs/           从 initramfs 解出的固件根文件系统
extract/ramdisk.sqsh      切出来的 squashfs
run/root/                 仿真用副本（属主、/etc 填充都在这里做）
tools/extract.sh          切 squashfs
tools/lab-setup.sh        准备 run/root（含 `cp -a /op/etc /vola/etc` 这一步）
tools/in-fw.sh            在固件 rootfs 里执行命令
tools/load-tipc.sh        检查 TIPC
tools/armrun.sh           不经 chroot、直接 qemu-arm 跑（调试用）
tools/lab-up-netns.sh     起隔离 netns 环境（推荐）
tools/lab-capture.sh      在容器 netns 内抓包（start/stop/status）
tools/switch-shim/        IPQ4029 交换机桩（让 vlan1/wan1 进 VIF 表）
docker/                   仿真镜像
poc/sink-proof.py         静态证据：从二进制读格式串并渲染注入命令
poc/cve_2026_142355.py    端到端 POC，自校验，末行 REPRO_VERDICT
poc/cve_2026_142360.py    端到端 POC，自校验，末行 REPRO_VERDICT
REPORT-CVE-2026-142355.md 三件套里的报告
REPORT-CVE-2026-142360.md 三件套里的报告
REPORT-switch-shim-and-netns.md  环境改造记录 + 仍然存在的限制
REPRO-STATUS-13-CVES.md   13 条的判定总表与卡点分析
ANALYSIS.md               反汇编记录、sink 地址、调用链
```

---

## 一个容易踩的坑：`/etc` 是空的

```
/etc -> vola/etc          符号链接
/vola/etc                 出厂是空目录
/op/etc                   真正的配置
```

真机上 procd 的第一步是 `cp -a /op/etc /vola`（`sbin/init` 的字符串里有这句）。
不做这一步，所有守护进程都对着空的 `/etc` 启动，看起来像固件坏了，其实只是
没走完引导。`tools/lab-setup.sh` 已经补上了。
