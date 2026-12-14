# CVE-2026-142355 — 分析记录

固件：InHand ER805 V2.0.28（`ER8-V2.0.28.bin`，46,668,540 B）
漏洞：**认证后的 IPsec 配置名命令注入，root 执行**

---

## 公告原文

> InHand Networks ER805 prior to 2.0.30 contains an OS command injection
> vulnerability in the IPsec configuration function that allows authenticated
> attackers to execute arbitrary commands as root. Attackers can place shell
> syntax in an IPsec configuration name, which `ipsecwatcher3` concatenates
> into a command passed to `system()` when the configuration is deleted.

CVSS 4.0 8.6 / CVSS 3.1 7.2。受影响 ER805 < 2.0.30，手上 V2.0.28 在范围内。

---

## 一、固件结构

镜像是一个 **Qualcomm IPQ4029 的 GPT 分区镜像**，22 个分区：

```
1..11    QSEE / APPSBL / ART 等 bootloader 区
12,13    First/Second Kernel      各 64 MiB
14..16   Startup/Factory Config   各 10 MiB
17       Backup                   64 MiB
18,19    Python SDK1/2            各 256 MiB
20       Boot Flag                1 KiB
21       APP                      6.5 GiB
```

**手上这个 46 MB 文件只到 ~91k 扇区（44.5 MiB）**，APP 分区和两个 Kernel 分区
的大部分都不在文件里。`sgdisk` 自己会报：

```
Warning! Disk size is smaller than the main header indicates!
```

所以不可能做全系统启动。能做的是取出 First Kernel 里内嵌的 initramfs：

```
offset 0xd9e5e4   "hsqs", squashfs 4.0, xz, 1 MiB block, 2209 inodes
→ unsquashfs -d extract/rootfs     (32,384,336 B, 展开后 117 MB)
```

这个 rootfs 是固件自己的。`ipsecwatcher3`、`libipc.so`、`libshared.so`、
`strongswan`、`busybox` 全是原件，一行没改。

---

## 二、Sink：地址可复核

`ipsecwatcher3` 是 32-bit ARM EABI5，stripped。`.rodata` vaddr `0x22964`，
file offset `0x12964`（vaddr = fileoff + 0x10000）。

删除分支在 `fcn.00016ff8`（第二个参数为 3 时）：

```
0x17074  add  r2, pc, r2      ; 0x24178  "/etc/ipsec.d/configs/ipsec.%s.conf"
0x1707c  bl   snprintf
0x17084  bl   unlink
0x17094  add  ip, pc, ip      ; 0x23e74  "/etc/ipsec.conf"
0x1709c  add  r2, pc, r2      ; 0x2457c  "sed -i \"/Tunnel: %s/,+1d\" %s"
0x170a8  bl   snprintf        ;  ← 隧道名进第一个 %s，无转义
0x170b0  bl   system          ;  ← 执行
```

**注入条件**：`%s` 落在**双引号之内**，所以 `$(...)` / 反引号**不需要闭合引号**
就能执行：

```
隧道名  x$(id>/tmp/pwned)
生成    sed -i "/Tunnel: x$(id>/tmp/pwned)/,+1d" /etc/ipsec.conf
sh -c  先展开 $(...) → 命令执行
```

`poc/sink-proof.py` 做两件事：从二进制里读这个格式串（不靠引述），
再把注入命令渲染出来并用 `sh -n` 确认 shell 会把它当命令替换解析。

调用链：

```
fcn.00016ff8 (arg2=3, delete)
  ↑ fcn.00017140 (r1=3)
      ↑ fcn.0001fa0c       sdwan 隧道轮询
      ↑ fcn.00017514       "update ipsec tunnels"，配置变更后的统一入口
          ↑ 0x14c0c        IPC 消息分发的状态机
```

---

## 三、入口是 IPC，不是 HTTP

```
HTTP  POST /api/v1/config/update           api_gateway，监听 :80
  │   api_gateway 只是转发
  ▼
IPC   topic "svc/api/v1/ipsec/#"           ipsecwatcher3 订阅（0x2546c）
      "api/v1/ipsec/config/put"            （0x25488）
  ▼
ipsecwatcher3  ipsec_json_parse_basic / _ike_policy / _ipsec_policy / _ike_profile
  │   隧道名字段 "name"（0x24ec4）
  ▼
fcn.00017514 → fcn.0001fa0c → fcn.00017140(3) → fcn.00016ff8 → system()
```

**隧道名在后端没有字符集校验。** 前端 `pPSecEditPage` 的 JS 有
`pattern:/^[0-9a-zA-Z]{1,32}$/`，但那只在浏览器里。后端 `ipsec_json_parse_basic`
不做同样的检查——这就是漏洞成立的原因。

---

## 四、仿真环境：做到了什么

| 项 | 状态 |
|---|---|
| 固件解开、rootfs 提取 | ✅ |
| ARM 二进制执行 | ✅ qemu-user + chroot，`uname -m` → armv7l |
| `/etc` 正确填充 | ✅ 补上 procd 的 `cp -a /op/etc /vola` |
| `ipsecwatcher3` 启动 | ✅ `service[119:243] started`，稳定运行不崩 |
| TIPC 协议栈 | ✅ 加载 `tipc.ko` 后 socket(30,SOCK_RDM) 可用 |
| **TIPC 名字路由** | ❌ **不通**，见下 |
| **端到端命令执行** | ❌ 因上一行 |

### 4.1 两个必须修的环境缺陷（都是环境问题，不是固件行为）

**（a）`/etc` 是空的。** 镜像里 `/etc -> vola/etc`，而 `/vola/etc` 出厂为空；
真正的配置在 `/op/etc`。真机上 procd 的第一件事是 `cp -a /op/etc /vola`
（这句就在 `sbin/init` 的字符串里）。不做这一步，每个守护进程都对着空的
`/etc` 启动，看起来像固件坏了。`tools/lab-setup.sh` 补了。

**（b）宿主机没加载 TIPC。** 固件 IPC 的传输层是 TIPC（不是 Unix socket）：

```
libipc.so  0x436c  mov sb, 0x1e      ; family 30 = AF_TIPC
           0x43bc  mov r1, 4         ; SOCK_RDM
           0x43c4  movt r1, 8        ; | SOCK_CLOEXEC
           0x43e4  bl socket
```

失败时 `ih_ipc_open_ex` 立即返回，`g_my_event_base` 留 NULL，调用方在
`0x12c50` 解引用崩溃（`si_addr=0x9c`）。`syswatcher` 是第一个受害者，
所以整个服务框架起不来。加载 `tipc.ko` 后：

```
之前：ipsecwatcher3 [ER] sync sock(97:Address family not supported by protocol)
      → SIGSEGV
之后：ipsecwatcher3 [IN] service[119:243] started      ← 正常
```

---

## 五、~~卡在哪：TIPC 名字路由不通（实测）~~ —— **此节结论已作废**

> **本节下方原文保留作为反面记录，结论是错的。**
>
> 当时认定"TIPC 名字路由不通，容器里做不了"是**自造的问题**，原因有两个：
>
> 1. **没建 TIPC bearer** → `tipc_own_addr` 一直为空，所以一切发送都报
>    `No route to host (113)`。真机上由系统启动脚本建，仿真里得手动：
>    `tipc bearer enable media udp name eth0 localip <IP>`
> 2. **Python 的 TIPC 地址元组顺序写反了**。CPython 映射 `sockaddr_tipc` 用的是
>    `(atype, type, instance, domain)`，我按 C 结构体的直觉写成了
>    `(atype, scope, type, inst)`。绑得上（bind 不校验语义），但永远收不到。
>
> 正确写法：
> ```python
> s.bind((socket.TIPC_ADDR_NAMESEQ, 4242, 4242, 4242))
> c.connect((socket.TIPC_ADDR_NAME, 4242, 4242, 4242))
> ```
>
> 修掉这两点后：`syswatcher` 拉起全套服务（admind、conf_proc、alarmd、
> netevtd、sdwand、ipsecwatcher3、vpnd、agent、ih_vrrpd、firewall、lqm、
> captive_portal、tunnel、api_gateway），HTTP :80/:443 都活，登录可用，
> **配置下发全链路通**，最终 142355 端到端拿到 uid=0。
>
> 教训：`bind` 成功不代表能用；`No route to host` 先查 bearer 和元组顺序，
> 别急着下"协议栈不可用"的结论。这条已写进
> `~/.claude/references/firmware-emulation-lab.md`。

### 当时的实测记录（保留）

加载 TIPC 之后 bind 是成功的（`qemu-arm -strace` 直接看到）：

```
bind(7,{sa_family=30, sa_data={02,03,77,00,00,00,...}},16) = 0
                                  ↑  ↑  ↑
                                  2  3  0x77=119   (NAME, scope=3, type=119)
```

`tipc nametable show` 里也看得到：

```
Type       Lower      Upper      Scope    Port       Node
119        0          0          node     2023475496 c0a86434
```

**但发不出去。** 三个方向都实测过：

| 谁发给谁 | 结果 |
|---|---|
| watcher 发给兄弟服务（104/118/167/122） | `raw send error(113:No route to host)` |
| 宿主 python 发给 watcher | `No route to host`（scope 0/1/2/3 全试过） |
| 同容器内两个原生 python 互发 | 发送端 `No route to host` |

而且 **`tipc node list` 的 `Node Identity` 是空的**，尽管
`tipc node get address` 返回 `c0a86434`。节点没有真正激活。

还有一处不一致值得记下：**原生进程 bind TIPC 名字会被 EACCES 拒绝**
（`--privileged` + 全部 capabilities 也一样），而 **qemu-user 转发出去的
bind 却成功**。两者对 TIPC 的可见性不一致，这本身就让"进程间通过 TIPC 通信"
在这个组合下不成立。

`bind` 能成、名字表有条目、路由却不通——TIPC 需要至少一个真实的 peer 完成
discovery 才激活节点，容器里没有第二个节点。

---

## 六、结论

**静态层面：漏洞成立且已确证。**
sink 的格式串从二进制里读出（不是引述），注入字符串的位置（双引号内）、
后端缺校验、调用链，都是可复核的。

**动态层面：已达成端到端命令执行（uid 0）。**
TIPC 修好后链路闭合，`PUT /api/v1/config` 的隧道名一路走到
`system("sed -i …")`，注入的 `$( )` 以 root 执行并写入 `/etc`。
三件套见 `REPORT-CVE-2026-142355.md`、`poc/cve_2026_142355.py`、
`evidence/CVE-2026-142355.pcap`。

### 剩下那些 CVE 还缺什么

142355 不需要硬件即可成立；其它条大多卡在**读不到交换芯片**
（`swlib_connect` 打不开 `/dev/switch`），因此没有 VIF/接口列表。
补齐 VIF 是性价比最高的一步：

1. **给 `/dev/switch` 做桩**，或让 `libdsdt.so` 读一份静态端口映射
2. **完整固件镜像**（含 APP 分区与两个 64 MiB Kernel 分区），或
3. **能跑 IPQ4029 的全系统仿真**（QEMU 主线无该 machine model），或
4. **真机**

详见 `REPRO-STATUS-13-CVES.md` 的卡点分析。

### 不建议的做法（说明为什么不）

把 `fcn.00016ff8` 抽出来单测，能证明"拼进 system 的字符串可控"，但那是脱壳
重写，绕过了 IPC 入口，证据强度比静态分析还低，且容易被误读成"复现成功"。
不做——**而且现在也不需要了**，真实入口已经跑通。
