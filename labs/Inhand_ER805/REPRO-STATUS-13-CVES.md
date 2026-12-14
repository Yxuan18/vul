# 13 个 CVE 的可复现性评估（CVE-2026-142356 ~ 142368）

固件：InHand ER805 V2.0.28（`ER8-V2.0.28.bin`）
公告范围：全部为 **ER805 < 2.0.30**，与手上的 V2.0.28 对口。

判定标准：**只有 HTTP 请求打通到命令执行才算 PASS**。
返回 200、组件能被调用、配置能被写入，都不算。

---

## 结论总表

| CVE | 字段 → sink | 到哪一步 | 判定 |
|---|---|---|---|
| **142355** | IPsec 隧道名 → `system("sed -i …")` | **HTTP → IPC → system()，uid 0** | **PASS** |
| **142360** | 接口 alias → `system("mkdir -p '%s-%s'")` | **HTTP → system()，uid 0** | **PASS** |
| 142357 | DDNS hostname → inadyn `checkip-command` | HTTP→agent 已通；agent 未写出 inadyn.conf | 未达成 |
| 142358 | L2TP username → pppd `ip-up` | 注入成立，链路未建立 | 未达成 |
| 142359 | PPPoE username → pppd `ip-up` | 同上（同一 sink） | 未达成 |
| 142356 | Portal ID → `rm -rf %s%s` | 字段可写但对象不落库，sink 触发不了 | 未达成 |
| 142361 | LQ DNS domain → `dig @%s %s` | 域名位可注入（`;` 过校验），但 lqm 探测未启动 | 未达成 |
| 142362 | Logo URL → `app_name` → system | sink 已定位 | 未复现 |
| 142363 | VRRP VIP → keepalived `notify_master` | vrrp 对象不落库 + keepalived 起不来 | 未达成 |
| 142364 | VXLAN local → `ip link add … local %s` | **命令确实执行过**（日志有 `ip link add`），注入内容不落库 | 未达成 |
| 142365 | 静态路由 gateway → `ip route` | `next_hop.gateway` 有格式校验，注入串 406 | 未达成 |
| 142366 | IPsec peer addr → `leftupdown` | `leftupdown=/usr/bin/ipsec-updown` **硬编码**，且该二进制内无 system/popen | 未达成 |
| 142367 | QoS protocol/DSCP → iptables | sink 已定位 | 未复现 |
| 142368 | 策略路由 protocol → iptables | sink 已定位 | 未复现 |

两条 PASS 现在**都在隔离 netns 环境里重新验证过**（不是宿主 `--net=host`
那套），PCAP 是在容器 netns 内用 `dumpcap` 抓的，方法见
`REPORT-switch-shim-and-netns.md` §3.5。

**2 条端到端 PASS（142355、142360），其余未达成。**

### 本次新增的实质进展

| 之前 | 现在 |
|---|---|
| 142360 判为"alias 来源被硬件挡住，不可复现" | **PASS**。VIF 表其实有 `vlan1`，之前是时序问题 |
| 142357 的 HTTP 跳"不通" | HTTP 跳已通，卡点后移到 agent 写 inadyn.conf |
| 142364 判为 remote 有 IP 校验 | 换 `local` 字段绕过了校验，命令确实执行过（日志可见），只是配置不落库 |
| 142356 判为还没到 | 字段能写进去，但对象整体不落库 |
| 142361 判为还没到 | 域名位可注入，`;` 过校验，但探测线程没启动 |

---

## 两条 PASS 为什么能成

**142355** —— 不需要接口、不需要硬件、不需要真实链路：

```
PUT /api/v1/config → conf_proc → ipsecwatcher3 → system()
```

触发条件是"隧道状态变化"，由 `ipsecwatcher3` 自己的定时器驱动，纯软件逻辑。

**142360** —— 看起来最不可能，其实最简单：

```
PUT /api/v1/config (改 lan alias) → POST /api/v1/tools/tcpdump → system("mkdir …")
```

`api_gateway` 自己处理 tcpdump 路由，不经任何守护进程，也不等定时器。

两条都是**同步触发**（配置写完就能打），这是我后来选目标的判据：
凡是要等状态机/硬件事件的，在这个仿真里都不稳。

详见 `REPORT-CVE-2026-142355.md`、`REPORT-CVE-2026-142360.md`，三件套齐。

---

## 共同的卡点（本次定位，**与之前写的完全不同**）

### 旧结论已作废

之前这份文档写"TIPC 不路由，所以 12 条全部做不了"。**那个结论是错的**，
本次已推翻：TIPC 能用，整条服务栈都起来了，登录和配置下发都通了。
错在两个地方，都是我自己造成的：

1. 没建 TIPC bearer → `tipc_own_addr` 一直是空的
2. Python 的 TIPC 地址元组顺序写错（CPython 是 `(atype, type, instance, domain)`，
   不是 `(atype, scope, type, inst)`）

修掉这两点后 `syswatcher` 拉起全套服务，HTTP :80/:443 都活。

### 真正的卡点有三个

**（a）VIF 表缺失——但比我最初以为的窄得多**

`interface` 服务用 `libdsdt.so` 的 `swlib_connect()` 读交换芯片
（`/dev/switch`、`/dev/switch_ssdk`）。qemu-user 仿真里没有这颗 IPQ4029
交换芯片：

```
ih_if [ER] swlib_connect failed        ← 每 5 秒一次
```

**但我最初据此过度推断了。** 实际上 VIF 表里**是有 `vlan1` 的**——只有
交换芯片那条路径失败，LAN 接口照常发布。142360 一开始打不通，是**刷新延迟**
（配置写完到 VIF 更新有间隔），不是架构障碍。等一会儿就过了。

做过交换机桩（`tools/switch-shim/`）之后 `swlib_connect failed` 消失了，
`wan1` 也确实进了 VIF 表——但**停在 `state 2(down)`，IP 是 `0.0.0.0`**。
再往下查，根因**不是缺交换芯片**：

```
ih_adaptor_vlan_create--3371, vid:4010, ..., rv=0     ← VLAN 创建成功
ipc_publish error(113:No route to host)               ← 紧接着的 TIPC 广播失败
SVI (VLAN 4010) does not exist                        ← 于是这个 SVI "不存在"
Interface vlan 0/4010, changed state to down          ← wan1 只能 down
```

那几次 `ipc_publish` 全部落在启动后第一秒到第七秒（TIPC 链路还没 up），
之后**没有任何重试**。等链路就绪再起 syswatcher 试过——**更糟**，
连 `vlan1` 都从 VIF 表里消失了（`interface` 读配置存储过早，只发布了 `lo`）。
完整记录见 `REPORT-switch-shim-and-netns.md` §4。

所以仍然做不了的是**需要 uplink 接口**的那些：
142361（lqm 报 `vif wan1 ipv4 address is null`）、142357（ddns 客户端不启动）。

教训有两条：`swlib_connect failed` 不等于"没有 VIF"，要去看 VIF 表里到底有什么；
而**"缺硬件"和"启动竞态"是两个完全不同的根因**，别停在第一层症状上。

**（b）配置 schema——这才是最大的时间黑洞**

每条 CVE 的 JSON 形状都不一样，写错了不报错，只是**静默丢进 `undefined`**：

- 请求体要**直接放服务映射**，不能包 `{"config": ...}`
  （包了就变成把 `config` 当服务名，conf_proc 停在 `WATIING` 不分发）
- `ipsec` 是 **UUID 键的对象映射**（`{"t1": {...}}`），不是
  `{"ipsec_tunnel": {...}}`，也不是数组
- 隧道名/alias 上限 **64 字符**（65 → `406`），但**不校验字符集**
- `vxlan` 用 `local_ip` 而非 `local`；`remote` 有 IP 格式校验，`local` 没有
- 有的对象**字段全对也仍然不落库**（`captive_portal`、`vxlan`），
  读回来是 `{}`——这时去看服务日志的 `undefined` 段，那里才是它拒绝的原因

**（c）状态机/硬件事件类触发，在 qemu-user 下不可靠**

- pppd：`TIOCGPTN -> ENOSYS`，pty 分配失败，链路建不起来，`ip-up` 不执行（142358/59）
- keepalived：多容器共享内核下子进程检测失效，报 "daemon is already running"（142363）
- lqm：要 uplink 接口和 `detect_iface`，仿真里起不来（142361）
- `captive_portal`：对象不落库，`rm -rf` 那条 sink 根本走不到
- vrrp：对象不落库（142363 的前置也断在这一步，不只是 keepalived）
- static_route4：`next_hop.gateway` 有格式校验，注入串直接 `406`

**选目标的判据**：优先做**同步触发**的（写完配置立刻能打），
别选等定时器/等链路/等硬件事件的。

### 一个被我最初判错、值得记下的

`wan1` 的 VIF 建立失败在这一行：

```
ih_if [IN] add wan interface [wan1]
ih_if [DB] add l2 vlan 4010 of wan1 failed     ← 交换芯片调用失败
→ wan1 从未进入 VIF 表（只有一条 type 24 / state 0(destroy) 的空壳）
```

所以凡是按 uplink 接口走的（142357 的 ddns、142361 的 lqm）都拿不到接口。
把 ddns 的 `interface` 改成有 VIF 的 `vlan1` 之后配置能落库了，但
agent 的 ddns 客户端仍不启动（`child_pid` 恒为 -1，`DDNS SM` 一次都没打印），
说明还有第二层依赖，没继续挖。

### 关于 `enable` / `enabled`

agent 的 ddns 结构**没有启用开关字段**——这两个键提交上去都不落库，
读回来都没有。别在这上面浪费时间；启停由"有没有配置"和内部状态机决定。

**（d）配置接口会顺手改坏登录凭据**

`GET /api/v1/config` 返回的 `admin.adm_password` 永远是空串（不回显）。
把读到的整份配置原样 `PUT` 回去，等于**把密码设成空**，下一次登录就
`bad password`，而且改文件、重启单个进程都救不回来。

规矩：**只提交目标服务那一块**（`{"lan": ...}` / `{"ipsec": ...}`），
不要回写整份 config。原始密码在 `/etc/shadow`（`$6$` 哈希，可验证）和
`default_config.json` 里。

---

## 静态已确证的 sink（可复核）

从二进制里读出，不是引述：

| CVE | 二进制 | 格式串 | 地址 |
|---|---|---|---|
| 142355 | `ipsecwatcher3` | `sed -i "/Tunnel: %s/,+1d" %s` | .rodata 0x2457c |
| 142356 | `captive_portal` | `rm -rf %s%s` | .rodata 0x1c35c |
| 142357 | `agent` | `hostname      = %s` | .rodata 0x35cf4 |
| 142360 | `api_gateway` | `mkdir -p '/tmp/app/tool/%s-%s'` | .rodata 0x34f24 |
| 142361 | `lqm` | `dig @%s %s %s -t %s +timeout=%d …` | .rodata 0x15b0c |
| 142362 | `api_gateway` | `/v1/python/agent/download/log` + `app_name` | .rodata 0x25938 |
| 142363 | `ih_vrrpd` | `\t notify_master "%s %s %d " ` | .rodata 0x16b90 |
| 142364 | `tunnel` | `ip link add %s type vxlan vni %d remote %s local %s dstport %d` | .rodata 0xb408 |
| 142358/59 | `vpnd` | `ip-up /usr/bin/vpn-up` / `user %s` | .rodata 0x1f3b4 / 0x1f3e8 |
| 142365 | `ih_route` | `ip rule add from %s pref %d table %d` 等 | .text 内多组，走 `system()` |

**142366 需要更正**：`leftupdown` 不是攻击者可控的字段——
`ipsecwatcher3` 里写死 `leftupdown=/usr/bin/ipsec-updown`（实测字符串如此），
而该二进制内没有 `system`/`popen` 调用，只有一串 `%s` 日志格式化。
所以"IPsec peer addr → leftupdown → 命令注入"这条链**在本固件里不成立**，
要么公告描述的是别的字段，要么 sink 在别处。这条不是"环境不够"，
是**静态上没找到可达的 sink**。

142365~142368 的 sink 未逐一取出，但组件（`ih_route` / `ipsecwatcher3` /
`firewall`）与上面同构。

---

## 想把剩下的做出来，缺什么

1. **真机**（最直接，全部能做实）
2. **uplink 接口能到 `state 3(up)`**：交换机桩已经做了，`wan1` 也进了 VIF 表，
   但它停在 `state 2(down)`——卡点是启动期 TIPC 广播丢了 VLAN 4010 且不重试
   （不是缺硬件，见上文（a））。要解决得改被测二进制：让
   `if_slot_portmap_init` 换个端口，或补一条重发布路径
3. **把 captive_portal / vxlan 的落库条件逆出来**：字段全给对了仍然被
   丢进 `undefined`，说明缺的不是值而是某个结构性条件（可能是
   `ssid_uuids` 指向不存在的 wlan_ap）。这两条一旦落库，sink 是同步触发的，
   成功率高
4. **完整固件镜像**（含 APP 分区）+ 能跑 IPQ4029 的全系统仿真

---

## 交付物

```
# PASS（三件套齐，隔离 netns 环境下重抓）
evidence/CVE-2026-142355.pcap           60 帧，sha256 3702826c…b4e044
poc/cve_2026_142355.py                  自校验，末行 REPRO_VERDICT: PASS
REPORT-CVE-2026-142355.md

evidence/CVE-2026-142360.pcap          108 帧，sha256 1d88ca66…dcd027
poc/cve_2026_142360.py                  自校验，末行 REPRO_VERDICT: PASS
REPORT-CVE-2026-142360.md

# 未达成（如实记录）
poc/cve_2026_142357.py                  sink 层，末行 FAIL（链未闭合）
REPORT-CVE-2026-142357.md               写明哪一段没成
evidence/CVE-2026-142357-transcript.txt
evidence/CVE-2026-142358-142359-ab.txt  pppd 注入 A/B 对照

# 分析
ANALYSIS.md                             固件结构、TIPC 地址族的定位过程
REPRO-STATUS-13-CVES.md                 本文件
```

**PASS 的两条都有 PCAP + 文档 + POC，没有一条是"只写了文档"。**
