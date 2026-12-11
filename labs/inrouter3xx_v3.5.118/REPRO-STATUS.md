# 14 个 CVE 的复现状态

固件：InHand InRouter3XX V3.5.118
环境：本仓库的 Docker 镜像（`yixuan/inrouter3xx:3.5.118`）

判定标准：**只有 HTTP 请求打通到命令执行才算 PASS**。返回 200、接口可达、
页面回显输入，都不算。每条 PASS 的证据都是"注入的命令真的执行了"，
可在 guest 内复核。

## 已闭环（PASS，三件套齐全）

**端到端四条**——HTTP 请求发出 → 命令真的执行，全程一条链：

| CVE | 入口 | 执行点 | PCAP | 报告 | POC |
|---|---|---|---|---|---|
| 142340 | `portal_splash_url` via apply.cgi | `/etc/chilli/config` → chilli `eval` | ✅ | ✅ | ✅ |
| 142342 | `dhcpd_expert` via apply.cgi | dnsmasq `conf-script`（euid 0） | ✅ | ✅ | ✅ |
| 142348 | `domainname` 换行注入 via apply.cgi | dnsmasq `conf-script`（euid 0） | ✅ | ✅ | ✅ |
| 142353 | 配置备份改 `dnsmasq_custom` 再导入 | dnsmasq `conf-script`（euid 0） | ✅ | ✅ | ✅ |

四条都在全新启动的容器上重跑过，结论可重复。

142340 早期有一份只验证 sink 的 POC（`poc/cve_2026_142340.py` +
`REPORT-CVE-2026-142340.md`），当时 apply.cgi 因 `adm_users` 为空而拒绝写入。
那个阻塞查明是**环境缺陷不是漏洞**，修好之后同一 POST 可用，于是有了
`poc/cve_2026_142340_e2e.py`。**以 e2e 那份为准**，早期那份留作记录并已注明强度。

产物位置（每条一组，文件名与 CVE 编号一致）：

```
evidence/CVE-2026-142340-e2e.pcap      + .pcap.sha256
evidence/CVE-2026-142342.pcap          + .pcap.sha256
evidence/CVE-2026-142348.pcap          + .pcap.sha256
evidence/CVE-2026-142353.pcap          + .pcap.sha256
evidence/CVE-2026-142340.pcap          早期 sink-only 尝试，留作记录
evidence/incomplete/                   未闭环的抓包（142344）

REPORT-CVE-2026-142340-e2e.md          端到端
REPORT-CVE-2026-142340.md              早期 sink-only 版本
REPORT-CVE-2026-142342.md
REPORT-CVE-2026-142348.md
REPORT-CVE-2026-142353.md

poc/cve_2026_142340_e2e.py             端到端
poc/cve_2026_142340.py                 早期 sink-only 版本
poc/cve_2026_142341.py                 负结果（如实报 FAIL）
poc/cve_2026_142342.py
poc/cve_2026_142348.py
poc/cve_2026_142353.py
```

共同的执行点证据形式（142342 / 142348 / 142353）：

```
=== conf-script executed <时间>
self-status: 0	0	0	0          ← Uid: real/effective/saved/fs
root-write: YES (/etc written)   ← 写入 root-only 目录成功
```

## 进行中（有实测结论，未闭环）

| CVE | 进展 | 卡在哪 |
|---|---|---|
| 142341 | sink 格式串已定位：`pam_tally2 -u %s -r`（httpd rodata 0x2592c）。**实测确认 `unlock.cgi` 确实调用了 `pam_tally2`**：adm 计数 12→0，未受影响的用户计数不变。`poc/cve_2026_142341.py` 会把这个副作用印出来 | 注入不成立：`;` `\|` `&` `$()` 反引号全部不执行；`user="nobody x"` 既不重置也不报 `Unrecognised option`，符合**单个 argv**（execv 风格）而非 shell 拼接；响应恒为 0.0s 也说明没有等待子进程。**本版本未达成命令执行** |
| 142343 | sink 已定位：`tc -s class ls dev %s`（httpd rodata 0x282a0），紧邻 `wan_iface`（0x28294） | **`wan_iface` 不在 nvram 的键空间里**（784 个键中只有 `wan0_iface`、`wan1_iface`、`wan2_iface`、`lan0_iface`、`dmz_iface` 等）。配置导入对已存在的键生效（实测 `hostname` 改写成功），但对 `wan_iface` 无效。CVE 描述里的字段名与本版本对不上 |
| 142344 | `dls_url` → curl 命令行 | `dls` 在 `wan_is_up` 处提前返回（`get_wan_ip` 返回空），到不了拼命令那一步 |

## 本版本无对应 sink（实测排除，非"没做"）

这几条不是没时间做，是在 V3.5.118 的二进制里**找不到 CVE 描述所说的 sink**：

| CVE | 实测依据 |
|---|---|
| 142351 | `serialnum` 在 httpd 里只出现在 `serials_number=%s` / `hd_serials_number=%s` / `serials_number_info` 三处，**没有任何拼进 `system()`/`popen()` 的路径**。CVE 所说的 "wifi.cgi concatenates into an unquoted file name passed to system()" 在本版本不成立 |
| 142352 | sink `iwpriv %s set SiteSurvey=`（0x274e0）的 `%s` 是**接口名**（`wl0_iface`），SSID 走的是另一条 `iwpriv apcli0 set SiteSurvey=`（0x27484）+ 独立参数 `wl0_wds_ssid`（0x274a4）。SSID 是 `iwpriv` 的参数，不构成命令拼接。payload 能进 nvram 但永远不会被当命令执行 |

## 环境不具备（无法在本环境验证）

| CVE | 缺少的前提 |
|---|---|
| 142345 | 蜂窝 PPP 用户名换行注入 pppd options——无蜂窝模组，无 WAN1 cellular 链路 |
| 142346 | OpenVPN 隧道名进 hook 命令行（systools 0xa8b24 `/tmp/%s.up`，0xa8b30 `openvpn-up %s $1 $2 $3 $4 $5`）——需先有可建立的隧道与对端 |
| 142347 | 未认证 SMS 注入——需 SIM 卡、OVDP SMS 管理与 WAN1 拨号 |
| 142349 | IPsec `leftid=` 换行注入 `leftupdown`——需与对端建立 CHILD SA |
| 142350 | 加密 modem 驱动上传，`driver` 字段进 `insmod`——需蜂窝模组扫描流程 |
| 142354 | DDNS 自定义 URL 换行注入 Inadyn `checkip-command`——需 DDNS 组件与可用 WAN |

## 环境说明（影响结论强度）

- **`/etc/dnsmasq.conf` 的生成代码是复刻的**，不是原函数调用。真机上它在
  `/sbin/systools` 内、只能经 `syswatcher` 触发，而 `syswatcher` 在本环境会因
  服务失败执行 `/sbin/rcS` 导致整机重启环（实测 19 分钟 60 次内核启动）。
  复刻脚本 `poc/dnsmasq-gen.sh` 的格式串逐字抄自 systools rodata，地址注在脚本头。
  忠实部分与省略部分都在各报告里写明。
- **所有结论均未在真机验证**，只在本仿真环境成立。
- 详细的坑与可推广经验见 `~/.claude/references/firmware-emulation-lab.md`。
