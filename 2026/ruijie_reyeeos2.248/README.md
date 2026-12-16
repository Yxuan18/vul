# Ruijie ReyeeOS 2.248 漏洞研究交付包（RG-EG105G-V2）

针对 **Ruijie ReyeeOS 2.248（`EG_3.0(1)B11P248`，RG-EG105G-V2，MIPS32 LE）** 的 8 条独立漏洞发现：
每条含一份整合文档（CVE 提交草稿 + 完整技术报告）、一个复现 PoC、一个 PCAP 证据。

> **性质与边界**：全部结果来自授权实验室环境——Docker + qemu-user 运行**未改动的厂商 rootfs**，
> 非真机，未对公网设备测试。未测项与边界条件在各文档 `§9 环境边界与未测部分` 如实列出。
> 发现与验证日期：**2026-12-16**。

> **命名声明**：文件名中的 `CVE-…` 片段只是交付命名规则要求的锚点编号，
> **不代表**该发现已被分配该 CVE 编号——本包 8 条在编写时均**无公开 CVE**，
> 且与同编号的已公开漏洞不是同一条（见各文档开头声明）。
> 其余 4 条已有公开 CVE 编号的发现（CVE-2026-151156、CVE-2024-52324、CVE-2024-47791、
> CVE-2024-45722）不在本提交包内。

## 目录结构

```text
.
├── README.md                 本文件
├── docs/
│   ├── INDEX.md              8 条发现总索引（一览表、CVSS 备注、提交说明）
│   └── CVE-*.md              8 份整合文档（CVE 提交包 + 完整技术报告）
├── poc/
│   └── cve-*.py              8 个 PoC 脚本（与 docs 中锚点一一对应，文件名小写）
└── pcap/
    └── CVE-*.pcap            8 份 PCAP 证据（与 docs 中锚点一一对应）
```

## 八条发现一览

| # | 文档 | 组件 / 攻击面（未认证） | CWE | CVSS 3.1 | 一句话 |
|---|---|---|---|---|---|
| 1 | [CVE-2026-151156-sh61](docs/CVE-2026-151156-sh61.md) | `easydisc.elf` / UDP/43561 `msg_type=0x61` | CWE-78 | **9.8** | eap SH 命令注入 → root |
| 2 | [CVE-2026-151156-setip](docs/CVE-2026-151156-setip.md) | `easydisc.elf` / UDP/43561 `0x30` merge + `0x50` setip | CWE-78 | **9.8** | bcast 单引号注入 → root |
| 3 | [CVE-2026-151156-sh62](docs/CVE-2026-151156-sh62.md) | `easydisc.elf` / UDP/43561 `msg_type=0x62` 空 payload | CWE-476 | **7.5** | NULL 解引用 → 守护进程崩溃（DoS） |
| 4 | [CVE-2026-151156-oob](docs/CVE-2026-151156-oob.md) | `easydisc.elf` / UDP/43561 `0x50` 短 payload（<16B） | CWE-125 | **5.3** | 堆越界读（低危） |
| 5 | [CVE-2024-52324-netid](docs/CVE-2024-52324-netid.md) | `mqtt.elf` / TCP/1883 `sys/001/AP/AC/AC/networkId` | CWE-78 | **9.8** | networkId → ubus 命令注入 → root |
| 6 | [CVE-2024-52324-shreq](docs/CVE-2024-52324-shreq.md) | `mqtt.elf` / TCP/1883 `sys/001/AP/+/<serial>/shreq` | CWE-78 | **9.8** | 固定盐 MD5 帧 + cmd → root |
| 7 | [CVE-2024-52324-groupid](docs/CVE-2024-52324-groupid.md) | `mqtt.elf` / TCP/1883 `sys/001/AP/0/<serial>/groupid` | CWE-78 | **9.8** | groupId（≤16B）→ 命令注入 → root |
| 8 | [CVE-2024-52324-ecap](docs/CVE-2024-52324-ecap.md) | `mqtt.elf` / TCP/1883 `sys/FFFF/ecap_start` | CWE-121 | **7.5** | 栈溢出 → SIGSEGV；saved `$ra` 可控 |

CVSS 取值依据与敏感性说明（S:C / AV:A 等替代评分）见 [`docs/INDEX.md`](docs/INDEX.md)。

## 整合文档结构

每份 `docs/CVE-*.md` 依次包含：

| 节 | 内容 |
|---|---|
| §0 | 提交必填字段速查（可直接填入 cveform） |
| §1 | CVE 记录草稿（英文 Title/Description/CWE/CVSS/Timeline + CVE JSON 5.1 片段） |
| §2 | CVSS 评分依据 |
| §3 | 漏洞概述、一句话结论、技术根因与影响摘要 |
| §4–§5 | 漏洞信息与来源、协议与根因（含反汇编分析） |
| §6 | 复现（PoC）与提交包复现/证据摘要 |
| §7 | 证据（PCAP、日志、哈希） |
| §8 | 建议修复 / 缓解 |
| §9 | 环境边界与未测部分（如实写） |
| §10 | 提交前待补项与备注 |
| §11 | 关联文件（本文档、PoC、PCAP） |

## 复现 PoC

**环境要求**

- Python 3（仅依赖标准库 + `paho-mqtt`，后者仅 MQTT 系列的 4 个脚本需要）
- 可 `docker exec` 的实验室容器：
  - MQTT 系列（netid / shreq / groupid / ecap）：容器名默认 `reyee-mqtt`，target 默认 `127.0.0.1:18831`
  - Easydisc 系列（sh61 / setip / sh62 / oob）：容器名默认 `reyee-easydisc`，target 默认 `127.0.0.1:43561`
- PoC 通过 `docker exec` 读取容器内日志/落地文件作为执行证据

**通用参数**

```text
--target HOST:PORT    目标地址（默认见上）
--container NAME      实验室容器名（用于 docker exec 取证据）
--timeout SEC         等待证据的超时
--json                以 JSON 输出结果
```

Easydisc 系列另有 `--no-control`（跳过前置阴性对照报文）。

**示例**

```bash
# MQTT 系列（需要 paho-mqtt）
python poc/cve-2024-52324-netid.py --target 127.0.0.1:18831 --container reyee-mqtt

# Easydisc 系列
python poc/cve-2026-151156-sh61.py --target 127.0.0.1:43561 --container reyee-easydisc
```

脚本开头 docstring 说明了对应漏洞、与同编号已公开 CVE 的区别，以及自检判定逻辑
（输出的 `REPRO_VERDICT` 用于区分成功/失败/对照）。

## 证据

`pcap/` 下每份 PCAP 对应一条发现，命名与 `docs/`、`poc/` 的锚点一致（`poc/` 文件名为小写）。
可用 Wireshark 或 `tshark`/`tcpdump` 打开。每份 PCAP 及目标二进制的 sha256/md5 记录在对应文档的
§0/§7 中。

## 提交状态与待补项

- 提交入口：MITRE CVE Request <https://cveform.mitre.org/>（Request a CVE ID）；
  若 Ruijie 本身是其 CNA 可转交 CNA；国内亦可同时向 CNNVD/CNCERT 报送。
- 通用信息：Vendor = Ruijie Networks；Product = ReyeeOS；Version = 2.248 (`EG_3.0(1)B11P248`)；
  Hardware = RG-EG105G-V2（MIPS32 LE）。
- 提交前仍需人工填写（各文档 §10 逐条列出）：
  1. 提交人 / 组织 / 联系邮箱；
  2. 公开参考 URL（厂商公告或报告）；
  3. CNA 分配的 CVE ID 与 `providerMetadata.orgId`（UUID）；
  4. 受影响版本范围（当前只写实测的 2.248）；
  5. 与厂商/CNA 的披露时间线。
- CVE JSON 5.1 片段中的未定值用占位符：`CVE-XXXX-XXXXX`、
  `<CNA org id>`、`https://<TBD-public-report-url>`、`<TBD>`。

更多说明见 [`docs/INDEX.md`](docs/INDEX.md)。
