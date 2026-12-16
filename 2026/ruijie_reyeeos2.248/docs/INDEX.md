# 无公开 CVE 发现 — CVE 提交包与完整技术报告索引（8 条）

本目录是交付项目中 **8 条「无公开 CVE」独立发现** 的整合文档（每条一份，含 CVE 提交草稿 +
完整技术报告），对应关系与 CVSS 3.1 见下表。其余 4 条发现已有公开 CVE 编号
（CVE-2026-151156、CVE-2024-52324、CVE-2024-47791、CVE-2024-45722），不在本提交包内。

> **整合说明**：原根目录的 `REPORT-*.md`（技术报告）与 `docs/*-submission.md`（CVE 提交包）
> 已按漏洞合并为本目录下的 `CVE-*.md`（8 份）并删除原件。文档中证据路径统一为
> `pcap/…`（项目根 `pcap/` 目录），PoC 为 `poc/…`（项目根 `poc/` 目录）。
> 文档正文中若出现 `REPORT-CVE-2026-151156.md`、`REPORT-CVE-2024-52324.md` 等引用，
> 指其余 4 条已有公开 CVE 编号的发现（不在本提交包内）的原始报告文件名。

> **命名声明**：每个文件名中的 `CVE-…` 片段只是交付命名规则要求的锚点编号
> （见各文件开头声明），**不代表**该发现已被分配了该 CVE 编号；本目录 8 条在编写时
> 均无公开 CVE。

## 提交入口与通用信息

- 入口：MITRE CVE Request 表单 <https://cveform.mitre.org/>（Request type: 「Request a CVE ID」）；
  如 Ruijie 已是 CNA，可转交其 CNA。国内亦可同时向 CNNVD/CNCERT 报送。
- 通用：Vendor = **Ruijie Networks**；Product = **ReyeeOS**；
  Version = **2.248 (`EG_3.0(1)B11P248`)**；Hardware = **RG-EG105G-V2（MIPS32 LE）**。
- 发现/验证日期：**2026-12-16**；复现环境：Docker + qemu-user 跑原样 MIPS rootfs
  （未改动的厂商二进制；非真机）。
- 每条整合文档包含：
  1. **CVE 提交包**：cveform 必填字段速查表、英文 Title/Description（可直接进 CVE 记录）、
     CWE、CVSS 3.1 向量与分数、CVE JSON 5.1 片段（草稿）、CVSS 评分依据、
     建议修复 / 缓解、提交前待补项；
  2. **完整技术报告**：漏洞概述与一句话结论、漏洞信息与来源、协议与根因、复现（PoC）、
     证据、环境边界与未测部分；
  3. 关联文件（本文件、PoC、PCAP）。
- 提交前需自填：提交人/组织/联系邮箱、公开 URL（厂商公告/报告）、CNA 分配的 CVE ID。
  JSON 片段中的占位符：`CVE-XXXX-XXXXX`（cveId）、`<CNA org id>`（providerMetadata.orgId，
  CNA 的 UUID）、`https://<TBD-public-report-url>`（references.url）、`<TBD>`（credits）。
  `cveMetadata.state` 草稿里写的是 `PUBLISHED`（CNA 发布时填）；提交请求阶段只是草稿，
  不含真实 cveId。

## 八条一览

| # | 文档（文件） | 组件 / 攻击面 | CWE | CVSS 3.1 | 分数 | 一句话 |
|---|---|---|---|---|---|---|
| 1 | [`CVE-2026-151156-sh61.md`](CVE-2026-151156-sh61.md) | `easydisc.elf` / 未认证 UDP/43561 `msg_type=0x61` | CWE-78 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** | eap SH 命令注入 → root |
| 2 | [`CVE-2026-151156-setip.md`](CVE-2026-151156-setip.md) | `easydisc.elf` / 未认证 UDP/43561 `0x30` merge + `0x50` setip | CWE-78 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** | bcast 单引号注入 → root |
| 3 | [`CVE-2026-151156-sh62.md`](CVE-2026-151156-sh62.md) | `easydisc.elf` / 未认证 UDP/43561 `msg_type=0x62` 空 payload | CWE-476 | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | **7.5** | NULL 解引用 → 守护进程崩溃（DoS） |
| 4 | [`CVE-2026-151156-oob.md`](CVE-2026-151156-oob.md) | `easydisc.elf` / 未认证 UDP/43561 `0x50` 短 payload（<16B） | CWE-125 | `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` | **5.3** | 堆越界读（低危） |
| 5 | [`CVE-2024-52324-netid.md`](CVE-2024-52324-netid.md) | `mqtt.elf` / 未认证 TCP/1883 `sys/001/AP/AC/AC/networkId` | CWE-78 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** | networkId → ubus 命令注入 → root |
| 6 | [`CVE-2024-52324-shreq.md`](CVE-2024-52324-shreq.md) | `mqtt.elf` / 未认证 TCP/1883 `sys/001/AP/+/<serial>/shreq` | CWE-78 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** | 固定盐 MD5 帧 + cmd → root |
| 7 | [`CVE-2024-52324-groupid.md`](CVE-2024-52324-groupid.md) | `mqtt.elf` / 未认证 TCP/1883 `sys/001/AP/0/<serial>/groupid` | CWE-78 | `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | **9.8** | groupId（≤16B）→ 命令注入 → root |
| 8 | [`CVE-2024-52324-ecap.md`](CVE-2024-52324-ecap.md) | `mqtt.elf` / 未认证 TCP/1883 `sys/FFFF/ecap_start` | CWE-121 | `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` | **7.5** | 栈溢出 → SIGSEGV；saved `$ra` 可控（潜在 RCE 未做） |

## CVSS 备注

- 5 条 RCE/CWE-78（sh61、setip、netid、shreq、groupid）用 `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **9.8**（与
  CVE-2024-52324 的公开评分一致）。若评审采用 S:C，则为
  `AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H` = **10.0**（与 VulDB 对 CVE-2026-151156 的
  评分一致）；若认定攻击面是相邻网络（AV:A），则 8.8。
- 2 条 DoS（eap 0x62 NULL 解引用、ecap_start 栈溢出，已证实影响均为打挂进程）用
  `AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **7.5**；ecap 的 saved `$ra` 已可控，
  若后续做出代码执行应改为 9.8。
- 1 条越界读（oob）用 `AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N` = **5.3**。

## 各整合文档

- [`CVE-2026-151156-sh61.md`](CVE-2026-151156-sh61.md)
- [`CVE-2026-151156-setip.md`](CVE-2026-151156-setip.md)
- [`CVE-2026-151156-sh62.md`](CVE-2026-151156-sh62.md)
- [`CVE-2026-151156-oob.md`](CVE-2026-151156-oob.md)
- [`CVE-2024-52324-netid.md`](CVE-2024-52324-netid.md)
- [`CVE-2024-52324-shreq.md`](CVE-2024-52324-shreq.md)
- [`CVE-2024-52324-groupid.md`](CVE-2024-52324-groupid.md)
- [`CVE-2024-52324-ecap.md`](CVE-2024-52324-ecap.md)

## 还需要人工补充的项（每条都已在文件 §10 列出）

1. 提交人/组织/邮箱（cveform 要求联系人邮箱；公开 CVE 记录的 Credits 可匿名/化名）；
2. 公开参考 URL（厂商公告或漏洞报告上线后填写；草稿中为占位符）；
3. CNA 分配后的 CVE ID 与 `orgId`（CVE JSON 中 `cveMetadata.cveId` 与
   `providerMetadata.orgId`）；
4. 受影响版本范围（本提交包只写实测的 2.248）；
5. 与厂商/CNA 的披露时间线（timeline 字段）。
