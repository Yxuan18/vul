# Weaviate 1.39.2 —— CVE-2026-162908 复现环境

本交付包为 Weaviate 1.39.2（受影响版本，< 1.39.3）的漏洞复现环境与证据，包含两条 CVE：

- 种子 `CVE-2026-162908`：Google 模块（`generative-google` 等）的 `apiEndpoint` 未校验，有 schema 写
  或查询权限的用户可让 Weaviate 把运营方 Google 凭据以 `Authorization: Bearer` 头发往攻击者主机
  （SSRF / 凭据外泄，CWE-918）。
- 扩展候选 `CVE-2026-162909`（发现自种子）：GraphQL `nearObject` 跨集合 beacon 的 RBAC 绕过，受限
  用户可由返回距离重构其无权读取对象的存储向量。

## 交付物与镜像

- 漏洞三件套：
  - `CVE-2026-162908`：`poc/cve-2026-162908.py`、`REPORT-CVE-2026-162908.md`、`evidence/CVE-2026-162908.pcap`
  - `CVE-2026-162909`（候选）：`poc/cve-2026-162909.py`、`REPORT-CVE-2026-162909.md`、`evidence/CVE-2026-162909.pcap`
  - 扩展检索记录：`docs/CVE-2026-162908-nvd-candidates.md`
- 契约：`MANIFEST.json`（镜像 digest、tar 校验和、slimming 审计、CVE 条目/nonce/PCAP sha256）
- 状态表：见下方「复现状态（自动生成）」区块

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162908 | PASS | 184 | evidence/CVE-2026-162908.pcap | poc/cve-2026-162908.py | REPORT-CVE-2026-162908.md | Weaviate 1.39.2 generative-google: schema-write apiEndpoint=attacker.example.com:18093 and inline GraphQL google.apiEndpoint both made Weaviate POST Vertex AI request to attacker (2 hits, path /v1/projects/<nonce>/.../text-bison:predict, Authorization: Bearer <GOOGLE_APIKEY>), control legit Google host 0 hits |
| CVE-2026-162909 | PASS | 134 | evidence/CVE-2026-162909.pcap | poc/cve-2026-162909.py | REPORT-CVE-2026-162909.md | Weaviate 1.39.2 RBAC: restricted user (books only) got 403 on direct GET of protected Papers object vector, but GraphQL nearObject beacon naming that Papers object returned 4 cosine distances; reconstructed vector [0.2, -0.4, 0.8, 0.4] matches protected vector [0.2,-0.4,0.8,0.4] (v_i=1-distance_i with basis probes) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
