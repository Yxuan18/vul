# pgx 5.13.0 —— CVE-2026-160082 复现交付

本目录是交付根目录，针对 jackc/pgx v5.13.0 的 CWE-297 证书主机名校验缺失漏洞（CVE-2026-160082，
CVSS 7.4 HIGH）的库级复现。

## 漏洞摘要

- `pgconn/config.go` `Config.configTLS()` 在 `sslmode=verify-ca` 且未提供 `sslrootcert` 时，
  `tls.Config.RootCAs` 为 `nil`（`x509.Verify` 回退到系统信任库），同时 `verify-ca` 分支把
  `x509.VerifyOptions.DNSName` 留空跳过主机名校验。
- 结果：持有任意系统公信 CA 为攻击者可控域名签发证书的中间人可冒充 PostgreSQL，骗取客户端明文口令
  并读取/篡改流量。修复版 v5.14.0 在无根证书时对 verify-ca 补做主机名校验。

## 交付内容

- 复现镜像：`pgx:5.13.0-night025`（role=repro，scratch 底座，静态二进制；含 pgx v5.13.0 与
  v5.14.0 两个对照服务），digest 与 tar 校验和见 `MANIFEST.json`。
- PoC：`poc/cve-2026-160082.py`
- 报告：`REPORT-CVE-2026-160082.md`
- 证据：`evidence/CVE-2026-160082.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160082 | PASS | 30 | evidence/CVE-2026-160082.pcap | poc/cve-2026-160082.py | REPORT-CVE-2026-160082.md | pgx v5.13.0 sslmode=verify-ca 无 rootcert: 接受 SAN=attacker.example.com 的公信CA证书并连接成功，MITM 假服务器窃取到明文口令 'S3cr3tPgPassw0rd!'；对照 verify-full 与修复版 v5.14.0 均在主机名校验处拦截(未泄露口令) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入与运行

```bash
# 外部 tar 位于 docker_tar 目录（见 MANIFEST.json 的 tar_sha256/tar_bytes 校验）
docker load -i /path/to/pgx_5.13.0_CVE-2026-160082_night025.tar
docker run -d --name pgx-night025 \
  -p 127.0.0.1:25080:8080 -p 127.0.0.1:25081:8081 --add-host db.internal:127.0.0.1 \
  pgx:5.13.0-night025
REPRO_NONCE=LOCALNONCE python3 poc/cve-2026-160082.py --target http://127.0.0.1:25080
```

## 边界说明

- 用测试 CA 放入被验证进程的 `SSL_CERT_FILE` 系统信任库模拟「任意公信 CA」；假 PostgreSQL 只实现
  SSLRequest→TLS→明文口令认证的最小协议子集；未接入真实公信 CA / 真实 PostgreSQL / 真实网络 MITM。
- 扩展检索（单跳，`expand` 开启）：关键词 `pgx`、通道 `api+cveorg`、命中 21、候选 20、selected=0（全部因 other-product/av-not-network/version-mismatch/no-cpe 被筛除，无候选进入复现）；详见 `docs/CVE-2026-160082-nvd-candidates.md`。
- 实验容器 `pgx-night025` 运行前请只绑定 `127.0.0.1`，严禁对外暴露。
