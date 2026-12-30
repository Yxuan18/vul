# pgwire 0.44.0 漏洞复现交付（CVE-2026-160836）

本目录是 **pgwire 0.44.0**（上游 Rust crate `pgwire`，受影响区间 0.37.0 ~ 0.44.0）的
`SimpleOidcValidator` OIDC 认证绕过漏洞的可一键启动 Docker 复现环境与证据链。
每条结论写在 `REPORT-CVE-2026-160836.md`，本文件只做导航、镜像说明与重跑步骤。

- **CVE-2026-160836**（种子，CVSS 8.8 HIGH / CWE-287）：pgwire 0.37.0 ~ 0.44.0 的
  `SimpleOidcValidator::validate()` 用可变的 `preferred_username` 或可能未验证的 `email` claim
  作为 `authn_id` 来匹配请求的数据库用户（而不是仅用 `sub`）。在可自注册的身份提供方下，任何
  IdP 用户只需把 `preferred_username` 设为超级用户的数据库用户名（或把 `email` 设为超级用户邮箱），
  即可通过 OAUTHBEARER 登录为该超级用户（**PASS**）。
- 扩展：**未扩张**——种子完成时已超过本轮停派时刻（08:30 CST），按流程只完成种子（见报告 §7）。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、外部 tar 的 sha256/字节数、CVE 结论、nonce、pcap、slimming 审计） |
| `REPORT-CVE-2026-160836.md` | 复现报告（**PASS**，含对照/触发步骤与 PCAP 摘要） |
| `poc/cve-2026-160836.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT: <PASS\|FAIL\|UNVERIFIED> ...`） |
| `evidence/CVE-2026-160836.pcap` | 真实抓包（210 帧，41,224 字节，含本次 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |

复现状态：

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160836 | PASS | 210 | evidence/CVE-2026-160836.pcap | poc/cve-2026-160836.py | REPORT-CVE-2026-160836.md | attacker sub=alice-sub-0042 logged in as superuser postgres via preferred_username (rows=[['postgres', 'on']]) and as superuser postgres@db.test via email claim (rows=[['postgres@db.test', 'on']]); controls rejected (normal-claims error='OAuth bearer authentication failed for user: postgres', email-claim normal error='OAuth bearer authentication failed for user: postgres@db.test', self-login is_superuser=off); nonce=RV-618315970fa8fbc3bd206fbc |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 交付镜像的 tar 位于**本交付目录之外**的外部 tar 目录（不随本目录下发）；校验和以 `MANIFEST.json`
  的 `image.tar_sha256` / `image.tar_bytes` 为准（没有伴生 `.tar.sha256`）。
- 导入与校验（tar 文件名按交付渠道自取）：

```bash
sha256sum <交付的 tar 文件>   # 应为 ef42dcf99e834c83c5f57597ffeda9c0b9d77af50275e6b07df9f4c04c693f9e
stat -c%s <交付的 tar 文件>   # 应为 109089280
docker load -i <交付的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'pgwire:0.44.0$' | head -1)
```

- 镜像 tag：`pgwire:0.44.0`；镜像 digest：`sha256:9314c43db366be708efe6b4581cf4cad55e45f21840cd47cc044a55764c5dbdd`
  （`docker image inspect pgwire:0.44.0 --format '{{.Id}}'`）。
- 内容与启动方式：
  - 多阶段构建：`rust:1-bookworm`（安装 cmake，按 crates.io 上 **pgwire 0.44.0 原样**
    `pgwire = "=0.44.0"` + `simple-oidc-validator` 特性编译本 demo 服务器）→
    `debian:bookworm-slim` 运行时（`ca-certificates`，非 root 用户 `pgwire`，uid 10001）。
  - 镜像大小：before `2351188687` 字节（构建阶段镜像 `pgwire:0.44.0-before` 实测）→
    after `105645469` 字节（见 MANIFEST `image.slimming`）。
  - 单容器单进程 `/opt/pgwire/pgwire-oidc-demo` 监听 `0.0.0.0:5432`（容器内），同时承载：
    - pgwire 0.44.0 服务器：`SASLAuthStartupHandler` + `Oauth` + `SimpleOidcValidator`
      （与上游 `examples/oauth.rs` 相同装配；明文，无 TLS 层），OAUTHBEARER SASL 认证；
    - 本地模拟 OIDC IdP：`/.well-known/openid-configuration`、`/oidc/jwks`、`/token`，与 pgwire
      复用同一端口（按请求首 4 字节区分 HTTP 与 PostgreSQL startup）。`issuer=http://127.0.0.1:5432/oidc`
      在容器环回内闭环，实验 RSA 密钥位于 `/opt/pgwire/idp_private.pem` / `jwks.json`（一次性实验室密钥）。
  - 实验角色表（`/opt/pgwire/pgwire-oidc-demo` 内）：`postgres` 与 `postgres@db.test` 为 **superuser**
    （`is_superuser=on`），其它用户名为普通用户（`is_superuser=off`）；`SELECT current_user, is_superuser`
    返回当前会话用户名与是否超级用户。

### 启动

```bash
# 推荐：仅绑定本机回环
docker run -d --name pgwire-lab -p 127.0.0.1:15432:5432 pgwire:0.44.0

# 或使用 -P 自动分配端口（每次重新分配；随后用 docker port 查宿主端口）
docker run -dP --name pgwire-lab pgwire:0.44.0
docker port pgwire-lab 5432/tcp
```

- 启动成功时容器日志打印一行：`PGWIRE_OIDC_DEMO READY bind=0.0.0.0:5432 issuer=http://127.0.0.1:5432/oidc superusers=postgres,postgres@db.test`。
- 默认凭据/账号（全部为本地实验值）：
  - 数据库角色：超级用户 `postgres`、`postgres@db.test`；普通用户示例 `alice-sub-0042`（对应 mock IdP 攻击者账号 `sub`）。
  - mock IdP token 端点：`GET http://127.0.0.1:<宿主端口>/token?sub=<sub>&preferred_username=<name>&email=<mail>`，
    返回 JSON 含 `access_token`（RS256 JWT，`iss=http://127.0.0.1:5432/oidc`，`exp` +1h）。可用环境变量
    `PGWIRE_BIND`（监听地址）与 `IDP_PUBLIC_HOST`（issuer 主机名，默认 127.0.0.1）覆盖，一般无需修改。
  - 注意：**没有**数据库密码登录（只配置了 OAUTHBEARER）；攻击面是 OIDC 认证。

### 一键验证

```bash
PORT=$(docker port pgwire-lab 5432/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-160836.py --target 127.0.0.1:$PORT
# 期望：末行 REPRO_VERDICT: PASS ...
#  - 对照 A：user=alice-sub-0042 正常登录但 is_superuser=off
#  - 对照 B/B2/C：以超级用户名登录但 claims 不匹配 / 令牌非法 → OAuth bearer authentication failed
#  - 触发 1：user=postgres + preferred_username=postgres 令牌 → is_superuser=on，查询返回 [postgres, on]
#  - 触发 2：user=postgres@db.test + email=postgres@db.test 令牌 → is_superuser=on
```

完整复现（含抓包与 manifest 回写）：见 `REPORT-CVE-2026-160836.md` §4。

## 已知现象与安全声明

- 镜像以非 root 用户运行；未强制 TLS（上游 library 不强制，`examples/oauth.rs` 示例才加 TLS）；
  `reqwest` 在启动时读取系统 CA 证书（已安装 `ca-certificates`），否则 `SimpleOidcValidator::new` 会 panic。
- mock IdP 与 pgwire 复用 5432 端口是实验 harness 的实现细节（按首 4 字节区分 HTTP 与 PG 协议），
  不影响对 `SimpleOidcValidator::validate()` 的验证。
- PoC 全程不到 1 秒；自动抓包若在 dumpcap 就绪前跑完会得到 0 帧，请按报告 §4/§5.1 先 `capture-pcap.sh start`、
  等待约 2 秒再运行 PoC。
- **安全声明**：本镜像包含一次性实验 RSA 私钥、弱化/无 TLS 配置与模拟 IdP，仅用于本地漏洞复现；
  `-P` 会把端口发布到宿主所有接口，**严禁暴露公网或不可信网络**。

## 这个环境不展示什么（边界）

- 不包含真实外部 IdP（Keycloak 等）与 `libpq-oauth` 客户端；用本地 mock OIDC + 原始 PostgreSQL v3
  OAUTHBEARER 客户端复现同一代码路径。
- 不演示 >0.44.0 修复版本上的行为（修复依据为上游提交 `7fb89f8f...` 与 CHANGELOG）。
- 不覆盖 SCRAM/密码认证路径、`skip_usermap` 等其它功能；不代表真实生产部署的全部配置。
