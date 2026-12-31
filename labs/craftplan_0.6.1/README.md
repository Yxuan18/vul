# Craftplan 0.6.1 漏洞复现交付（CVE-2026-162574 / CVE-2026-111349）

本目录是交付根目录：一个 Craftplan **0.6.1** 复现镜像与两条漏洞的复现证据。
镜像为单容器（Craftplan release + 内置 PostgreSQL 17），受影响版本 < 0.6.2。

- 交付契约：`MANIFEST.json`（镜像 digest、外部 tar 的 sha256/字节数、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 条目：`CVE-2026-162574`（种子：注册接口 role 参数未限制导致未认证创建管理员）、`CVE-2026-111349`（扩展候选：CRM Customer 资源缺少授权，未认证经 JSON:API/GraphQL 创建客户记录）

## 镜像与外部 tar

- 镜像：`craftplan:0.6.1`，digest `sha256:d678909dbd320dc8341773c20dcd4cdacb5aecf9df67302cb6b372ba5d0b65a3`
- 外部 tar（不在本交付目录内）：`/home/wsl/chat/docker_tar/craftplan_0.6.1_w012.tar`
  - sha256：`a9bc20b7a2a190c98fb2237c44187ba4e12555d4bd273e65fac73847b1081bf2`
  - 字节数：`674339840`
  - 校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（交付目录内不放 tar，也不放 `.tar.sha256`）
- 导入：

```bash
docker load -i /home/wsl/chat/docker_tar/craftplan_0.6.1_w012.tar
# 无前缀的镜像 tag 可直接使用；也可用自发现：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'craftplan:0.6.1' | head -1)
```

## 瘦身审计

- `profile=repro-rebuild`
- `before_bytes=2819921451` → `after_bytes=661317794`（约 -76.5%）
- methods：`multi-stage-build`、`drop-build-toolchain-deps-source`、`slim-trixie-runtime`、`apt-no-install-recommends-same-layer-clean`
- 说明：before 为"朴素单阶段"构建（Elixir 构建工具链 + 依赖 + 源码 + release + PostgreSQL 同一镜像）；after 为多阶段最终镜像（仅 release + trixie-slim 运行时 + PostgreSQL 17 + 必要库）。

## 启动

```bash
docker run -d --name craftplan -p 127.0.0.1:4000:4000 craftplan:0.6.1
# 若用 -P，每次会重新分配宿主端口，需用 docker port craftplan 现查
```

- 容器内服务端口 `4000`；首次启动自动 initdb、创建 `craftplan` 库、执行迁移，实测约 7 秒就绪。
- 就绪页面：`http://127.0.0.1:4000/register`（200）或 `http://127.0.0.1:4000/sign-in`（200)。

## 默认凭据与配置

- 无预置用户账号（全新库无用户）；无管理员时 `GET /` 302 → `/setup`，可创建初始管理员。
- 内置 PostgreSQL 17：数据库 `craftplan`、用户 `postgres`、本地 `127.0.0.1` trust 认证（口令 `postgres` 仅连接串形式）。
- 镜像 ENV 内置**演示用** `SECRET_KEY_BASE` / `TOKEN_SIGNING_SECRET` / `CLOAK_KEY` 与 `DATABASE_URL`，可用 `-e` 覆盖（仅复现用途）。
- 未启用 MinIO/S3（未设置 `AWS_ACCESS_KEY_ID`，照片上传不可用）；邮件使用 Logger adapter（只写日志）。

## 一键验证

```bash
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:4000/register   # 期望 200
# 或直接跑 PoC（无需抓包，仅验证漏洞行为）：
python3 poc/cve-2026-162574.py --target http://127.0.0.1:4000
python3 poc/cve-2026-111349.py --target http://127.0.0.1:4000
```

完整抓包+校验流程见各 `REPORT-CVE-*.md` 的 §4。

## 已知现象

- 首次启动约 7 秒（initdb + 迁移），期间 4000 端口未就绪属正常。
- 无管理员时 `GET /` 返回 302 → `/setup`；创建过管理员后 `/` 返回 200 落地页。
- 匿名访问读接口返回空列表或 404（Ash 策略过滤，而不是 403），这是应用既有行为。
- JSON:API 请求需带 `Accept: application/json`（路由管道 `plug :accepts, ["json"]`），否则 406。
- 照片/上传功能不可用（无 S3/MinIO）；邮件只写容器日志。

## 安全声明

- 本镜像仅用于隔离环境下的漏洞复现：镜像内固定演示 secret、PostgreSQL 本地 trust 认证、无 HTTPS、演示口令弱。
- **严禁暴露到公网或不可信网络**；建议显式绑定本机（`-p 127.0.0.1:<端口>:4000`）；注意默认 `-P` 会把端口发布到宿主所有接口。

## 边界（本环境不展示什么）

- 只验证 Craftplan 0.6.1；未构建/未验证 0.6.2 修复版本，也未验证 CVE-2026-111349 公告上限 0.7.5 之外或修复版本。
- 未演示 LiveView websocket 上的写操作（修改设置/业务记录/成员角色）；CVE-2026-111349 的 `update` 写路径也未测试。
- 未启用 MinIO/S3 与真实邮件发送。
- 结构门禁与动态验证结论分开：动态复现结论以 `repro-verify.sh` 的 `REPRO_VERIFY: PASS` 及各报告 §5/§6 为准；结构门禁由 `clean-delivery.sh` 判定。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162574 | PASS | 94 | evidence/CVE-2026-162574.pcap | poc/cve-2026-162574.py | REPORT-CVE-2026-162574.md | unauthenticated POST /auth/user/password/register with user[role]=admin -> HTTP 302 Location=/manage/overview session; admin-only /manage/settings/members HTTP 200 listing attacker-admin-af65a1f7@example.invalid (control role omitted -> customer -> HTTP 302 Location=/sign-in); settings/orders HTTP 200/200 |
| CVE-2026-111349 | PASS | 56 | evidence/CVE-2026-111349.pcap | poc/cve-2026-111349.py | REPORT-CVE-2026-111349.md | unauthenticated POST /api/json/customers -> HTTP 201 id=e1721895-5079-4306-8d68-0c7c75640695 (anon-cust-d973c9ff19@example.invalid); duplicate POST -> HTTP 400 'has already been taken' proving persistence; anonymous createCustomer GraphQL mutation -> HTTP 200 id=833ae0b8-dac4-4143-a5ba-b1eb5fe2bd0c; anonymous read of created record -> HTTP 404 not_found |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 文件索引

| 路径 | 内容 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / 外部 tar / 瘦身审计 / CVE 条目） |
| `REPORT-CVE-2026-162574.md` | 种子漏洞复现报告（注册接口 role 参数未限制） |
| `REPORT-CVE-2026-111349.md` | 扩展候选复现报告（CRM Customer 缺少授权） |
| `poc/cve-2026-162574.py` | 种子 PoC |
| `poc/cve-2026-111349.py` | 候选 PoC |
| `evidence/CVE-2026-162574.pcap` | 种子抓包证据（94 帧） |
| `evidence/CVE-2026-111349.pcap` | 候选抓包证据（56 帧） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验与抓包溯源 |
| `docs/CVE-2026-162574-nvd-candidates.md` | 扩展检索候选文档 |
