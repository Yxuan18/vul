# GACWR OpenUBA 0.0.2-r1 —— 复现镜像 + CVE-2026-160155 复现交付

本目录是交付根目录：一个 GACWR **OpenUBA 0.0.2-r1** 通用复现镜像（`role=repro`），
以及 CVE-2026-160155（`core/auth.py:23` 中 `JWT_SECRET_KEY` 的硬编码 fallback 默认密钥
`your-secret-key-change-in-production`，可离线伪造管理员 JWT → 越权访问管理 API）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160155.md`
- PoC：`poc/cve-2026-160155.py`；证据：`evidence/CVE-2026-160155.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160155-nvd-candidates.md`（关键词 `openuba`，通道 `api+cveorg`，命中 1（仅种子自身）、候选 0、已选 0，无新增候选可复现）

## 镜像

- 交付镜像 tag：`openuba:0.0.2-r1-w026`
  - digest：`sha256:ae4b02cf5368536f812046330c483571dafc5dc93f843b7663869f7257da147e`
  - 大小：479,403,359 bytes（瘦身前 2,845,074,543 bytes，`repro-rebuild`）
- 交付 tar：放在项目目录**之外**的 `/home/wsl/chat/docker_tar/`（文件名 `openuba_0.0.2-r1_w026.tar`），
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（external tar，不在本目录内）。
- 构建：单阶段 `python:3.11-slim-bookworm`；运行阶段 apt 安装 PostgreSQL 15（`--no-install-recommends`，
  删除 LLVM/llvmjit、apt/man/doc 缓存与预初始化 PG cluster），pip 仅安装后端运行所需包；
  源码为未修改的上游 tag `v0.0.2-r1`（commit `0d37784fdfb2d4a25dcc4800cd41ea5d4df747a9`）的
  `core/`、`scripts/`、`configs/`。
- 构建文件与源码材料已归档到兄弟目录 `openuba_0.0.2-r1_build/`（不在交付目录内）。
- 镜像名未加私有命名空间前缀（按交付惯例使用无前缀 tag，唯一后缀 `w026`）。

## 导入镜像

```bash
# tar 在外部目录（如 /home/wsl/chat/docker_tar/），不在本交付目录内
docker load -i /home/wsl/chat/docker_tar/openuba_0.0.2-r1_w026.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^openuba:0\.0\.2-r1-w026$' | head -1)
echo "$IMG"          # openuba:0.0.2-r1-w026
sha256sum /home/wsl/chat/docker_tar/openuba_0.0.2-r1_w026.tar   # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name openuba-w026 \
  -p 127.0.0.1:18026:8000 \
  openuba:0.0.2-r1-w026
# 就绪约 10–20 秒（容器内首次 initdb + 建表 + seed_defaults + uvicorn）
for i in $(seq 1 60); do
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18026/health
  sleep 2
done
docker port openuba-w026
```

- 也可用 `docker run -P`，但 `-P` 每次重新分配随机宿主端口，需 `docker port <容器名>` 现查，且 `-P`
  会发布到宿主所有接口；**建议像上面一样只绑 `127.0.0.1`**（安全提示见下）。
- 容器内：`:8000` uvicorn（FastAPI 应用，受影响版本 0.0.2-r1）；`127.0.0.1:5432` PostgreSQL 15（不对外发布）。

## 配置与凭据（实验数据，仅本地复现）

- **关键点**：镜像故意**不设置** `JWT_SECRET_KEY` 环境变量 →
  `core/auth.py:23` 的硬编码 fallback 默认值 `your-secret-key-change-in-production` 生效（漏洞触发条件），
  与上游默认部署（docker-compose.yml / k8s 均未设置该变量）一致。
- 数据库：PostgreSQL 角色/库 `openuba` / 口令 `openuba`（仅容器内 `127.0.0.1`）。
- 应用管理员：上游 `core/fastapi_app.py` `seed_defaults()` 启动时写入默认管理员
  `openuba` / 口令 `password` / `admin@openuba.org`（**上游默认弱口令**；本镜像未改它，仅作合法登录/根因对照用）。
- 其它环境变量：`ENABLE_GRAPHQL=false`（不启动 postgraphile，可选组件）、`EXECUTION_MODE=docker`、
  `MODEL_STORAGE_PATH=/app/core/model_library`、`DATABASE_URL=postgresql://openuba:openuba@127.0.0.1:5432/openuba`。

## 一键验证

```bash
curl -s --noproxy '*' http://127.0.0.1:18026/health            # 200 {"status":"healthy","database":"connected"}
curl -s --noproxy '*' -o /dev/null -w 'no-auth /api/v1/auth/users -> %{http_code}\n' \
     http://127.0.0.1:18026/api/v1/auth/users                  # 401
REPRO_NONCE=manual-check python3 poc/cve-2026-160155.py --target http://127.0.0.1:18026
# 末行：REPRO_VERDICT: PASS ...
```

- 完整验证（抓包 + nonce 绑定 + 回写 MANIFEST）见 `REPORT-CVE-2026-160155.md` §4。
- 安全提示：**禁止将本镜像端口暴露到公网/不可信网络**。镜像内含上游默认弱口令管理员 `openuba/password`，
  且 JWT 使用公开的硬编码密钥；仅用于本地隔离实验环境，用完 `docker rm -f openuba-w026`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160155 | PASS | 201 | evidence/CVE-2026-160155.pcap | poc/cve-2026-160155.py | REPORT-CVE-2026-160155.md | core/auth.py:23 硬编码 JWT fallback 密钥 'your-secret-key-change-in-production' 离线伪造 HS256 admin token （sub=w026-037a6aec5d-ghost, role=admin, 无 user_id）通过验签：GET /api/v1/auth/users 200 返回 admin@openuba.org；GET /api/v1/auth/me（伪造 sub=openuba）200 返回管理员资料；POST /api/v1/auth/register 201 创建持久 admin 账号 w026-037a6aec5d-admin，该账号正常登录后 GET /api/v1/auth/users 200；服务端签发 token 用该硬编码密钥本地验签一致；对照：无凭据 401、错误密钥 401、篡改签名 401、过期 token 401、analyst 合法 token 403、伪造 analyst 角色 token 403 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest / 外部 tar / 瘦身审计 / CVE 条目的 verdict、nonce、PCAP 绑定）
- `REPORT-CVE-2026-160155.md` —— 复现报告（前置条件、环境、步骤、判定依据、对照、未测边界）
- `poc/cve-2026-160155.py` —— 可独立运行的 PoC
- `evidence/CVE-2026-160155.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 抓包与证据索引
- `docs/CVE-2026-160155-nvd-candidates.md` —— 扩展检索候选文档（不扩张时也保留说明）
