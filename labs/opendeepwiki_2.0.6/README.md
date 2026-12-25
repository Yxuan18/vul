# OpenDeepWiki 2.0.6 —— 漏洞复现交付（CVE-2026-158247，含扩展复现 CVE-2026-119597）

本目录是 OpenDeepWiki 2.0.6 的漏洞复现交付：一个可复现 Docker 镜像（tar 在项目根）、镜像内真实运行的上游源码服务、
两条 CVE 的 PoC / PCAP / 报告与 MANIFEST 契约。所有判定以 `repro-verify.sh` 动态验证与 `clean-delivery.sh` 门禁为准。

## 交付内容

| 路径 | 说明 |
|---|---|
| 顶层 `*.tar`（名字自发现） | 交付镜像 tar（`docker load -i`；40x MB；sha256/字节数见 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes`） |
| `MANIFEST.json` | 交付契约（镜像 digest、tar 校验、2 条 CVE 的 verdict / nonce / pcap 信息） |
| `poc/cve-2026-158247.py` | 种子 CVE PoC（未认证读私有仓库；含 2.0.7 修复对照） |
| `poc/cve-2026-119597.py` | 扩展 CVE PoC（默认 JWT 密钥伪造 Admin token；含 2.0.7 对照） |
| `evidence/CVE-2026-158247.pcap` | 114 帧抓包（sha256 见 `evidence/SHA256SUMS`） |
| `evidence/CVE-2026-119597.pcap` | 50 帧抓包 |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与抓包溯源 |
| `REPORT-CVE-2026-158247.md` | 种子漏洞复现报告（PASS） |
| `REPORT-CVE-2026-119597.md` | 扩展候选复现报告（PASS） |
| `docs/CVE-2026-158247-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索与候选结果 |

构建期材料（Dockerfile、entrypoint、seed 脚本、两份上游源码工作副本、构建日志、NVD 检索 JSON）已按契约归档到兄弟目录
`../opendeepwiki_2.0.6_build/`（`bootstrap/` 为镜像构建材料与上游源码，`work/` 为 NVD/CVE.org 检索输出；不删除）。

## 镜像说明

- 角色：`repro`（单镜像）。镜像内**同时**包含由上游真实源码构建的两套应用：
  - `/app/v2.0.6/` —— 受影响版本（上游 tag `v2.0.6`），默认 `APP_VERSION=2.0.6`
  - `/app/v2.0.7/` —— 修复版本（上游 tag `v2.0.7`），`docker run -e APP_VERSION=2.0.7 ...` 启用，作对照
- 运行时：`mcr.microsoft.com/dotnet/aspnet:10.0`（.NET 10），SQLite 数据库在 `/data/opendeepwiki.db`，首次启动若 `/data` 为空则拷贝镜像内置种子库
- 启动参数：`URLS=http://+:8080`，`ASPNETCORE_ENVIRONMENT=Production`，`JWT_SECRET_KEY` 默认 = 上游 `appsettings.json` 的公开默认值；`MCP_ENABLED=false`、`IncrementalUpdate__Enabled=false`、`WIKI_LANGUAGES=zh`（避免无 AI 环境下的后台 worker 噪声）
- 镜像以 root 运行容器内进程（与上游 compose 的 `user: "0:0"` 一致）；不需要也不应使用 `--privileged`/`--cap-add`/`--device`/`--network host`

### 预置数据（真实数据库行，供真实 handler 读取）

- 用户：`owner@demo.local` / `Admin@123`（非管理员，私有仓库 owner）；内置 `admin@routin.ai` / `Admin@123`（应用首次启动自动创建）
- 公开仓库 `demo/public-wiki`（`IsPublic=1`，正文含 `PUBLIC_WIKI_CONTENT_MARKER_A1B2C3`）
- 私有仓库 `demo/private-wiki`（`IsPublic=0`，正文含 `CONFIDENTIAL_PRIVATE_WIKI_MARKER_7Q4X`，gitUrl `https://github.com/demo/private-wiki.git`，`AuthAccount=private-bot`、`AuthPassword=ghp_PRIVATE_GIT_TOKEN_9f3c7a1e`）
- 两个仓库各有分支 `main`、语言 `zh`（默认）、`DocFile` 与 `DocCatalog`（slug `overview`）；另有 1 个部门 `Platform Team` 供 `/assign` 使用
- 种子库的 schema 与管理员用户由应用自身 `DbInitializer`（`EnsureCreated`）生成，其余行按真实实体模型插入（不是桩数据，请求全部走真实 `RepositoryDocsService` / `RepositoryService` / `/api/admin` 处理链路）

## 一键起环境与复跑（镜像内自包含）

```bash
cd <交付目录>
IMG=$(docker load -i *.tar | sed -n 's/^Loaded image: //p')
LABKEY='ReproLab-Only-JWT-Signing-Key-CVE-2026-158247-9f3a1c7e5b2d48a6e1c0'

# 受影响版本（v2.0.6，默认即用公开默认 JWT 密钥）
docker run -d --name od_vuln  -p 127.0.0.1:18081:8080 "$IMG"
# 修复对照版本（v2.0.7 必须使用非默认强密钥才能启动）
docker run -d --name od_fixed -p 127.0.0.1:18082:8080 -e APP_VERSION=2.0.7 -e JWT_SECRET_KEY="$LABKEY" "$IMG"

# 等 /health 返回 200 后，逐条复跑（<kit> 为 vul 插件 kit 目录）
FIXED_TARGET=http://127.0.0.1:18082 <kit>/scripts/repro-verify.sh poc/cve-2026-158247.py \
    --target http://127.0.0.1:18081 --cve CVE-2026-158247 --capture-port 18081
FIXED_TARGET=http://127.0.0.1:18082 <kit>/scripts/repro-verify.sh poc/cve-2026-119597.py \
    --target http://127.0.0.1:18081 --cve CVE-2026-119597 --capture-port 18081

# 结束后清理容器
docker rm -f od_vuln od_fixed
```

说明：
- 两个 PoC 都通过环境变量 `FIXED_TARGET`（或 `--fixed-target`）做 2.0.7 修复对照；不传时对照项记为 SKIP 并在结论里注明。
- PoC 需要把环境变量 `REPRO_NONCE` 带进请求（HTTP 请求会自动加 `X-Repro-Nonce` 头）；这由 `repro-verify.sh` 自动提供并校验 PCAP。
- 2.0.7 若用默认密钥启动会直接 FTL 退出（`JWT_SECRET_KEY ... 使用了公开的默认值`），这是 CVE-2026-119597 的上游修复行为之一。
- 镜像默认不暴露到公网，示例只绑定 `127.0.0.1`；若改用 `-p` 全接口发布，请仅在隔离实验网络使用（应用自带默认口令 admin@routin.ai / Admin@123，严禁暴露到公网/不可信网络）。
- 抓包需在宿主机抓 v2.0.6 的端口（示例 `--capture-port 18081` 使用 dumpcap，不需 root）；容器无需任何额外权限。

## 复现结论一览

| CVE | 说明 | 结论 |
|---|---|---|
| CVE-2026-158247 | 未认证读取私有仓库 docs/tree/branches/list 元数据，且可匿名 `/assign` 与触发 incremental-update | PASS |
| CVE-2026-119597 | 公开默认 `Jwt:SecretKey` 可离线伪造 Admin token，未认证访问 `/api/admin/users`、`/api/admin/settings` | PASS |

扩展结果：种子 `CVE-2026-158247` 经 NVD API + CVE.org 关键词 `opendeepwiki` 检索（NVD 网页搜索不可用，已降级），
`total_found=2`、`selected=1`（`CVE-2026-119597`），已复现并 PASS；候选文档见 `docs/CVE-2026-158247-nvd-candidates.md`。

## 注意事项 / 已知观测

- **v2.0.7 的 `/branches` 修复不完整**：2.0.7 匿名请求私有仓库 `/api/v1/repos/demo/private-wiki/branches` 仍返回
  `repositoryId` 与分支 `main`（上游判断条件 `!response.Branches.Any() && !CanAccess` 在存在分支时为假）。已如实记录在两份报告，
  不作为种子 PASS 判定项。
- v2.0.7 匿名 `POST /api/v1/repositories/assign` 返回 500（`UnauthorizedAccessException` 未映射为 403），属拒绝但非规范状态码。
- v2.0.6 `/api/v1/repositories/list` 无任何查询参数时返回 400（MiniApi 参数绑定要求），前端与 PoC 均带 `?page=1&pageSize=20`。
- 本交付不依赖外部 AI 服务；wiki 生成链路（`/submit` 等）未在复现范围内。
- 构建期归档目录 `../opendeepwiki_2.0.6_build/bootstrap/` 保留了 `docker/`（Dockerfile、entrypoint、seed 脚本）与两份上游源码（`src206/`、`src207/`，即上游 tag v2.0.6 / v2.0.7），可从源码重建镜像；`ctx/` 为实际构建上下文。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158247 | PASS | 114 | evidence/CVE-2026-158247.pcap | poc/cve-2026-158247.py | REPORT-CVE-2026-158247.md | v2.0.6 unauth: GET /api/v1/repos/demo/private-wiki/docs/overview exists=true with CONFIDENTIAL_PRIVATE_WIKI_MARKER_7Q4X, tree exists=true, branches=main, /list leaks private gitUrl/hasPassword, /assign 200, incremental-update 200; v2.0.7 same anon requests denied (docs/tree exists=false, /list total=1, inc-update 401); checks 20/20 |
| CVE-2026-119597 | PASS | 50 | evidence/CVE-2026-119597.pcap | poc/cve-2026-119597.py | REPORT-CVE-2026-119597.md | HS256 token forged with public default Jwt:SecretKey accepted by v2.0.6: /api/admin/users 200 (admin@routin.ai), /api/admin/settings 200; anon and wrong-key 401; v2.0.7 rejects the forged token (401); checks 8/8 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
