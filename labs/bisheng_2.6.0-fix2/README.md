# Dataelement BiSheng 2.6.0-fix2 漏洞复现环境

最小 Docker 镜像，内含 **上游未改动** 的 BiSheng `v2.6.0-fix2` 后端源码（dataelement/bisheng，commit
`09b9b4d8f18dc63d0da1e1b07059d8981b05c9bc`）以及一个薄 harness（`/app/harness.py`）：按上游
`bisheng/api/router.py:94-101` / `main.py:139-144` 的方式把 `/api/v2` OpenAPI 路由无认证地挂载，
并额外挂一个用**上游 JWT 依赖**（`UserPayload.get_login_user`）保护的 `/api/v1/user/info` 作为对照。

本环境复现以下漏洞：

- `CVE-2026-162766`（种子；CWE-306 / CWE-287）：`/api/v2` 路由无认证 + `open_endpoints/domain/utils.py`
  的 `resolve_operator(user_id)`（内部 `UserDao.get_user` / `aget_user`）允许调用方用任意 `user_id`
  指定身份 → 未授权读取任意用户的知识库列表。详见 `REPORT-CVE-2026-162766.md`。
- `CVE-2026-130840`（扩展候选；CWE-798 / CWE-321）：`Settings.jwt_secret` 硬编码默认值
  `secret_cF2kD4lW9wY4zL7eX1zX9vS1fA7eW4lQ`（出厂 config 未覆盖）→ 离线伪造 HS256 管理员 token
  （`access_token_cookie`）即可通过 v1 JWT 鉴权。详见 `REPORT-CVE-2026-130840.md`。
- `CVE-2026-135211`（扩展候选；CWE-306）：`/api/v2/workflow/invoke` 与 `/api/v2/workflow/stop`
  无认证（以 default operator 身份被接受）。**边界**：CVE 描述的 Code 节点 `exec()` RCE 链路
  需要 Celery worker，本最小镜像没有部署，因此只验证了未授权访问/接受，RCE 未验证。
  详见 `REPORT-CVE-2026-135211.md`。
- `CVE-2026-144621`（扩展候选；CWE-918）：v1 `POST /api/v1/knowledge/qa/preview/{id}` 的
  `file_url` 被服务端 `pandas.read_excel()` 直接抓取（SSRF）。本环境通过 harness 的
  `/internal/canary.xlsx` 命中计数验证服务端抓取（触发用的是 `CVE-2026-130840` 伪造的 token）。
  详见 `REPORT-CVE-2026-144621.md`。
- `CVE-2026-162764`（本轮种子，rank 35；CWE-798 / CWE-259）：出厂配置
  `docker/bisheng/config/config.yaml:35` 的 `sso_sync.gateway_hmac_secret` 是硬编码字面量
  `bisheng-local-hmac-20260422` → 用该密钥自签 `X-Signature`，`POST /api/v1/internal/sso/login-sync`
  就会为任意 `external_user_id` 签发有效 JWT（无任何凭据）。**注意**：本镜像默认启动的 harness
  **没有**挂载上游 F014 `sso_sync` 路由、`/app/config.yaml` 也没有 `sso_sync` 段（默认启动时该端点
  返回 404）；本次验证复用同一镜像 digest，按 `REPORT-CVE-2026-162764.md` §3 的 runtime launcher
  追加"上游配置字面值 + 上游 init_data 默认角色授权 + 上游 router 挂载 + 上游异常处理器"后完成，
  镜像与镜像内上游源码均未改动。详见 `REPORT-CVE-2026-162764.md`。
- `CVE-2026-82285`（扩展候选，种子 `CVE-2026-162764`；CWE-918）：`POST /api/v1/workflow/report/callback`
  没有任何鉴权，处理函数用 `Requests().get(url=file_url)` 直接抓取调用方给的 URL（无 scheme/host
  过滤、默认跟随重定向）→ 未认证 SSRF / 内网探测。**注意**：镜像默认启动的 harness 没挂 v1 workflow
  路由（默认 404），验证复用同一镜像 digest，按 `REPORT-CVE-2026-82285.md` §3 的 runtime launcher
  （挂上游 workflow 路由 + 独立进程 canary）完成；本镜像没有 MinIO，抓取后写对象存储那段未验证。
  详见 `REPORT-CVE-2026-82285.md`。
- `CVE-2026-111363`（扩展候选，种子 `CVE-2026-162764`；CWE-639）：`GET /api/v1/knowledge/file_bbox`
  只做认证不做授权，低权限用户传任意 `file_id` 即可读到他人已解析文档的 bbox 文本（IDOR）。
  **注意**：本镜像没有 MinIO，验证复用同一镜像 digest，按 `REPORT-CVE-2026-111363.md` §3 的
  runtime launcher（本地 S3 stub + `knowledge_file` 夹具行）完成；PoC 的低权限身份借上游硬编码
  `jwt_secret` 伪造（见 `REPORT-CVE-2026-130840.md`）。详见 `REPORT-CVE-2026-111363.md`。

## 交付物

| 路径 | 说明 |
|---|---|
| `docker_tar/` 外部目录里的 `*.tar`（不在本目录内） | 镜像 tar；`docker load -i <tar>` 导入。sha256/字节数以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准 |
| `poc/cve-2026-162766.py` | CVE-2026-162766 的 PoC（无凭据 `/api/v2/filelib/` + `user_id` 越权 + 对照） |
| `poc/cve-2026-130840.py` | CVE-2026-130840 的 PoC（硬编码 `jwt_secret` 伪造管理员 token + 对照） |
| `poc/cve-2026-135211.py` | CVE-2026-135211 的 PoC（无认证 `/api/v2/workflow/stop`、`/invoke` + 对照） |
| `poc/cve-2026-144621.py` | CVE-2026-144621 的 PoC（QA 预览 `file_url` SSRF + canary 命中计数） |
| `poc/cve-2026-162764.py` | CVE-2026-162764 的 PoC（硬编码 `gateway_hmac_secret` 伪造 SSO 回调签名 + 对照；需 `REPORT-CVE-2026-162764.md` §3 的 runtime launcher 环境） |
| `poc/cve-2026-82285.py` | CVE-2026-82285 的 PoC（无认证 `/api/v1/workflow/report/callback` SSRF + canary 命中计数；需 `REPORT-CVE-2026-82285.md` §3 的 runtime launcher 环境） |
| `poc/cve-2026-111363.py` | CVE-2026-111363 的 PoC（`GET /api/v1/knowledge/file_bbox` 低权限越权读 + 对照；需 `REPORT-CVE-2026-111363.md` §3 的 runtime launcher 环境） |
| `evidence/CVE-2026-162766.pcap` | 实测 pcap（88 帧；sha256/包数/nonce 见 `MANIFEST.json`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`） |
| `evidence/CVE-2026-130840.pcap` | 实测 pcap（52 帧；同上） |
| `evidence/CVE-2026-135211.pcap` | 实测 pcap（62 帧；同上） |
| `evidence/CVE-2026-144621.pcap` | 实测 pcap（60 帧；同上） |
| `evidence/CVE-2026-162764.pcap` | 实测 pcap（73 帧；同上） |
| `evidence/CVE-2026-82285.pcap` | 实测 pcap（108 帧；同上） |
| `evidence/CVE-2026-111363.pcap` | 实测 pcap（52 帧；同上） |
| `REPORT-CVE-2026-*.md`（7 份） | 复现报告（环境 / 步骤 / 证据 / 对照 / 边界） |
| `docs/CVE-2026-162766-nvd-candidates.md` | 扩展检索候选文档（NVD API + CVE.org，选 5 条） |
| `docs/CVE-2026-162764-nvd-candidates.md` | 本轮种子（CVE-2026-162764）的扩展检索候选文档 |
| `MANIFEST.json` | 交付清单（schema=1）：镜像 digest、tar 校验和、CVE 的 verdict/证据/nonce |

## 导入与启动

```bash
# 1) 导入镜像（校验和以 MANIFEST.json 的 image.tar_sha256 / tar_bytes 为准）
docker load -i <x>.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -i bisheng | head -1)
echo "$IMG"

# 2) 启动（建议只绑定 127.0.0.1；容器端口 7860）
docker run -d --name bisheng-repro -p 127.0.0.1::7860 "$IMG"

# 3) 查宿主端口（每次运行随机，必须现查）
PORT=$(docker port bisheng-repro 7860/tcp | head -1 | sed 's/.*://')
echo "PORT=$PORT"

# 4) 健康检查（访问宿主映射端口请加 --noproxy '*'）
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/healthz"
# -> {"status":"ok","service":"bisheng-2.6.0-fix2-repro"}
```

> 容器内自带 Redis（127.0.0.1:6379）与 MariaDB（127.0.0.1:3306），首次启动会建库、建表、写种子数据，
> 约 30-60 秒后 `/healthz` 才返回 200（先起 uvicorn 前要 import 整套 bisheng 依赖），请耐心重试。

## 默认值与接口

- 容器端口 `7860`（HTTP，uvicorn）。
- 数据库：MariaDB，库 `bisheng`，`root` / `1234`（**与上游出厂 `config.yaml` 里加密密码对应的明文一致**）。
- 服务端配置（`/app/config.yaml`，由上游 `docker/bisheng/config/config.yaml` 精简）：
  `default_operator` 走 DB 里的上游 `initdb_config.yaml`（`user: 1`），**不含 `jwt_secret` 键**
  （即走上游 `Settings.jwt_secret` 硬编码默认值）。
- 种子用户：`1=admin`（AdminRole=1）、`2=alice`、`3=bob`（口令为 MD5 的本地占位值，本环境无登录 UI）。
- 种子知识库（`/api/v2/filelib/` 可见）：`1 alice-private-kb`(alice)、`2 bob-private-kb`(bob)、
  `3 admin-internal-kb`(admin)。
- 主要 HTTP 接口：
  - `GET /healthz` —— 健康检查
  - `GET /api/v2/filelib/?type=0[&user_id=N]` —— 上游 `/api/v2` 无认证列表端点（**漏洞点**）
  - `GET /api/v1/user/info` —— 对照路由，用上游 `UserPayload.get_login_user` 鉴权（无凭据 401）
  - `POST /api/v1/knowledge/qa/preview/{id}` —— 上游 v1 QA 预览端点（需 JWT；`file_url` 走
    `pandas.read_excel` → SSRF 漏洞点）
  - `GET /internal/canary.xlsx` / `GET /internal/canary/hits` —— harness 的"内网 canary"测试替身
    （返回 xlsx 并计数，用于证明 SSRF 由服务端发起；不是上游接口）

## 一键验证

```bash
docker ps -a --format '{{.Names}}' | grep bisheng          # 环境容器存在
python3 poc/cve-2026-162766.py --target "http://127.0.0.1:$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
python3 poc/cve-2026-130840.py --target "http://127.0.0.1:$PORT"
python3 poc/cve-2026-135211.py --target "http://127.0.0.1:$PORT"
python3 poc/cve-2026-144621.py --target "http://127.0.0.1:$PORT"   # 依赖容器内 7860 环回（见下）
# 末行应为 REPRO_VERDICT: PASS ...
# CVE-2026-162764 需要按 REPORT-CVE-2026-162764.md §3 的 runtime launcher 启动（默认 harness
# 不挂 F014 sso_sync 路由，默认启动时该端点 404）；起好后：
python3 poc/cve-2026-162764.py --target "http://127.0.0.1:$SSO_PORT"
# 末行应为 REPRO_VERDICT: PASS ...
# CVE-2026-82285 同样需要按 REPORT-CVE-2026-82285.md §3 的 runtime launcher 启动（默认 harness
# 不挂 v1 workflow 路由，默认启动时该端点 404；launcher 额外在容器内起 canary 服务并发布 37862）：
python3 poc/cve-2026-82285.py --target "http://127.0.0.1:37860"
# 末行应为 REPRO_VERDICT: PASS ...
# CVE-2026-111363 需要按 REPORT-CVE-2026-111363.md §3 的 runtime launcher 启动（本地 S3 stub +
# knowledge_file 夹具行；宿主端口 37870）：
python3 poc/cve-2026-111363.py --target "http://127.0.0.1:37870"
# 末行应为 REPRO_VERDICT: PASS ...
```

## 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`；`before_bytes` / `after_bytes` / `methods` 见 `MANIFEST.json`
  （镜像是直接构建的最小运行时镜像：只装运行 `open_endpoints` 所需依赖 + 上游源码 + harness，未装
  上游全量 LLMOps 依赖与前端；未做额外的 post-build 裁剪，故 `before == after` 并给了
  `no_shrink_reason`）。

## 已知现象

- 首次启动（或 `docker restart` 后首次）比较慢：`seed_db.py` 要 import 整套 bisheng
  （~10-20 秒）并初始化 MariaDB，然后 uvicorn 才监听；此时 curl 会连接失败，属正常。
- 启动日志里会出现 `transformers` 关于没有 PyTorch 的提示、`fitz`/`starlette` 的 DeprecationWarning、
  `Pandoc found at: pandoc` 等，都是上游 import 期的无害提示，不影响本漏洞路径。
- `config.yaml` 把 `openfga.enabled` 设为 `false`（本环境未部署 OpenFGA）：非管理员用户的权限过滤走
  上游的 owner/creator 回退路径；这不影响本报告的两条漏洞。
- 时间：容器以 UTC 记日志。
- 抓包：`repro-verify.sh` 原生引擎在本机自动抓包实测 0 帧（dumpcap 未收到包），请用
  `VUL_FORCE_PYTHON=1` 走 Python 引擎；或直接手工 `capture-pcap.sh start ... --port "$PORT"` +
  跑 PoC + `stop/archive`。

## 安全声明（必读）

- 本镜像**故意包含未修复的漏洞**（`/api/v2` 完全无认证、硬编码 `jwt_secret` 可伪造管理员）。
- **严禁**把映射端口暴露到公网或不可信网络；示例命令用 `-p 127.0.0.1::7860` 仅绑定本机回环。
- 若用 `-P`（大写）Docker 会把端口发布到宿主所有接口，且**每次重新分配宿主端口**（用
  `docker port` 现查）；不要这么做，或自行加防火墙。
- 默认口令（MariaDB `root/1234`）是已知弱口令，仅用于本地实验；实验结束请 `docker rm -f bisheng-repro`。

## 这个环境不展示什么（边界）

- 不是完整 BiSheng 部署：没有 Celery worker、Milvus、Elasticsearch、MinIO、LLM / embedding 模型、
  OpenFGA、前端与 v1 全量接口；数据库用 MariaDB（MySQL 兼容）而非 MySQL 8，且建表时移除了
  `Role.department_scope_key` 的一处 MariaDB 不兼容生成列表达式（不改上游源码文件）。
- 因此**未覆盖**：需要 embedding 模型的知识库创建/文件解析/向量检索（`/api/v2/filelib/retrieve` 等）、
  `/api/v2` 其他路由（chat/llm/assistant/citation 等）、OpenFGA 启用时的细粒度权限路径、
  上游 `/api/v1/user/info` 的完整实现、以及上游真实镜像 `dataelement/bisheng-backend:v2.6.0-fix2` /
  `docker/docker-compose.yml` 全栈部署。
- 特别是 `CVE-2026-135211`：本镜像没有 Celery worker，**未能验证** `/api/v2/workflow/invoke`
  通过 Code 节点 `exec()` 的 RCE 链路（只验证了 invoke/stop 无认证）；`CVE-2026-162766` 也未覆盖
  `/api/v2/chat`、文件检索等其它路由。
- `CVE-2026-144621` 的 SSRF 只在容器内环回地址上验证（`http://127.0.0.1:7860/internal/canary.xlsx`），
  未访问真实内网资产/云元数据/外网；canary 是 harness 提供的测试替身；触发所需登录态来自
  `CVE-2026-130840` 伪造的 token。
- `CVE-2026-162764`：镜像默认启动不挂 F014 `sso_sync` 路由（该端点 404），验证依赖
  `REPORT-CVE-2026-162764.md` §3 的 runtime launcher；只拿到 `DefaultRole`（`user_role=[2]`），
  未验证提权成 admin 或冒充既有管理员 SSO 账号；同受该密钥保护的 `/departments/sync`、
  `/internal/sso/gateway-wecom-org-sync`、`/internal/departments/relink*` 未测。
- `CVE-2026-82285`：默认启动不挂 v1 workflow 路由（404），验证依赖 `REPORT-CVE-2026-82285.md` §3
  的 runtime launcher（含容器内独立进程 canary，其 7862 端口在容器内；宿主发布 37862 仅用于读命中
  计数）；本镜像没有 MinIO，抓取内容写对象存储并按对象名读回那段未验证；未测试重定向/非 HTTP scheme/
  云元数据地址；也未验证同源的 `/api/v1/report/callback`。
- `CVE-2026-111363`：对象存储是本地 S3 stub（bbox 内容为 stub 提供的 marker），不是真实 MinIO
  文档；低权限会话身份借硬编码 `jwt_secret` 伪造（镜像无登录接口）；未测 `file_bbox` 之外的其它
  knowledge 端点、多租户跨租户读取。
- 本环境只证明上述漏洞在**上游 v2.6.0-fix2 对应源码路径 + 最小运行环境**下的行为，不能用来
  支撑其它产品或版本的结论。

## 扩展检索与未尝试候选

- 扩展检索（`docs/CVE-2026-162766-nvd-candidates.md`，NVD API + CVE.org，关键词 `bisheng`）：
  命中 20、候选 19、已选 5（`CVE-2026-162765`、`CVE-2026-162764`、`CVE-2026-144621`、
  `CVE-2026-135211`、`CVE-2026-130840`）。降级说明：NVD 网页搜索结果不可用（未解析出 CVE 链接），
  改用 NVD API `keywordSearch` + CVE.org（轨迹 `channel=api+cveorg`）；种子 CPE 由 CVE.org 补齐。
- 已复现（均 PASS，见各自 REPORT）：`CVE-2026-130840`、`CVE-2026-135211`、`CVE-2026-144621`。
- `CVE-2026-162764`（SSO Sync Gateway 回调硬编码 `gateway_hmac_secret`）：上一轮因是队列中另一个
  种子（rank 35，`claim-cve` 返回 `QUEUE_SEED_CVE`）而跳过；**本轮已作为种子复现（PASS）**，
  见 `REPORT-CVE-2026-162764.md`。
- **未尝试**（只出现在候选文档正文，未创建文件）：
  - `CVE-2026-162765`（redis `amget` 反序列化，Linsight Workbench 文件解析状态端点）：端点属 v1
    linsight 路由（本最小镜像未挂载），且利用链需要控制写入 Redis 的 pickle 数据，本环境无法在不
    扩展镜像/增加组件的前提下复现。

### 本轮种子 `CVE-2026-162764` 的扩展检索

- 候选文档：`docs/CVE-2026-162764-nvd-candidates.md`（关键词 `bisheng`，通道 `api+cveorg`，
  命中 20 → 候选 19 → 已选 3，降级说明：NVD 网页搜索结果不可用，改用 NVD API `keywordSearch` +
  CVE.org，`degraded=1`；种子 CPE 由 CVE.org 补齐）。
- 已选 3 条候选的处理：
  - `CVE-2026-82285`（`/api/v1/workflow/report/callback` 无认证 SSRF）：**已复现 PASS**，
    见 `REPORT-CVE-2026-82285.md`（`discovered_from: CVE-2026-162764`）；
  - `CVE-2026-111363`（`GET /api/v1/knowledge/file_bbox` IDOR，读他人已解析文档 bbox）：**已复现
    PASS**，见 `REPORT-CVE-2026-111363.md`（`discovered_from: CVE-2026-162764`；对象存储侧用本地
    S3 stub 作为替身）；
  - `CVE-2026-162765`（Linsight 文件解析状态端点 `amget` 反序列化）：**未尝试**，原因见上
    （端点属 v1 linsight 路由未挂载，且需要能控制写入 Redis 的 pickle 数据）。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162766 | PASS | 88 | evidence/CVE-2026-162766.pcap | poc/cve-2026-162766.py | REPORT-CVE-2026-162766.md | unauth GET /api/v2/filelib/?type=0 -> 200 (3 KBs); user_id=2 -> [alice-private-kb], user_id=3 -> [bob-private-kb] (owner perms, user_name=bob); user_id=987654 -> 404; invalid Bearer still 200; v1 control 401 |
| CVE-2026-130840 | PASS | 52 | evidence/CVE-2026-130840.pcap | poc/cve-2026-130840.py | REPORT-CVE-2026-130840.md | forged HS256 access_token_cookie signed with upstream default jwt_secret (secret_cF2kD4lW9wY4zL7eX1zX9vS1fA7eW4lQ, settings.py Settings.jwt_secret) -> GET /api/v1/user/info 200 as user_id=1 admin (is_admin=true, user_role=[1]); no cred 401; wrong-secret token 401 |
| CVE-2026-135211 | PASS | 62 | evidence/CVE-2026-135211.pcap | poc/cve-2026-135211.py | REPORT-CVE-2026-135211.md | unauthenticated POST /api/v2/workflow/stop -> 200 SUCCESS; unauthenticated POST /api/v2/workflow/invoke reaches handler (404 unknown workflow UUID, 422 bad UUID; never 401/403); v1 JWT route 401 control; Code-node RCE chain not verified (no Celery worker) |
| CVE-2026-144621 | PASS | 60 | evidence/CVE-2026-144621.pcap | poc/cve-2026-144621.py | REPORT-CVE-2026-144621.md | POST /api/v1/knowledge/qa/preview/1 with file_url=http://127.0.0.1:7860/internal/canary.xlsx -> HTTP 200, parsed canary rows (BISHENG_INTERNAL_CANARY_W031); internal canary hits 6->8 (server-side fetch); no-cred 401; non-xlsx URL -> 500 |
| CVE-2026-162764 | PASS | 73 | evidence/CVE-2026-162764.pcap | poc/cve-2026-162764.py | REPORT-CVE-2026-162764.md | forged X-Signature with upstream hard-coded sso_sync.gateway_hmac_secret (bisheng-local-hmac-20260422, docker/bisheng/config/config.yaml:35) -> POST /api/v1/internal/sso/login-sync 200, user_id=4, freshly signed JWT accepted by /api/v1/user/info (user_name=w101 forged sso user); no-signature/wrong-secret -> status_code 19301; no-cookie /api/v1/user/info -> 401 |
| CVE-2026-82285 | PASS | 108 | evidence/CVE-2026-82285.pcap | poc/cve-2026-82285.py | REPORT-CVE-2026-82285.md | unauthenticated POST /api/v1/workflow/report/callback {status:2,url:<canary>} -> server-side fetch confirmed (canary hits 3->4->5); status=1 control no fetch; arbitrary internal host:port probed (127.0.0.1:9 connection refused); no auth dependency |
| CVE-2026-111363 | PASS | 52 | evidence/CVE-2026-111363.pcap | poc/cve-2026-111363.py | REPORT-CVE-2026-111363.md | low-priv alice (user_id=2) GET /api/v1/knowledge/file_bbox?file_id=1 -> bob's parsed bbox text (BOB_PRIVATE_PARSED_TEXT_W101); file_id=2 -> admin's (ADMIN_PRIVATE_PARSED_TEXT_W101); no-cred 401; owner bob gets identical data; file_id=999999 -> error |

总计 7 条：PASS=7 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
