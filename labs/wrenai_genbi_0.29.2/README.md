# WrenAI GenBI Classic 0.29.2 漏洞复现交付（CVE-2026-159283，含扩展候选）

本目录是针对 **WrenAI GenBI Classic**（Canner/WrenAI `legacy/v1`，`WREN_PRODUCT_VERSION=0.29.2`，
wren-ui 0.32.2）一组公告的可复现环境 + 证据。

结论摘要：

- **CVE-2026-159283（种子）PASS** —— 未认证的 GraphQL `saveDataSource` 可替换单例项目的数据源，
  匿名 `settings` 同时泄露数据源 host/port/user/database；再发一个不可达数据源即可删掉项目行（DoS）。
  详见 `REPORT-CVE-2026-159283.md`。
- **CVE-2026-159282（扩展）PASS** —— `/api/v1/run_sql` 无认证，匿名 POST 返回数据源真实行。
  详见 `REPORT-CVE-2026-159282.md`。
- **CVE-2026-159284（扩展）PASS** —— 数据源口令用硬编码常量（`sementic`/`layer`）加密后存入
  `db.sqlite3`，离线即可解密。详见 `REPORT-CVE-2026-159284.md`。
- **CVE-2026-159286（扩展）UNVERIFIED** —— `run_sql` 层的表级授权缺失在本环境可观测，但“语义层
  MDL 规划门被穿过”依赖真实 wren-engine-ibis，本镜像未包含，无法判定。详见 `REPORT-CVE-2026-159286.md`。
- 另有一条扩展候选 CVE-2026-159285 未尝试（wren-ai-service 组件不在本单容器镜像内），
  检索与跳过说明见 `docs/CVE-2026-159283-nvd-candidates.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、每条 CVE 的结论/证据字段） |
| `REPORT-CVE-2026-159283.md` 等 4 份 | 逐条复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159283.py` 等 4 个 | 可独立运行 PoC（末行 `REPRO_VERDICT: PASS|UNVERIFIED|FAIL ...`） |
| `evidence/*.pcap` | 3 份真实抓包（PASS 条目，含本次 nonce）；UNVERIFIED 条目未收集 pcap |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-159283-nvd-candidates.md` | 扩展检索候选表与复现结果 |
| `README.md` | 本文件 |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机为 `/home/wsl/chat/docker_tar/`）；
校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes` 为准（不要依赖 `.tar.sha256` 伴生文件）。

## 镜像

- 标签：`wrenai-genbi:0.29.2`
- digest：`sha256:6e41eb2b8911a83b1aded77501cd773bbbae8059bb849abc450c5663f2f21d57`（role=repro）
- 构成：
  - 底座：官方 `ghcr.io/canner/wren-ui:0.32.2`（Canner/WrenAI `legacy/v1` tag `v1-final` 的
    `docker/docker-compose.yaml` 指定的 wren-ui 版本；应用代码/依赖未改动）
  - 本地 PostgreSQL 15：`legit_db`（`legit_ui`/`legit_pw`，表 `legit_orders`、`legit_customers`）与
    `attacker_db`（`attacker_ui`/`attacker_pw`，表 `attacker_cards`）
  - 下游最小服务 `/opt/wrenenv/stub_services.js`：
    - ibis 兼容 metadata/query 服务（127.0.0.1:8000），按调用方给出的 connectionUrl 真实连接 PostgreSQL；
      **不实现** wren-core 的 MDL 规划/重写（`manifestStr` 被忽略）
    - wren-ai-service 最小桩（127.0.0.1:5555）：`DELETE /v1/semantics`、
      `POST /v1/semantics-preparations`、`GET /v1/semantics-preparations/<id>/status`、
      `POST/GET /v1/question-recommendations`
  - 入口 `/opt/wrenenv/entrypoint.sh`：起 PostgreSQL → 起桩 → 清空并重建 sqlite →
    `yarn knex migrate:latest` → 起 Next.js standalone（:3000）→ seed 一个“已配置、已建模、已部署”的
    单例项目（`legit_db` + 模型 `legit_orders` + 一次成功 deploy）

### 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：708780576（同内容未瘦身构建 `wrenai-genbi:0.29.2-before`：保留 apt lists/deb 缓存、
  docs/man/locale、postgresql bitcode/pgxs/include、Debian 默认 cluster、apt 推荐包等）
- after_bytes：612824347（最终镜像）
- methods：`no-install-recommends`、`same-layer-apt-cache-docs-locale-cleanup`、
  `drop-postgresql-bitcode-pgxs-include`、`drop-debian-default-cluster`
- 瘦身后已用最终 digest 重新跑 `verify-image.sh` 与 `repro-verify.sh`，
  `slimming.verified_digest` = 镜像 digest（见 `MANIFEST.json`）

## 导入与校验

```bash
# 外部 tar 放在 /home/wsl/chat/docker_tar/（交付目录之外），文件名可用 *.tar 自发现
sha256sum /home/wsl/chat/docker_tar/*.tar | grep -F "$(python3 -c "import json;print(json.load(open('MANIFEST.json'))['image']['tar_sha256'])")"
docker load -i /home/wsl/chat/docker_tar/*.tar
docker images | grep 'wrenai-genbi'
```

## 启动

```bash
docker run -d -P --name wrenai-genbi-repro wrenai-genbi:0.29.2
docker port wrenai-genbi-repro 3000/tcp            # 取宿主端口（-P 每次重新分配，端口不固定）
docker logs wrenai-genbi-repro | grep 'WRENENV: READY'   # 约 10-20 秒就绪
```

- 容器内服务监听 `3000/tcp`（wren-ui Next.js，含 GraphQL `/api/graphql` 与 `/api/v1/*`）。
- 每次容器启动都会：清空 `/app/data/db.sqlite3` → 迁移 → 重新 seed。因此**每次重启都回到干净的
  预置状态**（项目 data source = `legit_db`，模型 `legit_orders`，已部署）。
- 预置凭据（仅本地实验用）：
  - 数据源 `legit_db`：`legit_ui` / `legit_pw`（host 127.0.0.1:5432）
  - 攻击者库 `attacker_db`：`attacker_ui` / `attacker_pw`（表 `attacker_cards`）
  - PostgreSQL 本机 trust 认证（不校验口令，仅限本地实验）
- 可覆盖环境变量：`PORT`（wren-ui 监听端口，默认 3000）、`SQLITE_FILE`；`WREN_PRODUCT_VERSION`
  默认 0.29.2（显示在 `settings.productVersion`）。
- 实验性：镜像内 `TELEMETRY_ENABLED=false`（不外发遥测）。

## 一键验证

```bash
P=$(docker port wrenai-genbi-repro 3000/tcp | head -1 | sed 's/.*://')

# 0) 页面：应返回 HTTP 200，标题 "Wren AI"
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:$P/

# 1) 匿名 settings（无需任何凭据；应看到 legit-orders-db / legit_db，且不含 password）
curl -s --noproxy '*' -H 'Content-Type: application/json' \
  -d '{"query":"query { settings { productVersion dataSource { type properties } } }"}' \
  http://127.0.0.1:$P/api/graphql

# 2) 逐条 PoC（注意：种子 PoC 末尾会删掉项目行，需在全新容器上跑；扩展 PoC 有自恢复逻辑）
python3 poc/cve-2026-159283.py --target http://127.0.0.1:$P   # REPRO_VERDICT: PASS ...
python3 poc/cve-2026-159282.py --target http://127.0.0.1:$P   # REPRO_VERDICT: PASS ...
python3 poc/cve-2026-159284.py --target http://127.0.0.1:$P   # REPRO_VERDICT: PASS ...
python3 poc/cve-2026-159286.py --target http://127.0.0.1:$P   # REPRO_VERDICT: UNVERIFIED ...

# 3) 完整抓包验证（需全新容器）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-159283.py \
    --target http://127.0.0.1:$P --cve CVE-2026-159283 \
    --capture-port $P --iface lo --max-secs 120 --update-manifest
```

## 已知现象（不是坏了）

- **首次启动需要约 10-20 秒**：PostgreSQL 起来 + knex 迁移 44 个 migration + Next.js 起 + seed，
  之后日志出现 `WRENENV: READY ...`。
- **必须 `--iface lo` 抓包**：容器端口经 docker-proxy 在宿主环回上，WSL2 下 dumpcap 打开接口后约
  1-2 秒才投递包；PoC 末尾各留了约 2 秒等待，否则 PCAP 帧数偏少。
- **每次验证用全新容器**：种子 PoC 的“可用性变体”最后一步会删掉项目行（这正是漏洞效果）。
  扩展 PoC 自带自恢复（用同一个未认证 API 把 `legit_db` 项目重建回来），但为了证据干净，
  每条 CVE 的正式验证都用了全新容器。
- **`settings` 不返回 password**：wren-ui 的 `SENSITIVE_PROPERTY_NAME` 过滤了 `password`，
  泄露的是 host/port/user/database（与公告一致）。
- **`/api/v1/run_sql` 需要项目已部署**：`deployService.getLastDeployment` 只认 status=SUCCESS 的
  deploy_log；镜像 seed 已做一次 `deploy(force:true)`。若手工把项目 reset 掉，需要再调一次
  `mutation { deploy(force: true) }`（同样是未认证的）。
- **wren-ui 日志会有一些报错**（例如 `API_RUN_SQL ... INVALID_SQL_ERROR` 是 PoC 的对照请求触发的
  正常错误；`No project found` 是 DoS 变体后的预期状态），不是镜像坏了。
- 镜像内有 `psql`（`postgresql-client-15`）便于排查：`docker exec -it wrenai-genbi-repro psql -h 127.0.0.1 -U postgres -l`。

## 安全声明

- 本镜像是**漏洞复现环境**，不是生产部署：预置口令很弱（`legit_pw`/`attacker_pw`，PostgreSQL 本机
  trust 认证），wren-ui 无任何认证；`-P` 会把端口发布到宿主**所有接口**。
- **严禁暴露公网或不可信网络**；只在隔离的本地实验/离线环境使用，用完 `docker rm -f wrenai-genbi-repro`。
- 不要把本镜像的数据库、口令、配置用于真实系统。

## 边界（这个环境不展示什么）

- 未包含官方 compose 栈里的 `wren-engine`、`wren-ai-service`、`wren-engine-ibis`（约 860MB 压缩镜像，
  需 wren-core、LLM key、qdrant）。下游用两套最小等价服务代替：ibis 兼容 metadata/query（**真实**连接
  PostgreSQL，但**不做** MDL 规划/重写）与 wren-ai-service 桩（只实现 reset/deploy/推荐问题的最小端点）。
- 因此：**wren-ui 的认证/授权缺陷（本条 PASS 的 3 个 CVE）是真实产品代码路径**；而依赖 MDL 规划层的
  行为（CVE-2026-159286 的核心主张）无法在此镜像验证（UNVERIFIED）。
- 没有 AI/LLM 生成 SQL 的链路（无 `OPENAI_API_KEY`），也没有 ask/thread 数据面（CVE-2026-159285 未尝试）。
- CVE-2026-159284 的“读到 db.sqlite3”前提在本环境用 `docker exec cat` 代表（公告本身也是用
  `docker cp`），未在纯网络面找到读原语。
- 只覆盖版本 0.29.2（wren-ui 0.32.2）；未覆盖 0.29.0/0.29.1 或其它版本。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159283 | PASS | 145 | evidence/CVE-2026-159283.pcap | poc/cve-2026-159283.py | REPORT-CVE-2026-159283.md | WrenAI GenBI Classic 0.29.2(wren-ui 0.32.2) /api/graphql 无认证：匿名 settings 泄露 legit_db 的 host/port/user/database；匿名 saveDataSource 成功把单例项目数据源换成 attacker_db(pwned-RV-db819455cd97223eb5268435)，随后匿名 listDataSourceTables 返回 attacker_cards、listModels 清空且 onboardingStatus ONBOARDING_FINISHED→DATASOURCE_SAVED；再发不可达端口(127.0.0.1:1)令项目被删、settings 报 No project found |
| CVE-2026-159282 | PASS | 48 | evidence/CVE-2026-159282.pcap | poc/cve-2026-159282.py | REPORT-CVE-2026-159282.md | WrenAI GenBI 0.29.2(wren-ui 0.32.2) /api/v1/run_sql 无认证：匿名 POST 执行 SELECT ... FROM legit_orders 返回 HTTP 200 与 3 行真实记录 alice/bob/carol（金额 120.50/33.00/780.25，含 nonce 探针列）；无效 SQL 对照返回 400 INVALID_SQL_ERROR，整个请求未携带任何凭据 |
| CVE-2026-159284 | PASS | 12 | evidence/CVE-2026-159284.pcap | poc/cve-2026-159284.py | REPORT-CVE-2026-159284.md | WrenAI GenBI 0.29.2(wren-ui 0.32.2) 硬编码密钥：db.sqlite3 的 project.connection_info.password 以 '{base64(iv)}:{base64(ct)}' 密文存储（s7tEI6IMH9jClFBJW+9ghg==...)；容器内无 ENCRYPTION_* 覆盖项，用源码公开默认值 encryptionPassword='sementic'/encryptionSalt='layer'（PBKDF2-HMAC-SHA512 1000 次 + AES-256-CBC）离线解密得到数据源口令 'legit_pw'（容器=wrenai-genbi-repro） |
| CVE-2026-159286 | UNVERIFIED | - | - | poc/cve-2026-159286.py | REPORT-CVE-2026-159286.md | WrenAI GenBI 0.29.2 /api/v1/run_sql 层无表级授权检查：匿名 SQL 引用未建模表 legit_customers 在本环境由 ibis-compat stub 直连 PostgreSQL 返回 2 行(alice/bob)；但真实语义层（MDL/wren-core 规划门）由 wren-engine-ibis 提供，本单容器环境的 ibis-compat stub 未实现该规划层，故无法确认真实栈是否放行未建模物理表 —— 该候选核心主张未验证 |

总计 4 条：PASS=3 FAIL=0 UNVERIFIED=1
<!-- STATUS:END -->
