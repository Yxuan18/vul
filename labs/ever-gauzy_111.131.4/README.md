# Ever Gauzy 111.131.4 漏洞复现交付

本目录是 **Ever Gauzy**（ever-co/ever-gauzy）受影响版本 **111.131.4**（受影响区间 `< 111.132.0`，
取最后一个受影响发布 tag `v111.131.4`）的最小可复现 Docker 环境与证据，用于复现：

| CVE | 简述 | 类型 |
|---|---|---|
| CVE-2026-162662 | 公共 plugin 路由（`/api/plugins*`、`/api/plugin-categories/:id`）缺授权：未认证展开 `relations` 读取跨租户明文插件凭据、租户配置、订阅者与账单 | 种子（受影响 `< 111.132.0`） |
| CVE-2026-157929 | 密码重置（`AuthService.resetPassword`）后未吊销既有会话：重置前签发的 access/refresh token 仍可用，旧 refresh token 仍能换发新 token 对 | 扩展（NVD/CVE.org 关键词扩展，`discovered_from: CVE-2026-162662`；受影响 `< 111.336.2`） |

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162662 | PASS | 50 | evidence/CVE-2026-162662.pcap | poc/cve-2026-162662.py | REPORT-CVE-2026-162662.md | 未认证 GET /api/plugins?relations=settings,pluginTenants,subscriptions.billings,subscriptions.subscriber 读取跨租户明文插件凭据/配置/账单/订阅者（同时命中 /api/plugins/:id 与 /api/plugin-categories/:id） |
| CVE-2026-157929 | PASS | 115 | evidence/CVE-2026-157929.pcap | poc/cve-2026-157929.py | REPORT-CVE-2026-157929.md | 密码重置（reset-password 200）后旧密码失效、新密码可登录，但重置前签发的 access token 仍被 /api/user/me 接受(200)，旧 refresh token 仍可经 /api/auth/refresh-token 换发新 token 对(200)：重置未吊销既有会话（CWE-613） |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、外部 tar 校验和、瘦身审计、CVE 条目与证据绑定） |
| `REPORT-CVE-2026-162662.md` | 种子漏洞复现报告（PASS，含 PCAP 逐流摘要与边界） |
| `poc/cve-2026-162662.py` | 种子单文件 PoC（仅 Python 标准库，直接 `python3` 可跑） |
| `evidence/CVE-2026-162662.pcap` | 种子验证运行的真实抓包（50 帧，含 nonce 与泄露响应；`SHA256SUMS` / `MAP.tsv` 登记） |
| `REPORT-CVE-2026-157929.md` | 扩展候选复现报告（PASS，含 PCAP 逐流摘要与边界） |
| `poc/cve-2026-157929.py` | 扩展候选单文件 PoC（同上） |
| `evidence/CVE-2026-157929.pcap` | 扩展候选验证运行的真实抓包（115 帧，含 nonce 与会话失效证据；`SHA256SUMS` / `MAP.tsv` 登记） |
| `docs/CVE-2026-162662-nvd-candidates.md` | 扩展检索记录（关键词、候选表、复现结果） |
| `README.md` | 本文件 |

## 镜像与外部 tar

- 镜像 digest：`sha256:7424bc3e3c49974345c17283fd4949048247479efe1b6154fa3df53f62bdc0ad`
  （与 `MANIFEST.json` 的 `image.digest` 及各 CVE 的 `verified_on` 一致；镜像大小 1,474,089,607 字节）
- 镜像 tar **不在交付目录内**，位于交付目录之外的外部 tar 目录（本流水线为 `docker_tar`）。
  按 `*.tar` 自发现，校验和/字节数以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：

  ```bash
  ls -l *.tar                      # 在外部 tar 目录中按名称自行发现
  sha256sum *.tar                  # 与 MANIFEST 的 image.tar_sha256 对比
  ```

- 导入与定位镜像（不写死含内部前缀的镜像名，自发现）：

  ```bash
  docker load -i *.tar
  IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':111.131.4$' | head -1)
  echo "$IMG"
  ```

- 镜像构成：基于 `node:26.12.1-alpine3.24`，内嵌官方 `v111.131.4` 源码构建出的 API（`/srv/gauzy/dist/apps/api`，
  未修改应用代码）与运行时依赖闭包（`/srv/gauzy/node_modules`）、上游静态资产，
  以及复现用入口脚本 `/srv/gauzy/entrypoint.sh` 与 fixture 脚本 `/srv/gauzy/seed.js`。
- 数据库：上游默认 `DB_TYPE=better-sqlite3`，数据文件 `/srv/gauzy/data/gauzy.sqlite3`，首次启动由
  `DB_SYNCHRONIZE=true` 自动建表（未使用 PostgreSQL，见「不展示什么」）。

### 镜像瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes：9675098437（未优化首版：整仓 dev 安装 + 源码树 + 构建产物）
- after_bytes：1474089607（最终镜像）
- methods：`multi-stage-build`；`dependency-closure-prune`（按 `dist/apps/api/main.js` 与
  `@gauzy/*` 服务端包的依赖闭包裁剪 `node_modules`，去掉 Angular/Nx/测试等 dev 依赖）；
  `slim-base-node-26.12.1-alpine3.24`；`copy-node-modules-with-chown-at-copy-time`
  （详见 `MANIFEST.json` 的 `image.slimming`）

## 启动与访问

镜像已带默认 ENV（生产模式 + 固定复现用 JWT/口令 + SQLite 同步），直接启动即可：

```bash
docker run -d --name gauzy-repro -P "$IMG"
docker port gauzy-repro 3000/tcp     # 形如 127.0.0.1:32842 → 容器内 3000；-P 每次重建都会换端口
```

- 容器内 API 端口：`3000`，REST 前缀 `/api`（如 `http://127.0.0.1:32842/api/plugins`）。
- 启动流程（入口脚本自动完成）：清空旧 SQLite → 启动 API → 等待内置种子与建表完成（日志
  `Listening at http://0.0.0.0:3000/api`，首启约 1 分钟）→ 写入漏洞复现 fixture →
  日志出现 `Gauzy API ready`。**必须等到该行再跑 PoC**（否则插件 fixture 尚未写入）。
- 停止/清理：`docker rm -f gauzy-repro`。

### 默认凭据与可覆盖环境变量

- 上游内置种子账号（仅本地复现用，**口令已改成非公开固定值**，由镜像 ENV 提供，可 `-e` 覆盖）：
  - Super Admin：`admin@ever.co` / `ReproAdminPass2026A1`（`DEMO_SUPER_ADMIN_PASSWORD`）
  - Local Admin：`local.admin@ever.co` / `ReproLocalAdmin2026B2`（`DEMO_ADMIN_PASSWORD`）
  - Employee：`employee@ever.co` / `ReproEmployee2026C3`（`DEMO_EMPLOYEE_PASSWORD`）
- JWT / session 密钥为固定复现值（`JWT_SECRET`、`JWT_REFRESH_TOKEN_SECRET`、
  `JWT_VERIFICATION_TOKEN_SECRET`、`EXPRESS_SESSION_SECRET`），生产模式要求非默认值，可用 `-e` 覆盖。
- 数据库：SQLite，路径 `/srv/gauzy/data/gauzy.sqlite3`（`DB_PATH` 可覆盖）。
  其余可覆盖变量：`API_PORT`、`NODE_ENV`、`DB_SYNCHRONIZE` 等。
- **种子 PoC（CVE-2026-162662）完全不需要凭据**；这些账号仅用于正常登录/人工浏览环境。
- 扩展候选 PoC（CVE-2026-157929）用 `admin@ever.co` 作为受害者账号（模拟攻击者已窃取会话），每次运行会把它
  的密码在两个强口令 `ReproAdminPass2026!A` / `ReproRotated2026#B` 之间轮换（可重复运行；种子 PoC 不依赖登录）。

### 种子数据（fixture，镜像内 `seed.js` 自动写入）

- 插件 `Gauzy Finance Bridge`（`a1111111-1111-4111-8111-111111111111`）与分类 `Finance`
  （`c2222222-2222-4222-8222-222222222222`）；
- 2 个租户：上游种子 `Default Tenant`（配置标记 `ACME-8841`）与额外插入的 `Globex Tenant`
  （`b6666666-6666-4666-8666-666666666666`，配置标记 `GLBX-2207`）；
- `plugin_settings` 明文凭据：`STRIPE_SECRET_KEY=sk_live_gauzy_repro_51QxV9pLm2`、
  `SMTP_PASSWORD=GauzyMailPass!2026#Repro`、`BANK_API_TOKEN=bank_tok_9f3c7a1e_acme`、
  `GLOBEX_BILLING_PORTAL_TOKEN=glbx_portal_tok_7d2e9c4a_tenant_b`（Globex 租户级）；
- 订阅（订阅者 `admin@ever.co` 与 `ap@globex.example`）与 3 条账单（`INV-2026-0001`、
  `INV-2026-0002` 各 499 USD；Globex `INV-2026-0017` 1280 EUR 年费）。

## 一键验证

```bash
PORT=$(docker port gauzy-repro 3000/tcp | sed 's/.*://')

# 种子 CVE-2026-162662
REPRO_NONCE=demo-nonce-123456 python3 poc/cve-2026-162662.py --target "http://127.0.0.1:$PORT"

# 扩展候选 CVE-2026-157929（会轮换 admin@ever.co 口令；与上一次运行间隔 ≥60 秒，避免登录限流 429）
REPRO_NONCE=demo-nonce-123456 python3 poc/cve-2026-157929.py --target "http://127.0.0.1:$PORT"
```

种子预期最后一行：`REPRO_VERDICT: PASS ...`，且逐项 `[PASS]`：未认证 `GET /api/plugins?relations=settings,pluginTenants,subscriptions.billings,subscriptions.subscriber`
返回 200 并携带两个租户的明文凭据/配置/账单/订阅者；同时 `/api/plugins/:id` 与 `/api/plugin-categories/:id` 命中。
对照：未认证 `GET /api/plugin-categories` 返回 401；不带 `relations` 的 `/api/plugins` 不含敏感数据。

扩展候选预期最后一行：`REPRO_VERDICT: PASS ...`（逐项 `[PASS]`）：受害者登录 → 重建 reset token 完成 `POST /api/auth/reset-password`（201）
→ 旧密码登录 401、新密码登录 200（重置生效），但**重置前**的 access token 仍能 `GET /api/user/me`（200），旧 refresh token 仍能
`POST /api/auth/refresh-token` 换发新 token 对（200）。对照：未认证 `/api/user/me` 401、伪造 reset token 400。
（无 SMTP 的复现环境里，PoC 用镜像内固定 `JWT_SECRET` 重建服务端本应邮件发出的 reset token——只是让离线复现能完成重置，不是漏洞的一部分。）

原始证据（不需要重跑）：
- `evidence/CVE-2026-162662.pcap`（50 帧，sha256 `73422db16a55e0cffd708ad38e3d23027526cb313adfdb0dc733b9e16c83257b`，
  nonce `RV-58e8505b4142fd1080ff2055` 出现 5 次）；
- `evidence/CVE-2026-157929.pcap`（115 帧，sha256 `ba28487c03a333a2e43e934870523a70ab285cf4758eac78571a3e5d5a5775a5`，
  nonce `RV-a9615878808f1017dd30ba85` 出现 10 次）；
- `REPORT-CVE-2026-162662.md` / `REPORT-CVE-2026-157929.md` §5 有逐流摘要与字段摘录。

## 已知现象

- **首次启动约 1 分钟**：上游在空库上自动建表（数百张表）并执行内置种子，期间日志刷大量 `SEEDING ...`、
  若干 `WARN`（OAuth/Jitsu/Auth0 未配置、`ENCRYPTION_KEY` 未设置等）均属正常，不影响本漏洞。
  等 `Gauzy API ready` 出现后再访问。
- **数据库只在首次启动时初始化**：入口脚本用 `/srv/gauzy/data/fixture-seeded.flag` 标记；重启同一容器不会重置
  （按 `README` 的 `docker run` 新建容器会得到干净的库）。想重置：`docker rm -f gauzy-repro` 后重建。
- **自动抓包可能 0 帧**：本 PoC 请求很快，`repro-verify.sh --capture-port` 的自动抓包有时在 dumpcap 就绪前
  就已完成，PCAP 0 帧（fail-closed 判 FAIL）。请按报告 §4 的手工抓包流程（`capture-pcap.sh start` → 等 2 秒 →
  跑 PoC → `stop` → `archive` → `repro-verify --pcap ... --nonce ...`）。
- **认证端点限流**：登录 5 次/分钟、`request-password` 与 `reset-password` 各 3 次/分钟（上游 `@Throttle`）。
  连续两次运行扩展候选 PoC（含 `repro-verify` 重跑）请间隔 **≥60 秒**；否则会返回 429（PoC 会短暂等待重试，仍失败则 UNVERIFIED）。
- 上游 `preload-env` 会以 override 方式加载工作目录的 `.env` / `.env.local`；本镜像**不包含**这两个文件
  （目录内只有 `dist/apps/api`、`node_modules`、`apps/api/{src/assets,public}`、`seed.js`、`entrypoint.sh`）。
  不要在容器工作目录放 `.env.local`，否则可能覆盖 `DB_SYNCHRONIZE`/`NODE_ENV`/JWT 密钥导致启动失败。
- 镜像以 `node`（uid 1000）运行；健康状态下 `docker logs` 有 `Gauzy API ready ... (pid N)`。

## 安全声明

- 本镜像为**漏洞复现环境**，使用固定明文凭据/密钥与弱示例账号，**严禁暴露到公网或不可信网络**；
  只应在 `127.0.0.1` 或隔离网络内使用，用完即删容器。示例启动可用
  `docker run -d --name gauzy-repro -p 127.0.0.1::3000 "$IMG"` 限制只在回环监听。
- 镜像内含明文测试凭据（`sk_live_gauzy_repro_...` 等为**虚构测试值**，不是真实密钥）。
- 抓包与验证仅在本机回环进行；不要对未授权目标使用 PoC。

## 不展示什么（边界）

- 只验证了 **SQLite + TypeORM** 默认组合，未验证 PostgreSQL/MySQL/mikro-orm 模式；只验证了读取路径，
  未验证写接口/订阅管理接口的授权。
- 只验证了匿名未认证访问；未测登录态下的跨租户对比（匿名已足以证明缺少授权）。
- 只取了受影响区间内最后一个发布 tag `v111.131.4`，未逐个验证更早 tag；环境**不含**修复版本
  `v111.132.0`，无法在本环境做修复后回归对照（修复代码差异见报告 §8）。
- 本镜像为最小 API 复现环境：无 Web 前端、无 Redis/MinIO/OpenSearch 等 compose 依赖服务。
- 种子中的用户/插件/账单为**合成 fixture**，不是真实客户数据。
- 扩展候选 CVE-2026-157929：只验证了 `GET /api/user/me` 与 `POST /api/auth/refresh-token` 两个旧令牌入口；未核对上游
  111.336.2 修复补丁；无 SMTP 环境中 reset token 由固定 `JWT_SECRET` 重建（模拟受害者点击邮件链接），真实场景下
  “完成一次密码重置”是需要受害者动作的前提。细节见 `REPORT-CVE-2026-157929.md` §7。
