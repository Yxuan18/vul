# drytrix_timetracker_5.22.0 — DRYTRIX TimeTracker 5.22.0 漏洞复现环境

本目录是 **DRYTRIX TimeTracker 5.22.0** 的漏洞复现交付包（image role: `repro`）。
每条漏洞的结论、证据与边界见对应的 `REPORT-CVE-<id>.md`；本 README 只做环境导航。

- 镜像 tag：`timetracker:5.22.0-w012`
- 镜像 digest：`sha256:9a53cd9e7c0d0282094e1d9a56811f642113a225b2bea6296a52301b7d284508`
- 软件/版本：DRYTRIX TimeTracker `5.22.0`（上游 tag `v5.22.0`，commit `e8c028f7817e7792fa634215f1ae86d32b3c7541`）

## 外部 tar 交付位置与导入

镜像 tar **不在交付目录内**，放在外部制品目录；校验和以 `MANIFEST.json` 的
`tar_sha256` / `tar_bytes` 为准：

- 文件：`/home/wsl/chat/docker_tar/timetracker_5.22.0_w012.tar`
- sha256：`7baad273f9ed3831faadbd38affd513f7ab9ce00868733ffd5820dbdb6b0db22`
- bytes：`634490880`

拿到 tar 后导入（不依赖伴生 `.sha256` 文件）：

```bash
sha256sum <tar 文件>            # 应等于 MANIFEST.json 的 tar_sha256
docker load -i <tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':5.22.0-w012$' | head -1)
echo "$IMG"
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（多阶段重建瘦身，允许重建裁剪）
- before_bytes：`1070751624`（单阶段基线镜像）
- after_bytes：`617175494`（最终镜像）
- methods：`multi-stage-build`、`slim-runtime-without-build-toolchain`、
  `drop-tests-docs-git-and-unused-source-dirs`、`strip-__pycache__`
- verified_digest：`sha256:9a53cd9e7c0d0282094e1d9a56811f642113a225b2bea6296a52301b7d284508`

## 启动与访问

```bash
docker run -itdP --name tt-repro "$IMG"
docker port tt-repro 8080/tcp          # -P 每次都会分配新的随机宿主端口，必须现查
curl --noproxy '*' http://127.0.0.1:<宿主端口>/_health   # 期望 HTTP 200
```

- 容器内服务端口：`8080/tcp`（gunicorn + eventlet，`python /app/start.py`）。
- 首次启动会执行 Alembic 迁移并创建 SQLite 数据库与 `admin` 账号，约 10–20 秒就绪；
  用 `/_health` 轮询等待 200，不要固定 sleep。
- 访问宿主机映射端口请加 `--noproxy '*'`（避免被宿主 HTTP 代理劫持）。

### 默认配置 / 凭据

镜像内已带复现所需的默认环境变量（可用 `docker run -e KEY=VALUE` 覆盖）：

| 变量 | 默认值 | 说明 |
|---|---|---|
| `AUTH_METHOD` | `saml` | 漏洞成立的前置条件（影响登录分支） |
| `DATABASE_URL` | `sqlite:////data/timetracker.db` | 使用 SQLite 文件数据库 |
| `SECRET_KEY` | 复现用测试值（32+ 字符） | 非生产密钥，勿用于真实部署 |
| `SESSION_COOKIE_SECURE` / `REMEMBER_COOKIE_SECURE` | `false` | 仅为本地明文 HTTP 复现放开，生产默认 true |
| `LOGIN_RATE_LIMIT` | `100 per minute` | 放宽 POST /login 限速，便于自动化重跑（默认 5/min） |
| `ADMIN_USERNAMES` | `admin` | 启动时幂等创建 `admin`（role=admin，无密码，未开启 2FA） |

- 默认账号：`admin`，**无密码**（由启动脚本幂等创建），未开启 2FA。
- 安装状态：`/data/installation.json` 预置 `setup_complete: true`（等价于已走完安装向导）。
- 数据库：SQLite 文件 `/data/timetracker.db`，无外部数据库依赖。

### 一键验证

```bash
curl --noproxy '*' -i http://127.0.0.1:<宿主端口>/_health      # 200
curl --noproxy '*' -s http://127.0.0.1:<宿主端口>/login | head
# 期望 200，标题 "Login - Time Tracker"，登录表单无 password 输入框、含 /auth/saml/login 链接
```

## 已知现象（不是镜像坏了）

- **未构建前端静态资源**（无 Tailwind/JS 打包产物）：页面样式/JS 可能 404 或缺失，
  `asset_url()` 会回退到未打包路径；不影响登录、会话、API 与漏洞复现。
- 日志中会有若干 `WARNING`：`SESSION_COOKIE_SECURE should be true in production`、
  `RATELIMIT_STORAGE_URI is memory://`、`METRICS_TOKEN is unset`、eventlet worker deprecated 等，
  均为本地复现配置的预期告警，不影响功能。
- `/metrics` 无 token 公开（本地复现环境，勿暴露公网）。
- 服务启动需要 10–20 秒完成迁移与建表；期间 `/_health` 可能未就绪。

## 安全声明

- 默认 `admin` **无密码**且 `AUTH_METHOD=saml` 存在认证绕过（见报告），镜像仅供隔离环境内漏洞复现。
- `-P` 会把端口发布到宿主所有接口；**严禁把本容器暴露到公网或不可信网络**。
- 请仅在本地/隔离网络运行，验证完成后 `docker rm -f tt-repro`。

## 本轮复现的 CVE（6 条）

| CVE | 主题 | 报告 |
|---|---|---|
| CVE-2026-161356 | 种子：`AUTH_METHOD=saml` 时 `POST /login` 无密码登录任意已存在（未启 2FA）账号 | `REPORT-CVE-2026-161356.md` |
| CVE-2026-161357 | 扩展：`update_client_api()` 越权修改无权限 client（`PUT /api/v1/clients/<id>`） | `REPORT-CVE-2026-161357.md` |
| CVE-2026-161358 | 扩展：`GPSTrackingService` 越权操作他人 GPS 里程轨迹并以其名义建报销 | `REPORT-CVE-2026-161358.md` |
| CVE-2026-161573 | 扩展：`send_invoice_sdi_api()` 越权把他人草稿发票发送至 SDI 并标记 sent | `REPORT-CVE-2026-161573.md` |
| CVE-2026-161574 | 扩展：报表构建器 `projects` 数据源未按用户过滤，泄露其他客户项目 | `REPORT-CVE-2026-161574.md` |
| CVE-2026-161575 | 扩展：`pay_invoice()` 缺所有权检查，非所有者可查看他人发票支付页 | `REPORT-CVE-2026-161575.md` |

- 扩展候选检索结果与记录见 `docs/CVE-2026-161356-nvd-candidates.md`（关键词 `timetracker`；NVD 不可达时由 CVE.org 回退，通道 `cveorg`）。
- 6 条 CVE 共用同一个 canonical 镜像与交付目录；种子 PoC（CVE-2026-161356）只需镜像默认配置即可运行。
  扩展到其余 5 条时，环境需额外写入 fixture（受限用户/客户/项目/发票/API token、SDI 设置与容器内 mock SDI 等）；
  每条报告的 §2–§4 逐条写明了前置条件与 fixture 写入方式（直接写 SQLite 的容器内脚本），未修改镜像本身。

## 本环境不展示什么（边界）

- 仅覆盖 `AUTH_METHOD=saml` 下的本地 `POST /login` 认证绕过路径；不展示完整 SAML IdP 登录/ACS 流程。
- 未覆盖开启 2FA 的账号路径（`two_factor_enabled=True` 会进入 `/login/2fa` 预认证态）。
- 只针对 v5.22.0；未安装修复版本做回归对照（CVE-2026-161356 修复于 5.23.0；其余扩展候选修复于 5.23.0/5.25.1）。
- 未复现 `AUTH_METHOD=local/ldap/oidc` 的正常登录流程（`local` 模式下无密码登录会被拒绝）。
- 扩展候选的越权验证依赖容器内 fixture（用户/客户/发票/token/网关/SDI mock 等），不是默认镜像自带的业务数据；
  各报告 §7 列出了各自未覆盖的路径与差异。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161356 | PASS | 260 | evidence/CVE-2026-161356.pcap | poc/cve-2026-161356.py | REPORT-CVE-2026-161356.md | AUTH_METHOD=saml POST /login username=admin no-password -> 302 /dashboard + session; session GET /api/users 200 admin listed; controls: unauth 302 to /login, nonexistent user no session |
| CVE-2026-161574 | PASS | 206 | evidence/CVE-2026-161574.pcap | poc/cve-2026-161574.py | REPORT-CVE-2026-161574.md | subcontractor sub_u2 (assigned client-alpha only) POST /reports/builder/preview {data_source:projects} -> 200 JSON includes proj-beta-secret of client-beta; control /projects page lists only proj-alpha-visible; unauth preview 302 to /login |
| CVE-2026-161357 | PASS | 108 | evidence/CVE-2026-161357.pcap | poc/cve-2026-161357.py | REPORT-CVE-2026-161357.md | sub_u2 token (read:*,write:*) GET /api/v1/clients/2 -> 403 but PUT /api/v1/clients/2 -> 200 and changes name/email to client-beta-mutated-161357/poc-161357@example.test; controls: no-token 401, client list excludes 2 |
| CVE-2026-161358 | PASS | 156 | evidence/CVE-2026-161358.pcap | poc/cve-2026-161358.py | REPORT-CVE-2026-161358.md | attacker token added point / stopped victim-owned GPS track 3 and created expense 3 owned by victim (user_id=3, amount=334.56, rate_per_km=123.0); controls: attacker track list (even ?user_id=victim) does not contain victim track |
| CVE-2026-161575 | PASS | 228 | evidence/CVE-2026-161575.pcap | poc/cve-2026-161575.py | REPORT-CVE-2026-161575.md | non-owner attacker_u GET /invoices/1/pay -> 200 page with victim invoice W012-161575-001 amount EUR 4242.42; controls: anonymous 302 /login, /invoices list excludes it, view_invoice /invoices/1 -> 302 denied |
| CVE-2026-161573 | PASS | 128 | evidence/CVE-2026-161573.pcap | poc/cve-2026-161573.py | REPORT-CVE-2026-161573.md | attacker token POST /api/v1/invoices/2/send-sdi -> 200 success sdi_tx_id=3 filename=IT98765432109_00003.xml; victim draft invoice W012-161573-001 transitioned draft->sent; controls: no-token 401, attacker GET invoice 403, attacker list excludes it |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 目录结构

- `MANIFEST.json` —— 交付契约（镜像 digest / tar 校验和 / 瘦身审计 / 6 条 CVE 条目）
- `REPORT-CVE-<id>.md` —— 每条 CVE 的复现报告（§1 结论 / §2 前置与边界 / §3 环境 / §4 可重跑步骤 / §5 证据 / §6 对照 / §7 未测）
- `poc/cve-<id>.py` —— 每条 CVE 可独立运行的 PoC（末行 `REPRO_VERDICT:` 协议行）
- `evidence/CVE-<id>.pcap` —— 每条 CVE 的真实抓包证据；`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `docs/CVE-2026-161356-nvd-candidates.md` —— 种子 CVE 的扩展候选检索记录与复现结果
