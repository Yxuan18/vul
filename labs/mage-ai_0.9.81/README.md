# Mage AI 0.9.81 —— 漏洞复现交付包（CVE-2026-158329 及扩展候选）

本交付包提供一个可一键启动的 Mage AI 0.9.81 复现镜像（真实上游 PyPI 包 `mage-ai==0.9.81`，
`REQUIRE_USER_AUTHENTICATION=true`，预置一条 pipeline / 调度 / 事件匹配器 fixture），
以及 CVE-2026-158329 的 PoC、抓包证据与复现报告；同时包含由 NVD / CVE.org 关键词扩展得到的
1 条候选 CVE（CVE-2026-142690）的 PASS 结论。

> 单条结论以各 `REPORT-CVE-<id>.md` 与 `MANIFEST.json` 为准；本 README 只做索引导航。

## 1. 交付物

| 文件/目录 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1）：镜像 digest、tar 校验和、各 CVE 的结论/证据/nonce |
| `*.tar` | 镜像 tar（导入方式见下；校验和以 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 为准） |
| `poc/cve-<id>.py` | 每条 CVE 可独立运行的 PoC（末行 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`） |
| `evidence/CVE-<id>.pcap` | PASS 条目的真实抓包（`evidence/SHA256SUMS`、`evidence/MAP.tsv` 可复核） |
| `REPORT-CVE-<id>.md` | 每条 CVE 的复现报告（结论、环境、步骤、证据、边界） |
| `docs/CVE-2026-158329-nvd-candidates.md` | 扩展检索记录（关键词、来源、候选、复现结果） |

> 构建材料（`Dockerfile`、`bootstrap.py`、`entrypoint.sh`、PR #31 的 `Dockerfile.fixed` 与补丁、
> `mage_ai-0.9.81-py3-none-any.whl` 等）按交付契约不在交付目录内，已随构建归档保存在同级的
> `mage-ai_0.9.81_build/work/`（可用 `docker build -f Dockerfile -t <前缀>/mage-ai:0.9.81 .` 重建同一镜像）。
> 正常使用只需导入本目录的 `*.tar`，无需重建。

## 2. 导入镜像并校验

```bash
# 1) 校验 tar（期望值与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 一致）
ls -l *.tar
sha256sum *.tar

# 2) 导入镜像（导入后的本地镜像名带配置的前缀，用下面命令自发现）
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'mage-ai:0.9.81$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST.json 的 image.digest
```

## 3. 启动

```bash
docker run -d --name mage-ai-repro -p 127.0.0.1:6789:6789 "$IMG"
docker port mage-ai-repro
```

- 服务在容器内监听 `0.0.0.0:6789`。固定映射如上；若用 `-P` 随机端口，**每次重建都会变**，
  必须 `docker port mage-ai-repro` 现查，再据此访问。
- 启动约需 10–20 秒（`initialize_user_authentication()` 启动后会 `sleep 5`）；
  就绪判据：`curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:6789/api/event_matchers`
  返回 `200`（注意：宿主机访问映射端口请加 `--noproxy '*'`，避免被宿主代理劫持）。
- 容器入口执行 `mage start /app/mage_project --host 0.0.0.0 --port 6789`，
  环境变量 `REQUIRE_USER_AUTHENTICATION=true`（0.9.81 默认值即 True，此处显式固定）、
  `INSTANCE_TYPE=web_server`（不起 scheduler 子进程，事件触发的 pipeline_run 以 `initial` 状态落库）。

### 默认凭据与预置 fixture

- owner 账号：`admin@admin.com` / 密码 `admin`（`DEFAULT_OWNER_EMAIL` / `DEFAULT_OWNER_PASSWORD` /
  `DEFAULT_OWNER_USERNAME` 可用环境变量覆盖；`AUTHENTICATION_MODE=local`）。
- 项目 `/app/mage_project`（standalone，SQLite DB 在 `/root/.mage_data/mage_project/mage-ai.db`）；
  pipeline `event_trigger_demo`（含 python block `announce_event`）；
  ACTIVE 事件调度 `demo_event_schedule`（id=1）：
  `token=3f9a1c7d5e2b48a6b0d4c8e1f7a2d9c3`，
  `variables={"trigger_variable":"trigger-secret-variable-2026-158329","env_label":"demo"}`；
  事件匹配器 `demo_event_matcher`（id=1，pattern `{"source":["mage.cve.demo"],"detail-type":["pipeline.event"]}`），
  绑定 schedule #1。

## 4. 一键验证

```bash
cd <交付目录>
# 种子 CVE-2026-158329（无凭据打事件接口；带抓包 + nonce 绑定）
repro-verify.sh poc/cve-2026-158329.py --target http://127.0.0.1:6789 \
    --cve CVE-2026-158329 --capture-port 6789 --update-manifest
# 扩展候选 CVE-2026-142690（已登录 owner 的 Project 创建路径穿越；PASS）
repro-verify.sh poc/cve-2026-142690.py --target http://127.0.0.1:6789 \
    --cve CVE-2026-142690 --capture-port 6789 --update-manifest
```

（`repro-verify.sh` 来自 vul 插件 kit；若不想用验证器，也可直接
`REPRO_NONCE=manualtest python3 poc/cve-2026-158329.py --target http://127.0.0.1:6789` 看逐条断言。）

手工快速确认（无凭据，认证其实已开启）：

```bash
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:6789/api/pipeline_schedules  # 401
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:6789/api/event_matchers        # 200
curl -sS --noproxy '*' 'http://127.0.0.1:6789/api/event_matchers/1?include_pipeline_schedules=true'     # 泄露 token/variables
```

## 5. 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158329 | PASS | 89 | evidence/CVE-2026-158329.pcap | poc/cve-2026-158329.py | REPORT-CVE-2026-158329.md | auth enforced on regular API (GET /api/pipeline_schedules -> 401) while unauth event API leaked schedule token 3f9a1c7d.../d9c3 + trigger variables, created/bound matcher #2 to schedule #1, updated it and POST /api/events started pipeline run #1 (event marker cve-2026-158329-marker-RV-d8e6b8e86ea63453329bf388) without any credentials |
| CVE-2026-142690 | PASS | 7 | evidence/CVE-2026-142690.pcap | poc/cve-2026-142690.py | REPORT-CVE-2026-142690.md | authenticated owner POST /api/projects with repo_path='../../app/mage_project/pipelines' accepted (HTTP 200) and created project dir listed by GET /api/pipelines as cve2026142690RV9be1188844a6e32be6461a (path traversal resolved through ../ levels) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 6. 已知现象与说明

- **登录接口返回的 token 是 JWT**（`{"expires":..,"token":<raw>}`）；curl 直接调 API 时要传
  **raw token** 到 `OAUTH-TOKEN` 头（并带 `X-API-KEY: zkWlN0PkIKSN0C11CfUHUj84OT5XOJ6tDZ6bDRO2`，
  这是 `mage_ai/settings/server.py` 里的公开前端 client id，不是用户凭据）。PoC 内部已处理。
- 启动时日志会有一些无害告警（traitlets `Message signing is disabled`、`DBT library not installed.`、
  `[WARNING] SSH tunnel failed to create and connect: No module named 'sshtunnel'`），不影响功能。
- 首次请求前端页面时静态资源可能需要一点时间；API 无需前端。
- 容器以 `INSTANCE_TYPE=web_server` 启动：**没有 scheduler 子进程**，事件触发创建的 pipeline_run
  停在 `initial` 状态，不会真正执行 block（事件入口本身的行为与生产一致）。
- 该镜像为复现用途的演示环境：项目、调度、匹配器 fixture 已写入镜像内 SQLite；
  重启一个新容器即回到初始状态。

## 7. 安全声明

- 默认口令极弱（`admin@admin.com` / `admin`），**严禁暴露公网或不可信网络**；
  如需对外，请先覆盖默认口令并只做本机/隔离网络复现。
- 容器以 `-p 127.0.0.1:...` 仅绑定本机回环；用 `-P` 会发布到宿主所有接口，注意风险。

## 8. 边界（这个环境不展示什么）

- 只覆盖 Mage AI **0.9.81**、`PROJECT_TYPE=standalone`、SQLite、`AUTHENTICATION_MODE=local`。
- 未覆盖：Postgres、`main`/`sub` 多项目（project platform）模式、OAuth/LDAP 登录、
  `DISABLE_TERMINAL` / `HIDE_API_TRIGGER_TOKEN` 等开关组合。
- 修复对照（arvo-health/mage-ai PR #31）只在本地另建的固定镜像里验证过，**不在交付物里**；
  结论写进 `REPORT-CVE-2026-158329.md` §5.3/§6。
- 每条 CVE 的结论以 `repro-verify.sh` 动态结论 + `MANIFEST.json` 为准；结构门禁（`delivery-check.sh`）
  只做交付结构校验，不替代动态验证。
