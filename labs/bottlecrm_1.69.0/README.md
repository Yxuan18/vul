# BottleCRM (Django-CRM) 1.69.0 漏洞复现交付（CVE-2026-163518）

本目录是 BottleCRM 1.69.0 的最小复现交付：镜像、PoC、抓包证据与报告。
逐条结论见 `REPORT-CVE-2026-163518.md`（种子）与 `REPORT-CVE-2026-163520.md`、
`REPORT-CVE-2026-163521.md`、`REPORT-CVE-2026-163522.md`（扩展候选）；结构化清单见 `MANIFEST.json`。

## 交付物

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 digest、外部 tar 校验和、瘦身审计、CVE 条目 |
| `poc/cve-2026-163518.py` | 种子 CVE 单文件 PoC（只用标准库，可直接 `python3` 运行） |
| `poc/cve-2026-163520.py` | 扩展候选单文件 PoC（成员改联系人邮箱后登录客户门户） |
| `poc/cve-2026-163521.py` | 扩展候选单文件 PoC（自定义发票 PDF 模板无限制渲染耗尽 worker） |
| `poc/cve-2026-163522.py` | 扩展候选单文件 PoC（CSV 导入邮箱正则回溯阻塞 worker） |
| `evidence/CVE-2026-163518.pcap` | 242 帧真实抓包（含本次运行 nonce） |
| `evidence/CVE-2026-163520.pcap` | 270 帧真实抓包（含本次运行 nonce） |
| `evidence/CVE-2026-163521.pcap` | 315 帧真实抓包（含本次运行 nonce） |
| `evidence/CVE-2026-163522.pcap` | 144 帧真实抓包（含本次运行 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与抓包溯源 |
| `REPORT-CVE-2026-163518.md` | 种子复现报告（触发步骤、对照、pcap 帧摘要、边界） |
| `REPORT-CVE-2026-163520.md` | 扩展候选复现报告 |
| `REPORT-CVE-2026-163521.md` | 扩展候选复现报告 |
| `REPORT-CVE-2026-163522.md` | 扩展候选复现报告 |
| `docs/CVE-2026-163518-nvd-candidates.md` | 种子扩展候选文档（见文末状态说明） |

镜像 tar 不在本目录内。它放在外部交付目录 `/home/wsl/chat/docker_tar`，文件名含内部镜像前缀，请用
自发现方式定位并核对 `MANIFEST.json` 里的 `image.tar_sha256` / `image.tar_bytes`：

```bash
docker load -i *.tar                                   # 在外部 tar 目录里执行
sha256sum *.tar                                        # 与 MANIFEST.json 的 tar_sha256 比对
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'bottlecrm:1.69.0$' | head -1)
docker image inspect "$IMG" --format '{{.Id}}'         # 应等于 MANIFEST.json 的 image.digest
```

## 镜像

- tag：`bottlecrm:1.69.0`（本地加载后的镜像名带内部镜像前缀，用上面的 `docker images` 命令自发现）
- digest：`sha256:960f01de6d9267a71347437274356dfd7861dc6ce06ddf2fb1f5860fe768a112`
- role：`repro`（最小复现镜像，不是固件镜像）
- 大小：712644559 字节（约 680 MiB）
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：
  - `profile`: `repro-rebuild`
  - `before_bytes`: 782002535（单阶段未优化基线镜像）
  - `after_bytes`: 712644559
  - `methods`: `multi-stage-build`, `no-install-recommends`, `clean-apt-lists`, `drop-doc-man-info`, `drop-tests-and-docs`, `uv-no-cache`

镜像内容：PostgreSQL 15 + Django 6.1 后端（gunicorn）+ nginx（统一对外端口 8000）+ 一个本地 mock SMTP
sink（`/opt/repro/mailsink.py`，SMTP 1025 / HTTP 8025，仅回环监听）。容器内不包含 SvelteKit 前端、Redis 与 Celery
worker：`repro_settings.py` 把 Celery 设为 eager 模式，让 magic-link 邮件任务在请求内同步发送。

## 启动

```bash
docker run -d --name bottlecrm-repro -P "$IMG"
docker port bottlecrm-repro 8000/tcp        # 宿主端口；-P 每次启动都会换新端口
```

- `-P` 会把 8000 发布到宿主所有接口；**严禁把本容器暴露到公网或不可信网络**。
- 首次启动需要初始化数据库并跑完全部迁移，约 1.5–2.5 分钟；`curl http://127.0.0.1:<端口>/healthz/`
  返回 200 即就绪。

## 默认凭据与配置

- 容器启动时 `create_default_admin` 会建一个 Django 超级用户：`admin@localhost` / 口令 `admin`
  （环境变量 `ADMIN_EMAIL` / `ADMIN_PASSWORD` 可覆盖）。**默认口令很弱，仅用于本地复现。**
- 应用数据库：库名 `crm_db`，角色 `crm_user` / `crm_password`（非超级用户，RLS 生效），仅监听容器内回环。
- 应用登录是免密（magic-link）流程：`POST /api/auth/magic-link/request/` 后，应用把登录邮件发给本地 mock SMTP
  sink，可通过代理路径 `GET /__mail/last?to=<邮箱>` 读回（PoC 就是这么做的）。
- 关键环境变量：`DEBUG=True`、`ENV_TYPE=dev`、`ALLOWED_HOSTS=localhost,127.0.0.1`、
  `EMAIL_BACKEND=django.core.mail.backends.smtp.EmailBackend`、`EMAIL_HOST=127.0.0.1`、`EMAIL_PORT=1025`。
  镜像里 `SECRET_KEY` 是仓库 dev 占位形态（`django-insecure-...`），只适合本地复现。

## 一键验证

```bash
PORT=$(docker port bottlecrm-repro 8000/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-163518.py --target http://127.0.0.1:$PORT
# 末行应为：REPRO_VERDICT: PASS BottleCRM 1.69.0: admin ... invited anna@victim.example ...
python3 poc/cve-2026-163520.py --target http://127.0.0.1:$PORT
# 末行应为：REPRO_VERDICT: PASS BottleCRM 1.69.0: member ... PATCHed contact ...
python3 poc/cve-2026-163522.py --target http://127.0.0.1:$PORT   # 约 20 秒（含两次 7-8 秒回溯）
# 末行应为：REPRO_VERDICT: PASS BottleCRM 1.69.0: POST /api/cases/import/preview/ ...
python3 poc/cve-2026-163521.py --target http://127.0.0.1:$PORT   # 约 45 秒，跑完后该容器 worker 被占满，需换新容器
# 末行应为：REPRO_VERDICT: PASS BottleCRM 1.69.0: an org admin's custom invoice template ...
```

带抓包复跑（会重写 `evidence/CVE-2026-163518.pcap`，覆盖时加 `--force`）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-163518.py \
    --target http://127.0.0.1:$PORT --cve CVE-2026-163518 \
    --capture-port $PORT --update-manifest --project .
```

PoC 流程：管理员走免密登录并建组织、联系人、组织 API 密钥与 PAT；攻击者用 `anna@vıctim.example`
（点无 i U+0131）登录，邀请前对受害组织全部 403/400；管理员邀请 `anna@victim.example`（role=ADMIN）后，攻击者
`switch-org` 变 ADMIN，读到成员、联系人、组织 `api_key` 与 token 列表。

## 已知现象

- 首次启动较慢（迁移 1.5–2.5 分钟）；在此之前访问 8000 会得到连接错误，属正常。
- 容器日志里会有 `django-insecure-...` 的 SECRET_KEY 警告（`ENV_TYPE=dev` + `DEBUG=True` 允许），不影响复现。
- 每次 `docker run -P` 端口都会变；不要写死端口。
- 应用的重发 magic-link 有限流（每邮箱每小时 5 次，每 IP 每小时 30 次）。同一容器反复跑 PoC 超过 5 次
  会拿到 200 但收不到邮件，换一个新容器即可。
- 邀请接口对同一组织内重复邮箱会返回 400 `Given Email id already exists`；PoC 每次用随机后缀建新组织，
  同一容器可以重复运行。
- 在该镜像里 `POST /api/invoices/` 会返回 500（Celery eager 模式下发票历史任务把 User 当 Profile 写入），
  但发票行已创建；`cve-2026-163521.py` 通过 `GET /api/invoices/` 取回发票并继续，属本镜像差异，已在报告写明。
- 运行 `cve-2026-163521.py`（或 `cve-2026-163522.py` 并发部分）之后，容器的 Gunicorn worker 会被未完成的
  渲染/回溯占住，API 会变慢或不应答；复跑请启动新容器。

## 安全声明

- 默认口令弱（`admin@localhost` / `admin`，数据库 `crm_password`），且 `DEBUG=True`、`SECRET_KEY` 为公开占位值。
- `docker run -P` 默认发布到宿主所有接口：**严禁暴露公网或不可信网络**，只在隔离的实验主机上使用。
- 镜像内的 mock SMTP sink 会在内存里保留邮件内容（登录链接），用完请删除容器。

## 这个环境不展示什么（边界）

- 只包含受影响版本 1.69.0；没有构建 1.69.1 修复版镜像做版本对照（修复提交与新增测试只在报告里静态引用）。
- 只包含后端 API，没有 SvelteKit 前端与 Flutter 移动端；漏洞在 `POST /api/users/` 的后端逻辑。
- 邮件投递走镜像内 mock SMTP sink，不触碰真实外网邮件或 DNS；Django 会把形似域名按 IDNA 编码为
  `xn--vctim-n4a.example` 投递。
- PostgreSQL 是复现必需的（SQLite 的 `iexact` 只折叠 ASCII，不会复现该匹配）。
- 仅验证公告提到的点无 i（U+0131），未穷举其他可被 `UPPER()`/`LOWER()` 折叠的字符。

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163518 | PASS | 242 | evidence/CVE-2026-163518.pcap | poc/cve-2026-163518.py | REPORT-CVE-2026-163518.md | BottleCRM 1.69.0: admin boss.10dc8e@victim.example invited anna@victim.example as ADMIN and PostgreSQL iexact matched the pre-registered look-alike account anna@vıctim.example (UPPER ı->I); attacker switched into the org as ADMIN, read members (boss.10dc8e@victim.example) and contact (cora.10dc8e@victim.example), the org api_key and the token list; before the invite the same caller had no access to the org |
| CVE-2026-163520 | PASS | 270 | evidence/CVE-2026-163520.pcap | poc/cve-2026-163520.py | REPORT-CVE-2026-163520.md | BottleCRM 1.69.0: member (member.7db7cb@victim.example, USER) PATCHed contact b5567b7f-bcfe-4b37-b2cd-50167866add2 email pat.7db7cb@victim.example -> member.7db7cb@victim.example (HTTP 200), then requested the portal sign-in code, read it from the address it now controls, got a portal token and read ticket 'Private ticket 7db7cb' (HTTP 200, invisible internally: 404) and replied on it as the customer (HTTP 201); before the change no code was mailed to the member |
| CVE-2026-163522 | PASS | 144 | evidence/CVE-2026-163522.pcap | poc/cve-2026-163522.py | REPORT-CVE-2026-163522.md | BottleCRM 1.69.0: POST /api/cases/import/preview/ with a 40 KB CSV cell 'a@' + '.'*40000 + '@' took 7.48s to answer (linear same-size cell 0.02s, normal cell 0.02s), and two such uploads in parallel blocked both Gunicorn workers so GET /healthz/ waited 7.72s; control cells returned 200 in under 2s |
| CVE-2026-163521 | PASS | 315 | evidence/CVE-2026-163521.pcap | poc/cve-2026-163521.py | REPORT-CVE-2026-163521.md | BottleCRM 1.69.0: an org admin's custom invoice template with 12 nested display:flex divs made GET /api/public/invoice/<token>/pdf/ hang past 20s (client gave up at 20.02s; built-in template rendered a PDF in 0.39s), and 10 parallel PDF requests held every Gunicorn worker thread so GET /healthz/ answered HTTP 0 after 12.01s; 1.69.1 caps this at 15s |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
