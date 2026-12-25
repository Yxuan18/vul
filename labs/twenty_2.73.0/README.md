# Twenty CRM 2.73.0 漏洞复现环境（CVE-2026-158336）

单容器 Docker 环境：上游 Twenty CRM **v2.73.0** 服务端（镜像 `twenty:2.73.0`，未改动上游代码）
+ 容器内 PostgreSQL 18 + Redis 8 + Twenty worker。用于复现 CVE-2026-158336（工作区邀请劫持：
未验证邮箱注册即从 `signUp`/`signIn`/`currentUser` 响应泄露 `personalInviteToken`，并可用
`signUpInWorkspace` 或按邮箱密码登录加入工作区、取得邀请指定角色）。

> 安全声明：镜像内含**弱默认口令**（PostgreSQL `twenty/twenty`、默认 `APP_SECRET`），**严禁暴露公网或
> 不可信网络**。启动时请把端口绑到回环：`-p 127.0.0.1:<宿主端口>:3000`（不要用 `-P` 直接对外发布）。

## 1. 导入镜像

```bash
# 校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准（交付目录顶层只有一个 *.tar）
sha256sum *.tar
python3 - <<'PY'
import json,hashlib,glob
m=json.load(open("MANIFEST.json")); t=glob.glob("*.tar")[0]
h=hashlib.sha256(open(t,"rb").read()).hexdigest()
print("tar:",t,"sha256_ok=",h==m["image"]["tar_sha256"],"bytes_ok=",__import__("os").path.getsize(t)==m["image"]["tar_bytes"])
PY

docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'twenty:2.73.0$' | head -1)
echo "$IMG"   # 形如 <registry-namespace>/twenty:2.73.0（镜像 ID 见 MANIFEST.json 的 image.digest）
```

## 2. 启动环境（一键）

```bash
docker run -d --name twenty-repro -p 127.0.0.1:13000:3000 "$IMG"
# 查端口（若用 -p 0 或 -P 让 Docker 分配随机端口；-P 会发布到所有网卡，仅限隔离实验机）
docker port twenty-repro 3000/tcp

# 等就绪（首启要初始化数据库并跑迁移，约 90–160 秒；/healthz 返回 200 即可）
until curl -sf http://127.0.0.1:13000/healthz; do sleep 2; done
```

- `-P` 每次会重新分配宿主端口，用 `docker port <容器名> 3000/tcp` 现查；推荐显式 `-p 127.0.0.1:<端口>:3000`。
- 首次启动流程：容器内 `initdb` → 起 PostgreSQL/Redis → 走上游 `entrypoint.sh`
  （`database:init:prod` + `upgrade`）→ 起 server（`node dist/main`）与 worker（`node dist/queue-worker/queue-worker`）。
  就绪后 `docker logs -f twenty-repro` 会停在 `Nest application successfully started` / `==> Twenty server healthy`。
- 容器内日志文件：`/var/log/twenty-server.log`、`/var/log/twenty-worker.log`、`/var/log/twenty-pg.log`、`/var/log/twenty-redis.log`。

## 3. 环境变量（默认值，全部可在 `docker run -e` 覆盖）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `IS_EMAIL_VERIFICATION_REQUIRED` | `false` | 上游自托管默认；漏洞成立的核心条件 |
| `IS_MULTIWORKSPACE_ENABLED` | `true` | **复现所需**：单工作区默认模式下，实例已有工作区后 `signUp` 会被 `SIGNUP_DISABLED` 拒绝 |
| `IS_WORKSPACE_CREATION_LIMITED_TO_SERVER_ADMINS` | `false` | 上游默认 `true`；设为 `false` 使同一实例可重复跑 PoC（每次新 owner+工作区） |
| `EMAIL_DRIVER` | `LOGGER` | 不发真实邮件（邀请邮件只写日志） |
| `IS_BILLING_ENABLED` | `false` | 上游默认 |
| `SERVER_URL` | `http://localhost:3000` | 服务端生成链接用；多工作区下 `origin` 的主机名决定路由到的子域 |
| `PG_DATABASE_URL` | `postgres://twenty:twenty@127.0.0.1:5432/default` | 容器内 PostgreSQL，弱默认口令 |
| `REDIS_URL` | `redis://127.0.0.1:6379` | 容器内 Redis |
| `APP_SECRET` | `twenty-repro-app-secret-0123...`（见 Dockerfile） | 固定演示值，**不用于生产** |
| `NODE_PORT` | `3000` | 服务端口 |

覆盖示例：`docker run ... -e IS_EMAIL_VERIFICATION_REQUIRED=true "$IMG"`（开启邮件验证后漏洞不再成立，可作对照）。

## 4. 一键验证 / 复现

```bash
# 健康检查
curl -s http://127.0.0.1:13000/healthz       # {"status":"ok",...}

# 运行 PoC（完整链条：建工作区 → 邀请两名被邀请人到 Admin 角色 → 用被邀请人邮箱注册 → 三处泄露 token
# → signUpInWorkspace 与按邮箱密码登录两条路径加入 → 验证角色=Admin；含陌生人对照组）
python3 poc/cve-2026-158336.py --target http://127.0.0.1:13000
# 末行应为：REPRO_VERDICT: PASS ...

# 抓包 + 判读 + 回写 MANIFEST（证据 nonce 绑定）
bash <vul-kit>/scripts/repro-verify.sh poc/cve-2026-158336.py --target http://127.0.0.1:13000 \
     --cve CVE-2026-158336 --capture-port 13000 --force --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

PoC 自己创建 owner 账号与工作区（每次运行用 nonce 派生的唯一邮箱/子域），无需预置账号。所有请求走
`POST http://<host>:<port>/metadata` GraphQL，并带 `X-Repro-Nonce` 头（抓包 nonce 校验用）。

## 5. 已知现象（不是坏了）

- **首启慢**：约 90–160 秒（数据库初始化 + 迁移 + NestJS 启动）。期间 `/healthz` 连不上属正常。
- **`activateWorkspace` 必须调用**：`signUpInNewWorkspace` 只建壳，工作区要等前端随后调用
  `activateWorkspace(data:{})` 才会建标准对象/角色/成员（PoC 已照做）。漏调会出现 `Object "workspaceMember"
  does not exist in this workspace`、`getRoles` 报 `Could not find workspace Standard applicationId in cache`。
- **单工作区模式**（`IS_MULTIWORKSPACE_ENABLED=false`）：实例里已有工作区后 `signUp` 返回
  `SIGNUP_DISABLED: New workspace setup is disabled`，PoC 的注册泄露路径打不出来（所以镜像默认开多工作区）。
- **`getLoginTokenFromCredentials` 的 `origin`**：多工作区下服务端按 `origin` 主机名的子域找工作区，
  PoC 用 `http://<subdomain>.localhost:<port>` 字符串（不实际发请求到该主机名，DNS 不需要能解析）。
- **重复运行**：每次运行都会在容器内 DB 新建用户/工作区，属预期；重建容器即清空。
- **邮件**：`EMAIL_DRIVER=LOGGER`，邀请邮件只打日志、不投递；本流程不需要邮件。

## 6. 这个环境不展示什么（边界）

- 不演示邮件链接的**合法**领取路径（需要真实邮箱投递）；v2.74.0 修复保留该路径。
- 不覆盖 `IS_EMAIL_VERIFICATION_REQUIRED=true`（该配置下漏洞不成立）、SSO/OAuth、2FA、前端 UI。
- 镜像里没有 ClickHouse、没有预装应用/SDK 生成等非认证功能；worker 队列里的非认证类后台任务可能只排队不落地。
- 修复对照（Twenty v2.74.0）**不随本交付提供**，结论见 `docs/CVE-2026-158336-fixed-control.md`。

## 7. 交付物

- `MANIFEST.json` —— 交付契约（镜像 digest、tar 校验和、CVE 条目、nonce）
- `REPORT-CVE-2026-158336.md` —— 复现报告（结论 PASS、pcap 摘要、对照、边界）
- `poc/cve-2026-158336.py` —— PoC
- `evidence/CVE-2026-158336.pcap` + `SHA256SUMS` + `MAP.tsv` —— 抓包证据（nonce 绑定）
- `docs/CVE-2026-158336-nvd-candidates.md` —— 扩展检索候选（0 条选中）
- `docs/CVE-2026-158336-fixed-control.md` —— v2.74.0 修复对照记录（对照镜像不交付）
- `twenty-2.73.0.tar` —— 交付镜像 tar（校验和见 `MANIFEST.json`）
- 构建脚本与工作产物（Dockerfile、`start-twenty.sh`、`build.sh`、检索 JSON 等）不在交付目录，
  归档在兄弟目录 `../twenty_2.73.0_build/`（可逆）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158336 | PASS | 271 | evidence/CVE-2026-158336.pcap | poc/cve-2026-158336.py | REPORT-CVE-2026-158336.md | personalInviteToken leaked by signUp/signIn/currentUser (49b501090d036e...); signUpInWorkspace(token) and password sign-in both joined workspace 4f6dbb0e-463b-4bec-aac9-c239dcb72de5 as role Admin (01a2a639-c328-77e9-b289-4efd8faf4997); outsider controls denied |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
