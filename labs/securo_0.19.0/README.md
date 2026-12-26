# securo 0.19.0 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159331 | PASS | 83 | evidence/CVE-2026-159331.pcap | poc/cve-2026-159331.py | REPORT-CVE-2026-159331.md | default SECRET_KEY 'change-me-in-production' lets an ordinary account mint a superuser JWT: forged token on GET /api/admin/users -> HTTP 200, admin admin@securo-demo.example.com is_superuser=true, list total=2; forged POST /api/admin/users -> HTTP 201 created superuser pwned-rv-0db7ddb533c8a817f5215811@securo-demo.example.com; controls: no token HTTP 401, ordinary session HTTP 403, wrong-key token HTTP 401; nonce=RV-0db7ddb533c8a817f5215811 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付内容

- 镜像：`securo:0.19.0`（role=repro），digest `sha256:c570ebf1209aac65f1ac90f12b04c52c96862ea6e74b0dc402860cf00323eff3`，
  最终体积 840,853,160 字节。
- 镜像 tar：放在**交付目录之外**的 `/home/wsl/chat/docker_tar/`（文件名 `securo_0.19.0.tar`）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（交付目录不含 `.tar.sha256`）：
  ```bash
  ls -l /home/wsl/chat/docker_tar/*.tar
  sha256sum /home/wsl/chat/docker_tar/*.tar        # 与 MANIFEST 的 tar_sha256 比对
  docker load -i /home/wsl/chat/docker_tar/securo_0.19.0.tar
  docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep 'securo:0.19.0'
  ```
- 瘦身审计（`slimming.profile=repro-rebuild`）：before 1,347,027,171 字节 → after 840,853,160 字节；
  手段：多阶段构建（编译工具链只留在 deps 阶段）、`--no-install-recommends` + 同层清理 apt lists/docs/man/locale、
  删掉 PostgreSQL JIT 用的 libLLVM/libz3（`jit = off`）、删掉镜像内 perl 运行时、删 `__pycache__` 与 pip、
  构建上下文排除 tests 等。`slim-audit.sh` 已在最终镜像验证之后写入。
- 漏洞条目（详见 `REPORT-CVE-2026-159331.md`）：
  - 种子 `CVE-2026-159331`（`backend/app/core/config.py` 硬编码 JWT 签名密钥 `change-me-in-production`）
  - 扩展候选文档：`docs/CVE-2026-159331-nvd-candidates.md`（NVD + CVE.org 检索，`selected=0`，无候选复现）

## 镜像里是什么

- 单个自包含容器，运行 **Securo 0.19.0 后端 API**（源码 = 上游修复提交 `7e9ade1e` 的父提交 `c5117e19`，
  `backend/pyproject.toml` version 0.19.0），监听 `0.0.0.0:8000`。
- 容器内 entrypoint 依次启动：
  - Redis 8（`127.0.0.1:6379`，登录/注册限流与 celery broker）
  - PostgreSQL 17 + `pgvector` 0.8.0（`127.0.0.1:5432`，库 `securo`，`postgres/postgres`，仅监听 loopback）
  - `alembic upgrade head`（117 个迁移）
  - `uvicorn app.main:app --host 0.0.0.0 --port 8000`
  - 就绪后通过产品自身 API 播种账号（见下）
- **漏洞条件**：镜像**不设置 `SECRET_KEY`**（entrypoint 显式 `unset SECRET_KEY`，镜像内无 `.env`），
  于是 `app/core/config.py` 的硬编码默认值 `change-me-in-production` 成为会话 JWT 的 HS256 签名/验签密钥。
  这是上游 0.19.0 多个默认安装路径的同款公开默认值（代码 / compose / `.env.example` / chart）。
- 未包含：前端（frontend）、celery worker/beat、MCP 服务（`AGENTS_ENABLED=false`，上游默认）。

## 启动

```bash
docker run -itdP --name securo-159331 securo:0.19.0
PORT=$(docker port securo-159331 8000/tcp | head -1 | sed 's/.*://')
curl -s --noproxy '*' "http://127.0.0.1:$PORT/api/health"     # {"status":"healthy"}
```

- 启动需要约 10–20 秒（initdb + 117 个迁移 + 播种账号）；`/api/health` 返回 200 才算就绪。
- **`-P` 每次重建都会分配新的宿主机端口**，务必用 `docker port` 现查；访问本地端口加 `--noproxy '*'`。
- 容器重启后数据保留在容器内 PostgreSQL 数据目录（同一容器重启不重新 initdb；换新容器则是全新实例、UUID 全新）。

## 默认凭据（镜像启动时自动播种）

| 角色 | 邮箱 | 口令 |
|---|---|---|
| 实例超管（`is_superuser=true`） | `admin@securo-demo.example.com` | `AdminPassw0rd!2026` |
| 普通用户（`is_superuser=false`） | `analyst@securo-demo.example.com` | `AnalystPassw0rd!2026` |

- 可通过环境变量 `SEED_ADMIN_EMAIL` / `SEED_ADMIN_PASSWORD` / `SEED_USER_EMAIL` / `SEED_USER_PASSWORD` 覆盖；
  仅在实例尚无用户 / 该邮箱不存在时创建（幂等）。
- PostgreSQL：`postgres/postgres`，库 `securo`，只监听容器内 `127.0.0.1:5432`；Redis 只监听 `127.0.0.1:6379`。
- 登录接口是 OAuth2 表单：`POST /api/auth/login`，`Content-Type: application/x-www-form-urlencoded`，
  字段 `username`（= 邮箱）与 `password`；返回 `{"access_token": ..., "token_type": "bearer"}`。

## 一键验证

```bash
# 1) PoC 单跑（不抓包）
python3 poc/cve-2026-159331.py --target "http://127.0.0.1:$PORT"
# 末行应为：REPRO_VERDICT: PASS ...（8 条断言全 [PASS]）

# 2) 严格验证（自动 nonce + 抓包 + 校验 PCAP + 回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159331.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-159331 \
    --capture-port "$PORT" --project . --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

PoC 用普通账号登录 → 调 `GET /api/users/directory` 拿到超管 UUID → 用公开默认密钥离线签发
`{"sub": <超管 UUID>, "aud": ["fastapi-users:auth"], "exp": ...}` 的 HS256 JWT →
`GET /api/admin/users` 返回 200 且含超管数据；再用同一伪造令牌 `POST /api/admin/users`
创建出新的 superuser（201）。对照组：无令牌 401、普通会话 403、错误密钥签名 401。

## 已知现象（不是坏的）

- 启动日志里会出现 `InsecureKeyLengthWarning: The HMAC key is 23 bytes long, which is below the minimum
  recommended length of 32 bytes for SHA256` —— 这正是漏洞条件（默认密钥 23 字节）的体现，不是故障。
- 启动日志里 `pydantic_settings ... directory "/run/secrets" does not exist` 警告是上游代码对
  systemd/docker secrets 目录的探测，无影响。
- `POST /api/auth/login` 限流 5 次/分钟/IP、`POST /api/auth/register` 限流 3 次/小时/IP（Redis 计数）。
  短时间反复跑 PoC 可能拿到 429；等一分钟或重建容器即可。
- 启动早期 `Startup: failed to dispatch sync task ...`（celery 无 worker）属预期：镜像不含 celery worker。
- `alembic upgrade head` 首次执行约 5–10 秒；期间 `/api/health` 还不通，属正常。
- 种子账号的 UUID 每次**新建容器**都不同（`/api/users/directory` 可查），不写死在文档里。

## 安全声明

- 默认凭据为**弱口令/公开口令**，仅供本地实验；**严禁**把该容器的端口暴露到公网或不可信网络。
- 默认 `-P` 会把 8000/tcp 发布到宿主的**所有**接口（`0.0.0.0` + `[::]`）；需要限制时用
  `-p 127.0.0.1::8000` 之类的写法。
- 镜像里 PostgreSQL / Redis 只绑定容器内 loopback，不从宿主机暴露。

## 这个环境不展示什么（边界）

- 只复现 `SECRET_KEY` 默认值这一条路径；未启用 `AGENTS_ENABLED=true`，所以 `AGENTS_MCP_JWT_SECRET` 的同类路径未覆盖。
- 未在镜像里放修复版本（`7e9ade1e` 之后）做对照；修复结论来自上游提交代码，不是本环境实测。
- 未起前端，附件上传/浏览器链路未覆盖（扩展候选 `CVE-2026-156302` 也已因版本范围 <0.19.0 被判 `version-mismatch` 跳过）。
- 详细的对照、证据与未测项见 `REPORT-CVE-2026-159331.md`。
