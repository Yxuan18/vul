# benavlabs FastAPI-boilerplate 0.17.0 —— 复现镜像 + CVE-2026-160150 复现交付

本目录是交付根目录：一个 benavlabs **FastAPI-boilerplate 0.17.0** 通用复现镜像（`role=repro`），
以及 CVE-2026-160150（`src/app/core/config.py` 中 `SECRET_KEY` 硬编码默认值 `secret-key`，可离线伪造
管理员 JWT → 越权访问 `/api/v1` 受保护与超级用户端点）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160150.md`
- PoC：`poc/cve-2026-160150.py`；证据：`evidence/CVE-2026-160150.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160150-nvd-candidates.md`（命中 1、候选 0、已选 0，无新增候选可复现）

## 镜像

- 交付镜像 tag：`fastapi-boilerplate:0.17.0-w022`
  - digest：`sha256:ca5df23d532930877f78427befa61821fc8dfc54009cd757b3cc9b48d6307f0b`
  - 大小：351,195,133 bytes（瘦身前 1,697,002,206 bytes，`repro-rebuild`）
- 交付 tar：放在项目目录**之外**的 `/home/wsl/chat/docker_tar/`（文件名 `fastapi-boilerplate_0.17.0_w022.tar`），
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（external tar，不在本目录内）。
- 构建：多阶段 `python:3.12-slim-bookworm` + `uv sync --locked --no-install-project --no-dev`；
  运行阶段 apt 安装 PostgreSQL 15 + Redis 7（`--no-install-recommends`，删除 LLVM/z3/llvmjit 与 perl，
  PostgreSQL 以 `jit=off` 启动）；只拷贝上游 v0.17.0 的 `src/`（未修改源码）。
- 构建文件与源码分析材料已归档到兄弟目录 `fastapi-boilerplate_0.17.0_build/`（不在交付目录内）。
- 镜像名不含私有命名空间前缀；前缀由构建者/使用方本机决定（用下面自发现命令即可加载）。

## 导入镜像

```bash
# tar 在外部目录（如 /home/wsl/chat/docker_tar/），不在本交付目录内
docker load -i /path/to/*_w022.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^fastapi-boilerplate:0\.17\.0-w022$' | head -1)
echo "$IMG"          # fastapi-boilerplate:0.17.0-w022
sha256sum /path/to/*_w022.tar   # 与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 对照
```

## 启动

```bash
docker run -d --name fastapi-boilerplate-0.17.0-w022 \
  -p 127.0.0.1:18022:8000 \
  fastapi-boilerplate:0.17.0-w022
# 就绪约 15–20 秒（容器内首次 initdb + 建表 + 建管理员 + uvicorn）
for i in $(seq 1 60); do
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18022/api/v1/health
  sleep 2
done
docker port fastapi-boilerplate-0.17.0-w022
```

- 也可用 `docker run -P`，但 `-P` 每次重新分配随机宿主端口，需 `docker port <容器名>` 现查，且 `-P`
  会发布到宿主所有接口（安全提示见下）；建议像上面一样只绑 `127.0.0.1`。
- 容器内：`:8000` uvicorn（FastAPI 应用，受影响版本 0.17.0）；`127.0.0.1:5432` PostgreSQL 15；
  `127.0.0.1:6379` Redis 7（均不对外发布）。

## 配置与凭据（实验数据，仅本地复现）

- **关键点**：镜像故意**不包含** `src/.env`，也**不设置** `SECRET_KEY` 环境变量 →
  `src/app/core/config.py:18` 的硬编码默认值 `secret-key` 生效（漏洞触发条件）。
- 数据库：PostgreSQL `postgres` / 口令 `postgres` / 库 `postgres`（仅容器内 `127.0.0.1`）。
- 应用管理员（由上游 `src/scripts/create_first_superuser.py` 创建，`is_superuser=true`）：
  - 用户名 `admin`，邮箱 `admin@admin.com`
  - 口令由镜像环境变量 `ADMIN_PASSWORD=Adm1n-W022-160150-Str0ngPass` 指定（**实验强口令**，不是
    `config.py` 默认的 `!Ch4ng3Th1sP4ssW0rd!`；服务端验证仍用硬编码 `SECRET_KEY` 签发 JWT）
  - 可用 `docker run -e ADMIN_PASSWORD=...` 覆盖；`SECRET_KEY` **未设置**，如需对照可自行 `-e SECRET_KEY=...`
- `/admin` 管理面板（crudadmin）会自行创建初始 admin 账号，属上游默认行为，未纳入本次漏洞判定。

## 一键验证

```bash
curl -s --noproxy '*' http://127.0.0.1:18022/api/v1/health          # 200，{"status":"healthy","environment":"local",...}
curl -s --noproxy '*' -o /dev/null -w 'no-auth /user/me/ -> %{http_code}\n' \
     http://127.0.0.1:18022/api/v1/user/me/                          # 401
# 完整 PoC（伪造 admin token / 超级用户读写 / 对照组）
python3 poc/cve-2026-160150.py --target http://127.0.0.1:18022       # 末行 REPRO_VERDICT: PASS ...
```

## 已知现象

- 启动约 15–20 秒才就绪（PostgreSQL `initdb` + Redis + 建表 + 创建管理员 + uvicorn）；期间
  `/api/v1/health` 连接失败属正常。
- 容器以 root 运行（需要启动本地 PostgreSQL/Redis 并 chown 数据目录）；仅限本地实验。
- 首次 `docker run` 时数据库为空、每次新容器都会重新初始化（不持久化）。
- 镜像为瘦身删除了 LLVM/z3/perl（PostgreSQL 以 `jit=off` 运行），如自行 `apt-get` 安装包可能报依赖问题。
- 上游项目 `src/app/core/security.py` 会校验 `token_type`（refresh token 不能当 access 用），伪造时
  需带 `"token_type": "access"`（PoC 已按上游 payload 结构构造）。

## 安全声明

- 镜像内**默认口令弱**（数据库 `postgres/postgres`、管理员实验口令在本文档公开），仅用于本地离线复现；
  **严禁暴露到公网或不可信网络**。
- 漏洞利用会伪造管理员 token 并以超级用户身份写入数据库；只在授权实验环境执行 PoC。

## 这个环境不展示什么（边界）

- 不含上游 `scripts/*/.env.example` 里静态示例 `SECRET_KEY` 的部署场景（需先拷贝为 `src/.env`）。
- 未覆盖 Redis / 数据库其它攻击面、`crudadmin` `/admin` 面板、TLS/反代层。
- 仅 0.17.0；未验证 >0.17.0 是否修复（上游 issue #308 仍 open）。

## 漏洞状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160150 | PASS | 219 | evidence/CVE-2026-160150.pcap | poc/cve-2026-160150.py | REPORT-CVE-2026-160150.md | 硬编码 SECRET_KEY='secret-key'（src/app/core/config.py:18 默认值）离线伪造 HS256 JWT sub=admin 通过校验：GET /api/v1/user/me/ 200 返回 admin@admin.com；超级用户端点 /api/v1/user/admin/rate_limits 200；POST /api/v1/tier 201 创建 w022-24f06fa38f-forged 并 GET 200 回读；对照：无凭据 401、错误密钥伪造 token 401、普通用户合法 token 访问超级用户端点 403、服务端登录签发 token 可用 'secret-key' 本地验签一致 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
