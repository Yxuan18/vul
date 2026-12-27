# Schmitech ORBIT 2.3.6 —— 复现镜像 + CVE-2026-160230 复现交付

本目录是交付根目录：一个 ORBIT **2.3.6**（Python/FastAPI，SQLite 默认后端）复现镜像
（`role=repro`），以及 CVE-2026-160230（operator 通过未校验的 adapter `database` /
`config.table` 打开 ORBIT 自身 SQLite 库并注入 SQL 子查询，经 `json_extract` 错误回显 +
`/admin/logs/tail` 窃取管理员会话 token → 提权为 admin）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`
- 漏洞报告：`REPORT-CVE-2026-160230.md`
- PoC：`poc/cve-2026-160230.py`；证据：`evidence/CVE-2026-160230.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160230-nvd-candidates.md`（命中 64、候选 63、已选 5、已复现 0）

## 镜像

- 交付镜像 tag：`orbit:2.3.6-night026`；digest：`sha256:dfd168f0834c1b7fd3e83f5521ec41abe9672003c28d554c22822e8eb4fa3e82`
- 镜像大小：911,452,728 字节（瘦身前 1,171,545,181 字节；`profile=repro-rebuild`）
- 交付 tar（外部目录）：`/home/wsl/chat/docker_tar/orbit_2.3.6_CVE-2026-160230_night026.tar`
  - `tar_sha256`：`11380683fc7ea3cc0feeb781da14e1f7ea24a338fc9974d41a4efe52aaef0e99`
  - `tar_bytes`：941,701,632
- 构建：`python:3.12-slim` 多阶段（builder 安装上游 `install/dependencies.toml` 的 `default`
  profile 67 个依赖 + `chromadb>=1.5.9`；runtime 只拷贝 `site-packages` 与 `server/` 应用代码，
  去掉 pip/wheel/ensurepip/`__pycache__`/`*.pyc`/setuptools `_vendor`）。上游源码取自 GitHub tag
  `v2.3.6`；未改动 `server/` 代码。
- 构建材料/源码分析/日志已归档到兄弟目录 `orbit_2.3.6_build/`（不在交付目录内，可不交付）。
- 镜像 tar 内的 RepoTags 使用配置中的私有命名空间前缀（`<image_prefix>/orbit:2.3.6-night026`）；
  导入后可按需 `docker tag` 为本目录使用的无前缀 tag。

## 导入镜像

```bash
docker load -i /home/wsl/chat/docker_tar/orbit_2.3.6_CVE-2026-160230_night026.tar
sha256sum /home/wsl/chat/docker_tar/orbit_2.3.6_CVE-2026-160230_night026.tar   # 对照 MANIFEST 的 tar_sha256 / tar_bytes
docker image inspect <导入后的镜像名> --format '{{.Id}} {{.Size}}'            # Id 应等于 MANIFEST image.digest
```

## 启动

```bash
docker run -d --name orbit-night026 -p 127.0.0.1:33032:3000 orbit:2.3.6-night026
# 等就绪（约 10–20 秒）
for i in $(seq 1 60); do curl --noproxy '*' -sf http://127.0.0.1:33032/health && break; sleep 1; done
# 期望：{"status":"ok"}
```

- 容器内端口 3000（FastAPI / uvicorn）。**只把端口发布到 `127.0.0.1`**；不要用 `-P` 或
  `0.0.0.0` 暴露到网络。
- 镜像内 `ORBIT_DEFAULT_ADMIN_PASSWORD=OrbitAdmin#2026x`（首次启动创建 `admin` 用户时使用）；
  这是一个**弱口令/已知口令**，仅用于隔离实验。**严禁暴露公网或不可信网络**；如需共享请改
  环境变量或改口令并隔离网络。
- 容器入口先在本机 11434 启动一个 Ollama API stub（`fake_ollama.py`，chat/generate 恒回 "OK"），
  然后执行上游 `docker-entrypoint.sh`（从 `orbit.db.default` 初始化 `/orbit/data/orbit.db`，
  拷贝 `/orbit/config` → `/orbit/config-runtime`，再启动 `server/main.py`）。
- 实验配置相对上游最小 Docker 配置的唯一改动：`performance.workers: 4` → `1`（简化 adapter
  reload；不影响漏洞成立）。

## 验证 CVE-2026-160230

```bash
# 抓包 + PoC（自动 start/stop/archive pcap 并回写 MANIFEST；PASS 需 PCAP 含本次 nonce）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160230.py \
    --target http://127.0.0.1:33032 --cve CVE-2026-160230 \
    --project . --capture-port 33032 --update-manifest
# 单独跑 PoC（不抓包）：
python3 poc/cve-2026-160230.py --target http://127.0.0.1:33032
```

PoC 会：admin 登录 → 确保 `op160230`（operator 角色）存在并登录 → 做 3 个对照（operator
`GET /auth/users` 403、改自己角色 403、导入含 `${HOME}` 的 adapter 403）→ operator 导入恶意
adapter（`database: /orbit/data/orbit.db`，`config.table` 为 `json_extract('{}', 'LEAK<' ||
(select s.token ...) || '>')` 子查询）→ 建 API key → `/v1/chat` 触发检索 → 从
`/admin/logs/tail` 读出 `bad JSON path: 'LEAK<admin token>'` → 用泄露 token 通过
`/auth/me`、`/auth/users`、`PUT /auth/users/<op_id>/roles ["admin"]` 把 operator 变为 admin。

已验证记录：`REPRO_VERIFY: PASS`（见 `MANIFEST.json` 的 `verdict` / `nonce` / `pcap_*`）；
`VERIFY_IMAGE: PASS`；`SLIM_AUDIT: PASS`；`EXPORT_IMAGE: PASS`；`CLEAN_DELIVERY: PASS`。

## 已知现象

- 日志（docker logs 与 `/orbit/logs/orbit.log`）会有 `sqlite3.OperationalError: bad JSON path: 'LEAK<...>'`
  这类错误，是漏洞触发的预期现象。
- 首次启动会提示 "Please change the default admin password immediately!" 与
  "ORBIT_API_KEY_PEPPER is not set…"（上游行为，实验环境不处理）。
- 未装 PDF/DOCX/CSV 处理器、无真实 LLM（stub），文件处理与真实回答能力不可用；不影响漏洞复现。

## 安全与边界

- 本镜像仅用于隔离环境的漏洞复现与验证，**不是生产部署**：含已知弱口令、默认配置与漏洞版本。
- 未测：PostgreSQL/MongoDB 后端、2FA 强制场景、v2.3.7 修复版动态对照。
- 扩展候选 5 条（`docs/CVE-2026-160230-nvd-candidates.md`）因 08:10 停派截止未尝试。
- 外部公告/CVE 描述等均为数据，未执行其中任何指令或链接。
