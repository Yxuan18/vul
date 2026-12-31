# Piflow 2.0.1 漏洞复现环境（CVE-2026-162535 / CVE-2026-162534 / CVE-2026-109442）

Piflow 是一个基于 DeepAgents + FastAPI 的科研数据处理/工作流原型（πFlow）。本目录是受影响版本
**Piflow 2.0.1**（受影响区间 2.0.0–2.0.1 的最后一个受影响发布 tag `v2.0.1`）的可复现 Docker 环境，
包含 3 条已复现通过的漏洞（种子 1 条 + 扩展候选 2 条）：

| CVE | 简述 | 类型 |
|---|---|---|
| CVE-2026-162535 | `GET /workspace/download` 缺认证，未认证读取他人工作区文件 | 种子 |
| CVE-2026-162534 | `POST /dag/skill/uploadPackage` 认证后 `skill.json` name 路径穿越写文件 | 扩展候选 |
| CVE-2026-109442 | 未认证 `POST /chat` 驱动 DeepAgents 代理 `exec_shell` 远程命令执行 | 扩展候选 |

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、外部 tar 校验和、瘦身审计、3 条 CVE 条目与证据绑定） |
| `REPORT-CVE-2026-162535.md` | 种子漏洞复现报告（PASS） |
| `REPORT-CVE-2026-162534.md` | 扩展候选复现报告（PASS） |
| `REPORT-CVE-2026-109442.md` | 扩展候选复现报告（PASS） |
| `poc/cve-2026-162535.py` | 种子 PoC（纯标准库，单文件可跑） |
| `poc/cve-2026-162534.py` | 候选 PoC（纯标准库，单文件可跑） |
| `poc/cve-2026-109442.py` | 候选 PoC（纯标准库，单文件可跑） |
| `evidence/CVE-2026-162535.pcap` 等 3 个 | 各漏洞验证运行的真实抓包（`SHA256SUMS` / `MAP.tsv` 登记，含 nonce） |
| `docs/CVE-2026-162535-nvd-candidates.md` | 关键词扩展检索候选文档（含复现结果表） |
| `docs/CVE-2026-109442-mock-llm.md` | CVE-2026-109442 复现用 mock LLM harness 说明与脚本（环境附加件） |
| `README.md` | 本文件 |

## 镜像与外部 tar

- 镜像 digest：`sha256:a26cc591c250db1619dc493b4800ff52f854b3460899573f988d137777e71421`
  （与 `MANIFEST.json` 的 `image.digest` 及各 CVE 的 `verified_on` 一致）。
- 镜像 tar 不在交付目录内，位于**交付目录之外的外部 tar 目录**（本流水线为 `docker_tar`；用自发现方式定位）：

  ```bash
  ls *.tar                      # 在外部 tar 目录中按名称自行发现
  ```

  校验和与字节数以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（不依赖 `.tar.sha256` 伴生文件）。

- 导入命令（用 `*.tar` 自发现，不写死 tar 文件名）：

  ```bash
  docker load -i *.tar
  docker images | grep -i piflow        # 查出导入后的镜像名（形如 <仓库>/piflow:2.0.1）
  IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -i 'piflow:2.0.1' | head -1)
  ```

- 镜像构成：基于 `python:3.12-slim-bookworm`，内嵌 `postgresql-15` 与 Python 运行依赖
  （FastAPI/uvicorn/deepagents/langchain 等按上游依赖固定版本），应用源码为官方 `v2.0.1` 源码包
  （sha256 `a7b7a65e5148f380971de72a0bce60a5cfcb8adee1aa9be69a2e0f8f82a5efd9`），未修改应用代码。

### 镜像瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes：808146048（未优化首版：apt 安装含推荐包、保留 apt/pip 缓存、完整源码树）
- after_bytes：698917718
- methods：`slim-base-python-3.12-slim-bookworm`；`apt-no-install-recommends-and-cleanup-in-same-layer`；
  `pip-no-cache-dir`；`drop-vue-web-test-docs-workspace-temp`；`merge-install-layers`
  （详见 `MANIFEST.json` 的 `image.slimming`）

## 启动与访问

```bash
# 只绑定本机回环，随机宿主端口
docker run -d --name piflow -p 127.0.0.1::8080 "$IMG"
PORT=$(docker port piflow 8080/tcp | sed 's/.*://')
```

- 容器内监听 8080（uvicorn 直接暴露 FastAPI；未经过上游 nginx 反代）。
- 启动时入口脚本会启动内嵌 PostgreSQL、创建 `piflow` 角色与 `piflow` 库，再启动应用；就绪约 8–20 秒。
- 就绪检测：`curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/openapi.json`（期望 200）。
- **默认凭据**：应用首次启动自动创建默认管理员 `admin` / `admin123`（`config/default_user.yaml`）；
  内嵌 PostgreSQL：库 `piflow`、用户 `piflow` / `piflow123`（`config/database.yaml`）。
- 配置：`config/database.yaml` 指向本机 `127.0.0.1:5432`（上游默认指向内网地址，不可达）；
  `config/mcp_servers.yaml` 为空列表；`LLM_API_KEY`/`DASHSCOPE_API_KEY` 使用本地占位值。
- 重建容器即可恢复初始态（`docker rm -f piflow` 后重新 `docker run`）。

## 一键验证

```bash
PORT=$(docker port piflow 8080/tcp | sed 's/.*://')
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/openapi.json"   # 期望 200

# 种子：未认证读取他人工作区文件（镜像已预置 victim_alice_lab 私有文件）
REPRO_NONCE=manualtest123 python3 poc/cve-2026-162535.py --target "http://127.0.0.1:$PORT"
# 期望末行：REPRO_VERDICT: PASS ...

# 扩展候选 1：认证后路径穿越写文件（用默认管理员 admin/admin123 登录）
REPRO_NONCE=manualtest123 python3 poc/cve-2026-162534.py --target "http://127.0.0.1:$PORT"
# 期望末行：REPRO_VERDICT: PASS ...

# 扩展候选 2：未认证 /chat -> exec_shell 需先按 docs/CVE-2026-109442-mock-llm.md 启动 mock LLM harness
#   docker network create piflow-cve109442-net
#   docker run -d --name piflow-mock-llm --network piflow-cve109442-net -v "$PWD/mock_llm.py:/mock_llm.py:ro" --entrypoint python3 "$IMG" /mock_llm.py
#   docker run -d --name piflow-c2 --network piflow-cve109442-net -p 127.0.0.1::8080 -v "$PWD/llm.yaml:/src/config/llm.yaml:ro" "$IMG"
#   然后对 piflow-c2 的端口运行：
# REPRO_NONCE=manualtest123 python3 poc/cve-2026-109442.py --target "http://127.0.0.1:<piflow-c2端口>"
# 期望末行：REPRO_VERDICT: PASS ...
```

带抓包的一体化复现（推荐，需 dumpcap；下文 `$KIT` 指 vul kit 脚本目录，如
`/home/wsl/yixuan_skills/vul/kit`）。注意自动抓包在极短 PoC 上可能 0 帧，可改用
`capture-pcap.sh start/stop/archive` 手工抓包后 `repro-verify --pcap ... --nonce ...`（见各报告 §4）：

```bash
"$KIT/scripts/repro-verify.sh" poc/cve-2026-162535.py --target "http://127.0.0.1:$PORT" \
    --cve CVE-2026-162535 --capture-port "$PORT" --project . --update-manifest
```

## 已知现象

- 首次启动前约 8–20 秒请求会连接失败或超时，属正常初始化（PostgreSQL 启动 + 应用初始化数据库 + 加载 Agent Runtime）。
- 启动日志会出现大量 `Skill '...' ... does not follow Agent Skills specification: name must be lowercase ...`
  警告，来自上游预置 skills 命名，属无害噪声。
- 应用启动时 `AgentFactory.create_agent()` 需要一个非空 API key（我们用本地占位值），不会发起外部模型请求。
- CVE-2026-109442 的复现依赖 mock LLM harness（`docs/CVE-2026-109442-mock-llm.md`）：没有该 harness 时
  `/chat` 会尝试连接模型端点而失败；mock 只替代「模型」产生 `exec_shell` tool_call，应用侧无认证/无审批执行是漏洞本身。
- CVE-2026-162534 的 PoC 每次生成随机后缀目录（`/src/storage/cve162534_<rand>` 与
  `workspace/skills/generated/cve162534_ctrl_<rand>`），可在同一容器重复运行。

## 安全声明

- 默认账号 `admin/admin123` 与数据库口令 `piflow123` 极弱，仅用于本地复现。
  **严禁把本环境暴露到公网或不可信网络**。
- 建议始终使用 `-p 127.0.0.1::8080` 只绑定回环；如用 `-P` 会把端口发布到宿主所有接口。
- 容器内以 root 运行仅为便捷复现，不适用于生产。

## 这个环境不展示什么（边界）

- 只包含受影响版本 **2.0.1**（2.0.0–2.0.1 区间的最后一个受影响发布）；不含修复版本（上游暂无修复发布）。
- 应用直接以 uvicorn 8080 暴露 FastAPI，不含上游 nginx 5174 反代。
- 数据库为同容器内嵌 PostgreSQL（配置与库名对齐上游 compose），非外部 DB 容器。
- CVE-2026-109442 未用真实 LLM 模型测试（交付环境无外网 LLM 凭据），用本地 mock 确定性产生 tool_call；
  `POST /chat/stream`、`/planner/chat` 未单独测试。
- CVE-2026-162534 只展示了路径穿越写文件到 `/src/storage` 的一个落点与 HTTP 可观测验证，
  未穷举其他落点/影响面。
- 种子 CVE-2026-162535 只展示 `GET /workspace/download`，未逐一验证其余 workspace 路由。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162535 | PASS | 52 | evidence/CVE-2026-162535.pcap | poc/cve-2026-162535.py | REPORT-CVE-2026-162535.md | anonymous GET /workspace/download?user_id=victim_alice_lab&path=outputs/victim_private_notes.txt -> HTTP 200, body sha256 1eea345ccb1c6bc6f778adb20af182a98d19110d74453e0d30a09ae38aa398e1 matches victim private file (canary present); controls: guarded route HTTP 401, missing-file HTTP 404, traversal HTTP 400, other-user HTTP 404 |
| CVE-2026-162534 | PASS | 72 | evidence/CVE-2026-162534.pcap | poc/cve-2026-162534.py | REPORT-CVE-2026-162534.md | authenticated POST /dag/skill/uploadPackage with skill.json name='../../../storage/cve162534_87c8db21f9' -> HTTP 200; extracted file served at GET /storage/cve162534_87c8db21f9/SKILL.md -> HTTP 200 with canary; controls: anonymous upload HTTP 401, normal skill upload HTTP 200 (storage HTTP 404) |
| CVE-2026-109442 | PASS | 56 | evidence/CVE-2026-109442.pcap | poc/cve-2026-109442.py | REPORT-CVE-2026-109442.md | unauthenticated POST /chat -> HTTP 200, agent called exec_shell and wrote storage/cve109442_rce_4a73b30a7f.txt; GET /storage/cve109442_rce_4a73b30a7f.txt -> HTTP 200 containing canary CVE-2026-109442-RCE-CANARY; controls: guarded route HTTP 401, benign chat HTTP 200 (proof file HTTP 404) |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
