# jiuwenswarm 0.2.11 —— CVE-2026-162065（JiuwenBox 沙箱服务默认未鉴权）与 CVE-2026-162004（AgentServer 会话跨用户越权）复现环境

本目录是 `jiuwenswarm` v0.2.11 的最小复现环境与交付物。镜像内同时安装同一版本的
两个组件：

- `jiuwenbox` 沙箱 HTTP 服务（`/venv`）—— **CVE-2026-162065**：HTTP API 默认监听所有接口
  （`0.0.0.0:8321`），当环境变量 `JIUWENBOX_API_TOKEN` 未设置（或为空）时
  `BearerTokenAuthMiddleware` 完全跳过 token 校验；未认证攻击者可直接调用 `/api/v1/sandboxes`
  路由创建/管理沙箱、上传/下载文件，并通过 `POST /api/v1/sandboxes/{id}/exec` 执行任意命令。
- `jiuwenswarm` AgentServer（WS front，`/app/.venv`）—— **CVE-2026-162004**（扩展候选）：
  `session.list` / `session.get_metadata` / `session.preview` / `session.pin` /
  `session.color_set` 处理函数只用客户端传入的 `session_id`，从不校验 `request.user_id`
  与会话属主，任意已连接用户可读取/篡改他人会话。

## 交付物与镜像

- 镜像 tag：`jiuwenswarm:0.2.11`；digest：
  `sha256:55e8951ab62c7ac19d9a7f0cb1a3bb3d60242f60abc4193b5e6b158c388feecf`
  （与 `MANIFEST.json` 的 `image.digest`、`cves[].verified_on` 一致）
- 镜像 tar 不在本目录内，位于**外部 tar 目录**（`docker_tar/`，或交付说明指定的目录）；校验和以
  `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，可在外部目录用 `sha256sum *.tar` 对比：

```bash
# 自行定位外部 tar（不要把 tar 放进本交付目录）
sha256sum <外部tar目录>/*.tar
docker load -i <外部tar目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':0.2.11$' | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
```

### 瘦身审计摘要（详见 MANIFEST `image.slimming`）

- profile：`repro-rebuild`（非固件，无 rootfs 约束）
- before_bytes：2822217430（朴素单阶段合并构建：uv 缓存 2GB+ 留在镜像、源码树、
  tests/docs、pip/uv 工具全保留、python:3.11-slim）
- after_bytes：1573568939（多阶段：`python:3.11-slim` 最终层 + `bubblewrap`；两个 venv 从
  builder 阶段 COPY；uv 缓存放 `/tmp` 并于同层删除；去掉源码树、tests/docs、
  pip/setuptools/wheel、`__pycache__`）
- methods：`multi-stage-build,venv-isolated-runtime,slim-base,no-pip-cache,uv-cache-outside-final-layer,drop-pip-setuptools-wheel,drop-source-tree-and-docs,strip-pycache`

## 启动与访问

```bash
# ---------- CVE-2026-162065：jiuwenbox（镜像默认 CMD 就是 jiuwenbox-server） ----------
# 漏洞实例（故意不设置 JIUWENBOX_API_TOKEN —— 默认部署即有此问题）
docker run -d --name jiuwen-vuln --security-opt seccomp=unconfined \
    -p 127.0.0.1:18321:8321 "$IMG"
# 对照实例（同镜像，仅多设置 JIUWENBOX_API_TOKEN；用于证明鉴权中间件本身有效）
docker run -d --name jiuwen-ctl --security-opt seccomp=unconfined \
    -e JIUWENBOX_API_TOKEN=ctl-token-w011 -p 127.0.0.1:18322:8321 "$IMG"

# ---------- CVE-2026-162004：jiuwenswarm AgentServer（WS） ----------
docker run -d --name jiuwen-ws -p 127.0.0.1:18331:18092 "$IMG" \
    /app/.venv/bin/python -m jiuwenswarm.server.app_agentserver --port 18092

# 等就绪（jiuwenbox 数秒；AgentServer 约 3–25 s，端口 18092 才 listening）
curl --noproxy '*' -sS http://127.0.0.1:18321/health
# 期望：{"status":"ok","version":"0.1.0","runtime":"process","landlock_supported":true,"sandboxes_active":0}
curl --noproxy '*' -sS http://127.0.0.1:18321/api/v1/sandboxes
# 期望：[]（无任何凭据、HTTP 200）
```

- 容器内端口：`8321/tcp`（jiuwenbox HTTP API，默认监听 `0.0.0.0:8321`）、`18092/tcp`
  （AgentServer WS；因镜像 env 含 `JIUWENBOX_LISTEN`，bind host 走 sandbox 分支取容器 IP，
  宿主经 `-p 127.0.0.1:18331:18092` 访问）。
- **jiuwenbox 必需运行参数 `--security-opt seccomp=unconfined`**：沙箱进程用 `bubblewrap` 创建
  user/mount 命名空间，Docker 默认 seccomp 会拦截 `unshare(CLONE_NEWUSER)`（宿主内核本身允许
  非特权 userns）。不需要也不能用 `--privileged` / `--cap-add`。AgentServer 不需要该参数。
- 镜像内置的容器适配环境变量（运维配置，未改源码）：
  - `JIUWENBOX_WARM_POOL=0` —— 关闭预热池（预热池会为默认策略创建隔离网络命名空间，普通容器做不到）。
  - `JIUWENBOX_POLICY_PATH=/etc/jiuwenbox/repro-policy.yaml` —— 由上游 `default-policy.yaml`
    派生的容器适配策略：`network.mode: host`（容器无 NET_ADMIN，无法建 veth/netns）、去掉 cgroup
    限额块、`landlock.compatibility: disabled`、去掉不存在的 `/etc/pki` 绑定。
  - `JIUWENBOX_API_TOKEN` **保持未设置** —— 这正是 CVE-2026-162065 的成立条件。
- 默认凭据：**无**。CVE-2026-162065 的对照实例用 `-e JIUWENBOX_API_TOKEN=<任意非空值>` 启用鉴权。
  AgentServer（CVE-2026-162004）的"用户"由 WS 请求 payload 的 `user_id` 字段区分（`alice` / `bob`），
  无独立口令。
- `-P` 会把端口发布到宿主**所有接口**；本次复现只绑定 `127.0.0.1`。

## 一键验证（漏洞复现）

```bash
# CVE-2026-162065（需要 jiuwen-vuln + jiuwen-ctl 两个容器）
export JIUWEN_CONTROL_TARGET=http://127.0.0.1:18322
python3 poc/cve-2026-162065.py --target http://127.0.0.1:18321
# 末行应为：REPRO_VERDICT: PASS ...

# CVE-2026-162004（需要 jiuwen-ws 容器已 listening）
python3 poc/cve-2026-162004.py --target http://127.0.0.1:18331
# 末行应为：REPRO_VERDICT: PASS ...
```

两个 PoC 都是单文件、仅标准库，均可直接 `python3` 重跑（未设置 `REPRO_NONCE` 时会使用本地随机标签；
用 `repro-verify.sh` 运行时自动注入 `REPRO_NONCE` 并绑定抓包）。

- `poc/cve-2026-162065.py`：验证对照实例（设置 token）无凭据 401 / 带正确 Bearer token 200；
  然后在漏洞实例无凭据 `GET /api/v1/sandboxes`（200）、`POST /api/v1/sandboxes` 创建沙箱并轮询到
  `ready`、`POST .../exec` 执行 `id; uname -s; echo nonce=<REPRO_NONCE>; echo math=$((6*7))`
  并核对回显、上传/下载/列目录/删除沙箱。
- `poc/cve-2026-162004.py`：内置最小 RFC6455 WS 客户端；以 `alice` 建会话并写入机密消息；再以
  `bob` 调用 `session.list` / `get_metadata` / `preview`（读）与 `pin` / `color_set`（改）；
  对照：`bob` 调有属主校验的 `session.message.continue_queued` 得 `NOT_FOUND_OR_FORBIDDEN`，
  `alice` 调同一方法成功。

## 已知现象

- jiuwenbox 容器启动日志会出现 `Shared host firewall was not installed` / `FileNotFoundError: 'ip'`
  异常堆栈（共享防火墙/预热池尝试失败，预热池已关闭，不影响 API 与沙箱创建）。
- jiuwenbox 启动日志有 `bind_mounts: skipping 1 unusable host path(s): '/etc/pki'` 与
  `visible_proc: Could not mount a child-free procfs ... Operation not permitted` 警告：容器内无法
  挂载 masked /proc，沙箱仍可正常创建与 exec。
- jiuwenbox exec 回显 `uid=0 gid=0`：这是沙箱 user namespace 内的映射身份（宿主落地为
  uid 65534/nobody），不是宿主 root。
- AgentServer 启动日志有大量模型探测错误（默认模型名 `your-model-name` 指向 example.com，
  HTTP 405 / 连接失败）：**正常现象**，不影响控制面（session.* / history.append_record）与漏洞复现。
- AgentServer 启动需要等 runtime worker 就绪（约 3–25 s）；PoC 对 `session.create` 有 90 s 重试。
- `session.create` 需要客户端提供 `create_token`（该版本要求；PoC 每次尝试生成唯一值）。

## 安全声明

- `jiuwenbox` 镜像**默认无鉴权**且以 root 运行服务；`AgentServer` 允许按 payload `user_id`
  跨用户访问会话。仅供隔离实验环境复现漏洞使用。
- **严禁**将端口暴露到公网或不可信网络；只应绑定 `127.0.0.1` 或隔离网段。
- 测试结束后清理自己启动的容器：

```bash
docker rm -f jiuwen-vuln jiuwen-ctl jiuwen-ws
```

## 本环境不展示什么（边界）

- CVE-2026-162065：只验证了 `sandbox_runtime=process`（默认）路径；未测 `lite` / `conch`、
  `/api/v1/policies`、`/api/v1/mcp`、代理端口 8322、UDS 监听。上游默认策略的
  `network.mode: isolated` + cgroup 限额在普通 Docker 容器无法运行，故用了容器适配策略（host 网络），
  与鉴权逻辑无关。未测 `JIUWENBOX_API_TOKEN=""`（空串/空白）情形。
- CVE-2026-162004：只测了直连 AgentServer WS（legacy JSON 帧）的 `session.*` 控制面方法；未测
  Gateway 转发、企业版多租户/团队路径、`session.fork/rename/delete/switch` 等执行面方法
  （需 runtime 与更完整会话流程）。PoC 的 `user_id` 直接放在请求 payload 中，等价于多用户共享
  AgentServer 的两个已连接用户。
- 详见 `REPORT-CVE-2026-162065.md` 与 `REPORT-CVE-2026-162004.md` 的边界章节。

## 漏洞状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162065 | PASS | 310 | evidence/CVE-2026-162065.pcap | poc/cve-2026-162065.py | REPORT-CVE-2026-162065.md | token 未配置的 JiuwenBox http://127.0.0.1:18321 未认证创建沙箱 w011-poc、exec 回显 nonce=RV-8a387d27c01ec515de3c065c 与数学结果 42、上传/下载文件并删除沙箱；对照实例带 token 时 401 |
| CVE-2026-162004 | PASS | 58 | evidence/CVE-2026-162004.pcap | poc/cve-2026-162004.py | REPORT-CVE-2026-162004.md | bob(user_id=bob) 通过 WS 读取/篡改 alice(user_id=alice) 的会话 web_1a2c781e755_93b7015ce15d：session.list/get_metadata/preview 泄露机密消息 CONFIDENTIAL-ALICE-MESSAGE-RV-5bae999dda9abc3e1348006c，pin/color_set 改写成功；对照 continue_queued 对 bob 返回 NOT_FOUND_OR_FORBIDDEN 而对 alice 成功 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 参考

- `REPORT-CVE-2026-162065.md` + `poc/cve-2026-162065.py` + `evidence/CVE-2026-162065.pcap`
- `REPORT-CVE-2026-162004.md` + `poc/cve-2026-162004.py` + `evidence/CVE-2026-162004.pcap`
- 扩展候选文档：`docs/CVE-2026-162065-nvd-candidates.md`
- NVD：https://nvd.nist.gov/vuln/detail/CVE-2026-162065 、
  https://nvd.nist.gov/vuln/detail/CVE-2026-162004
