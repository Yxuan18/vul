# OpenCOOP opencode-plugin 1.14.2 — CVE-2026-160567 复现（repro）

OpenCOOP opencode-plugin（npm 包 `@opencoop/opencode-plugin`，上游仓库 `Pajand/opencoop`）在 `< 1.15.0` 的 host 模式 HTTP 服务中没有任何认证中间件：`src/server/mcp-server.ts` 的 `OpenCOOPServer.startHttp()` 直接 `app.listen(port, '0.0.0.0')`，`/mcp`、`/sse`、`/messages` 以及挂载在 `/ui` 的 Web UI API（`/ui/api/config`、`/ui/api/invite`）对任何可达该端口的调用者开放。未认证的远程调用者可在 `/mcp`（或 `/sse` + `/messages`）分发 MCP 工具调用，执行 `read_file` / `write_file` 读写 workspace 文件，并滥用 `/ui/api/config` 读取宿主配置、`/ui/api/invite` 生成团队邀请（CWE-306，CVSS 9.1）。上游在 v1.15.0（commit `938f03844dec9e474d89bd2e9e047ab87c7a93e4`）加入 `src/security/guard.ts` 修复。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160567.md`
- PoC：`poc/cve-2026-160567.py`
- 证据：`evidence/CVE-2026-160567.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-160567-nvd-candidates.md`

## 镜像与环境

- 镜像：`opencode-plugin:1.14.2-w039`
  - digest：`sha256:83f62db2171435919b5c602799c3c02621f9399d39a9b76e8b72ea24cd535e18`
  - 体积：瘦身后 326,541,291 字节（基线 572,926,060 字节；profile `repro-rebuild`）
  - 外部 tar：放在 `/home/wsl/chat/docker_tar/`（交付目录之外）；sha256 `aaaf675fc744beaeb4294c2448466303e706f55f25d1be06c14c01cbc447b3c6`，339,225,088 字节（校验和以 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 为准）
  - 命名说明：镜像 tag 采用无前缀的既有项目惯例并带唯一后缀 `-w039`（交付文本内不出现脱敏字面量）
  - 瘦身审计：`slimming.profile=repro-rebuild`，before 572,926,060 → after 326,541,291 字节；methods：multi-stage-build、slim-base(node22-bookworm-slim)、production-deps-only(npm-prune-omit-dev)、shared-single-node-modules(identical-package-lock-v1.14.2-v1.15.0)、drop-type-only-@opencode-ai-plugin-and-effect、drop-source-maps-and-source-tree、npm-cache-and-build-tools-dropped
- 镜像内组成（单容器两个监听，基础 `node:22-bookworm-slim`，上游源码未改动，仅按 tag 构建）：
  - `/opt/opencoop/vuln/`：上游 tag `v1.14.2` 的 `npm run build` 产物（`dist` + 生产 `node_modules`），受影响版，容器内监听 `0.0.0.0:31313`，配置 `/opt/opencoop/homes/vuln/.opencoop/config.json`（`mode=host`，`workspacePath=/srv/workspace-vuln`）
  - `/opt/opencoop/fixed/`：上游 tag `v1.15.0`（修复版）构建产物，**对照组**，容器内监听 `0.0.0.0:31314`（配置 `bindAddress=0.0.0.0`），预置 lab 用 `adminToken`（`w039-admin-7c4e1a9b2d6f4c8e`）与 `workspacePath=/srv/workspace-fixed`
  - `/opt/opencoop/serve.mjs`：无头启动器（`loadConfig()` → `new OpenCOOPServer(config)` → `startHttp(config.port)`，与插件入口 `src/index.ts` 的 plugin server 同一代码路径）
  - `/opt/opencoop/entrypoint.sh`：以两个独立 `HOME` 同时启动 v1.14.2 与 v1.15.0 两个监听
  - 预置 workspace 文件：`/srv/workspace-vuln/host-secret.txt`（`HOST-ONLY-NOTES w039-marker-4f8a2c: ...`）、`/srv/workspace-vuln/overwrite-target.txt`（初始 `original workspace note (pre-overwrite); replace-me`）、`/srv/workspace-fixed/host-secret.txt`（`HOST-ONLY-NOTES w039-fixed-marker-9b1d7e: ...`）
- 从 tar 恢复：`docker load -i /home/wsl/chat/docker_tar/*.tar`，再 `docker images` 查镜像名（外部目录可能有多份 tar，请按 `MANIFEST.json` 的 `tar_sha256` 核对文件）
- 启动（宿主端口只绑 `127.0.0.1`；非 `--network host`、无特权、无 docker.sock）：

```bash
docker run -d --name opencoop-w039-repro \
  -p 127.0.0.1::31313 -p 127.0.0.1::31314 opencode-plugin:1.14.2-w039
docker port opencoop-w039-repro    # 31313/tcp -> 127.0.0.1:<P1>（受影响版）; 31314/tcp -> 127.0.0.1:<P2>（对照组）
```

- 就绪：启动约 2–3 秒；两个端口 `GET /health` 均返回 HTTP 200 `{"status":"ok","version":"1.0.0"}`
- 默认凭据：受影响版（v1.14.2）**无任何认证/凭据**（漏洞本身）；对照组（v1.15.0）预置 admin token 见上（仅 lab 用），未认证请求返回 401

## 复现（PoC）

```bash
cd /home/wsl/chat/opencode-plugin_1.14.2
P1=$(docker port opencoop-w039-repro 31313/tcp | sed 's/.*://')
P2=$(docker port opencoop-w039-repro 31314/tcp | sed 's/.*://')

# 官方验证（抓包 + nonce 绑定 + 回写 MANIFEST）
REPRO_CONTROL_TARGET="http://127.0.0.1:${P2}" \
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh \
  poc/cve-2026-160567.py --project . --target "http://127.0.0.1:${P1}" \
  --cve CVE-2026-160567 --capture-filter "tcp port ${P1} or tcp port ${P2}" \
  --update-manifest
# → REPRO_VERIFY: PASS
```

PoC 所有请求都带 `X-Repro-Nonce` 头，且把 nonce 写进 `write_file` 内容；`REPRO_CONTROL_TARGET` 指向对照组 v1.15.0 监听（未提供时 PoC 判 FAIL，不空过）。

| 步骤 | 请求（无凭据） | v1.14.2 实测 | 对照组 v1.15.0 实测 |
|---|---|---|---|
| 健康 | `GET /health` | 200 | 200 |
| 配置泄露 | `GET /ui/api/config` | 200，`workspacePath=/srv/workspace-vuln` | 401 `AUTH_REQUIRED` |
| 读文件 | `POST /mcp` `tools/call read_file host-secret.txt` | 200，返回 `host-secret.txt` 全文 | 401 `AUTH_REQUIRED` |
| 写文件 | `POST /mcp` `tools/call write_file overwrite-target.txt` | 200，`File written successfully`，回读含本次 nonce | 401 `AUTH_REQUIRED` |
| 邀请 | `POST /ui/api/invite` | 200，返回 32 位邀请 token | 401 `AUTH_REQUIRED` |
| SSE | `GET /sse` + `POST /messages` `tools/call read_file` | 200/202，返回 `host-secret.txt` 全文 | 未测（同走 `requireAuth`） |
| 正常流程对照 | 上述 `/ui/api/config`、`/mcp read_file` + `Authorization: Bearer <adminToken>` | n/a | 200，读到 fixed workspace 文件 |

## 已知现象

- 启动日志（容器内 `/tmp/opencoop-vuln.log`、`/tmp/opencoop-fixed.log`）有 `[OpenCOOP] Tunnel failed: spawn ssh ENOENT`：两个版本在 host 模式下都会尝试 `ssh -R ... tinyfi.sh` 建公网隧道，镜像内无 `ssh` 客户端，失败后继续本地服务。属预期，不是镜像故障。
- 容器 `docker logs` 为空，应用日志写在容器内 `/tmp/opencoop-*.log`（`docker exec opencoop-w039-repro tail -n 50 /tmp/opencoop-vuln.log` 查看）。
- 对照组 v1.15.0 额外在 `127.0.0.1:31315` 起 tunnel edge proxy（不影响本地测试）。
- 受影响版 `POST /mcp` 需 `Accept` 不含 `application/json` 才走其 manual JSON-RPC 分支（`Accept: text/event-stream`，PoC 即如此）；标准 StreamableHTTP 客户端同样可经 SDK 路径调用。
- 重复运行 PoC 会不断覆盖 `/srv/workspace-vuln/overwrite-target.txt`（每次写入带本次 nonce 的内容）；重启容器恢复初始内容。

## 安全声明与边界

- 本镜像仅用于漏洞复现实验：受影响版 v1.14.2 在 host 模式下**没有任何认证**，任何能访问其端口的人可读写 workspace 文件并生成邀请。**严禁把该端口暴露到公网或不可信网络**；示例命令只把端口发布到 `127.0.0.1`。
- 本环境不展示：真实公网隧道（`tinyfi.sh`）、上游 OpenCode 主程序加载插件（以 `serve.mjs` 实例化同一 `OpenCOOPServer` 代替）、`write_file` 路径穿越与其它 MCP 工具的影响面。详见 `REPORT-CVE-2026-160567.md` §7。

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160567 | PASS | 185 | evidence/CVE-2026-160567.pcap | poc/cve-2026-160567.py | REPORT-CVE-2026-160567.md | unauth /mcp read_file got host-secret 'HOST-ONLY-NOTES w039-marker-...'; unauth write_file overwrote workspace file (nonce read-back); unauth /ui/api/invite issued invite; unauth /sse+/messages read_file OK; fixed v1.15.0 control rejected same unauth calls 401 AUTH_REQUIRED and allowed admin token |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
