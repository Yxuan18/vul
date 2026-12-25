# MCPControl 0.2.0 — CVE-2026-157062 复现交付

claude-did-this **MCPControl 0.2.0**（npm 包 `mcp-control@0.2.0`，GitHub `claude-did-this/MCPControl` tag `v0.2.0`）的
SSE 传输 HTTP 服务器（`src/server.ts` 的 `createHttpServer`）**缺少认证**：未携带任何凭据即可建立 MCP 会话、
枚举 23 个系统操控工具并调用 `tools/call`。

| 项目 | 值 |
|---|---|
| 软件 / 版本 | MCPControl / 0.2.0 |
| CVE | CVE-2026-157062（CVSS 7.3 HIGH，CWE-287 / CWE-306） |
| 镜像 tag | `mcpcontrol:0.2.0` |
| 镜像 digest | `sha256:efaabf163ac6e8f7201f370896377246d8bbd0b8d8f98236ac64995bcc3b5fd7` |
| 镜像 role | `repro` |
| 镜像 tar | `mcpcontrol_0.2.0.tar`（sha256 / bytes 见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`） |
| 复现结论 | **PASS**（`repro-verify.sh` 动态验证 + 102 帧 PCAP + nonce 绑定） |
| 扩展复现 | **expand 0 selected**（NVD + CVE.org，关键词 `mcpcontrol`，命中 3 / 候选 2 / 已选 0） |

## 一键使用

```bash
# 1) 载入镜像
docker load -i mcpcontrol_0.2.0.tar

# 2) 启动漏洞目标（SSE 端点 /mcp，宿主回环 13232，无任何认证）
docker run -d --name mcpcontrol-repro -p 127.0.0.1:13232:3232 mcpcontrol:0.2.0

# 3) 启动对照构建（本地 Bearer 鉴权补丁，非上游修复；宿主回环 13233）
docker run -d --name mcpcontrol-control -p 127.0.0.1:13233:3232 mcpcontrol:0.2.0 \
    node --require ./keysender-linux-shim.cjs build/index-auth.js --sse --port 3232

# 4) 跑 PoC（手动模式；非手动验证请用 repro-verify.sh，见 REPORT 第 4 节）
REPRO_NONCE=manual-nonce python3 poc/cve-2026-157062.py \
    --target 127.0.0.1:13232 --control http://127.0.0.1:13233

# 5) 结束清理
docker rm -f mcpcontrol-repro mcpcontrol-control
```

> 镜像构建脚本（`Dockerfile` + `build.sh` + 构建上下文）在清理时已归档到兄弟目录
> `<项目>_build/docker/`（`clean-delivery.sh` 只移动不删除）。重建：`bash <项目>_build/docker/build.sh mcpcontrol:0.2.0 --run`。

## 漏洞与复现要点

- 漏洞位置：`src/server.ts` 的 `createHttpServer()` 创建 Express 应用，`GET/POST /mcp` 为 MCP SSE 传输端点，
  `GET /metrics` 为指标端点，全程**没有任何认证/鉴权中间件**；`src/index.ts --sse` 启动后绑定 `0.0.0.0:3232`。
- 匿名触发步骤（PoC 实际执行）：
  1. `GET /mcp`（`Accept: text/event-stream`）→ `200`，首事件 `event: endpoint` `data: /mcp?sessionId=<uuid>`
  2. `POST /mcp?sessionId=<uuid>` `initialize` → `result.serverInfo={"name":"mcp-control","version":"0.1.21-alpha.2"}`
  3. `notifications/initialized` → `tools/list` → 23 个系统操控工具（键鼠/截屏/窗口/剪贴板）
  4. `tools/call`（`get_screen_size`、`get_cursor_position`）→ 服务端分发到 handler 并回包
- 对照：
  - C1 `POST /mcp` 无 `sessionId` → `400 Missing sessionId parameter`
  - C2 `POST /mcp?sessionId=<伪 UUID>` → `404 Session not found`
  - C3 鉴权对照构建匿名 `GET /mcp` → `401 {"error":"unauthorized",...}`
  - C4 鉴权对照构建带 `Authorization: Bearer control-only-token` → `200` + `event: endpoint`
- 证据：`evidence/CVE-2026-157062.pcap`（102 帧，lo，filter `tcp port 13232`，sha256 见 `evidence/SHA256SUMS`，
  含本次运行 nonce `MANIFEST.json.cves[].nonce` 与 8 处 `X-Repro-Nonce` 头）、`poc/cve-2026-157062.py`、
  `REPORT-CVE-2026-157062.md`。

## 环境适配与边界（如实披露）

1. **Linux shim（必须知道）**：上游 `mcp-control@0.2.0` 仅面向 Windows，依赖原生插件 `keysender`
   （`build/Release/key_sender.node`，Win32 键鼠 API）。Linux 容器里该二进制不存在，进程在
   `import 'keysender'` 时即崩溃，SSE 服务无法启动。镜像用 preload 垫片 `keysender-linux-shim.cjs`
   （`Module._load` 把缺失的 `key_sender.node` 换成惰性空实现）让**未改动的 v0.2.0 HTTP/SSE/MCP 代码**启动。
   被测的认证缺失路径（Express 路由 `/mcp`、SSE 传输、MCP 协议、工具注册与分发）全部是上游原始代码。
   后果：`tools/call` 会真实分发到 handler，但原生键鼠动作因 shim 返回 `success:false`；本交付只断言
   "匿名可调用并分发工具"，不断言"在 Linux 上真的移动了鼠标/截屏"。在 Windows 主机上同一路径会执行真实操作。
2. **没有上游修复版**：GitHub 仓库已归档（`docs: archive project (#357)`），npm `mcp-control` 最新版就是
   `0.2.0`。对照 C3/C4 是在 v0.2.0 的 `build/server.js` 里本地插入 Bearer 鉴权中间件得到的对照构建
   （`build/server-auth.js` + `build/index-auth.js`，位于归档的构建上下文 `<项目>_build/docker/app/build/`），
   **不是**官方修复。
3. **抓包接口**：端口通过 `-p 127.0.0.1:` 发布，流量走宿主回环，抓包必须 `--iface lo`
   （用默认 `any` 会抓到 0 帧）。
4. **安全警告**：该服务默认绑定 `0.0.0.0` 且**无认证**，可远程操控键鼠/剪贴板。镜像内示例端口只映射到
   `127.0.0.1`；**严禁把该服务暴露到公网或不可信网络**（弱口令/无口令）。本交付未申请 `--privileged` /
   `--cap-add` / `--device` / `--network host`，未改宿主机网络。
5. 未覆盖：`--https` 模式、Windows 原生功能实际执行。

## 目录

```
MANIFEST.json                    交付契约（镜像 digest/tar、CVE 条目、nonce、pcap 校验和）
README.md                        本文件
REPORT-CVE-2026-157062.md        复现报告（结论/环境/步骤/证据/对照/边界）
poc/cve-2026-157062.py           PoC（匿名 SSE + MCP 协议 + 对照）
evidence/CVE-2026-157062.pcap    抓包证据（102 帧）
evidence/SHA256SUMS, MAP.tsv     证据校验和 / 抓包溯源
docs/CVE-2026-157062-nvd-candidates.md  扩展检索候选文档（0 selected）
mcpcontrol_0.2.0.tar             镜像 tar（构建脚本在 <项目>_build/docker/）
```

## 复现步骤（严格验证，可重跑）

```bash
KIT=/path/to/vul/kit
docker load -i mcpcontrol_0.2.0.tar
docker run -d --name mcpcontrol-repro  -p 127.0.0.1:13232:3232 mcpcontrol:0.2.0
docker run -d --name mcpcontrol-control -p 127.0.0.1:13233:3232 mcpcontrol:0.2.0 \
    node --require ./keysender-linux-shim.cjs build/index-auth.js --sse --port 3232
MCPCONTROL_CONTROL_URL=http://127.0.0.1:13233 bash "$KIT/scripts/repro-verify.sh" \
    poc/cve-2026-157062.py --target 127.0.0.1:13232 --cve CVE-2026-157062 \
    --capture-port 13232 --iface lo --update-manifest --project .
docker rm -f mcpcontrol-repro mcpcontrol-control
```

## 参考

- NVD: https://nvd.nist.gov/vuln/detail/CVE-2026-157062
- VulDB: https://vuldb.com/cve/CVE-2026-157062 · https://vuldb.com/submit/1114206 · https://vuldb.com/vuln/463001
- 上游: https://github.com/claude-did-this/MCPControl (tag `v0.2.0`, commit `df5f714`)
- npm: https://www.npmjs.com/package/mcp-control/v/0.2.0

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157062 | PASS | 102 | evidence/CVE-2026-157062.pcap | poc/cve-2026-157062.py | REPORT-CVE-2026-157062.md | 匿名(无任何凭据)访问 v0.2.0 SSE 端点: GET /mcp -> HTTP 200 endpoint event /mcp?sessionId=f9df88a7-ead4-4f5e-b93b-ce1fd042c5fa; initialize 返回 serverInfo={'name': 'mcp-control', 'version': '0.1.21-alpha.2'}; tools/list 返回 23 个系统操控工具 (get_screenshot...); tools/call get_screen_size/get_cursor_position 被服务端分发并回包; 对照: 无 sessionId=400 / 伪 sessionId=404; auth-patched 对照构建匿名访问=401 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
