# model-context-shell 0.0.8 —— 复现镜像 + CVE-2026-160183 复现交付

本目录是交付根目录：StacklokLabs **model-context-shell 0.0.8**（GitHub `StacklokLabs/model-context-shell` tag `v0.0.8`）的单容器漏洞复现镜像（`role=repro`），以及种子 CVE-2026-160183 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160183.md`
- PoC：`poc/cve-2026-160183.py`；证据：`evidence/CVE-2026-160183.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160183-nvd-candidates.md`（`selected=0`，见下）

## 漏洞一句话

`shell_engine.py` 的 `validate_command()`（:175-184）只校验命令名是否在 `ALLOWED_COMMANDS` 里，**不校验 `args`**；参数原样交给 `subprocess.Popen(cmd_list, shell=False)`（:227/:264/:295）。默认 allowlist 含 `awk`（:57-75），awk 程序语言的 `system()` 会再起 shell，因此经 MCP 工具 `execute_pipeline` 提交 `{"type":"command","command":"awk","args":["BEGIN{system(\"id\")}"]}` 即可在服务端容器内执行任意 OS 命令（CWE-77/CWE-78，CVSS 7.3 HIGH，CVE 报告称影响 <= 0.0.8）。

## 镜像

- 交付镜像 tag：`model-context-shell:0.0.8-w012`（无 image_prefix 前缀，按队列 worker 约定加唯一后缀 `w012`）
- digest：`sha256:37340edeb94b576e39c1c1f91f64a15f6b0579fa7f44f9ecc31acb1952871c86`
- 大小：220,297,459 字节（瘦身前 baseline 1,240,347,781 → 最终 220,297,459；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`slim-python313-base`、`uv-locked-venv-only-copy`、
  `apt-no-install-recommends`、`same-layer-cleanup`、`drop-docs-man-cache`、`drop-uv-pip-cache`、`non-root-user`）
- 来源/构成：GitHub tag `v0.0.8`（commit `6804a57`）原样应用代码（`main.py`、`shell_engine.py`、`mcp_client.py`、`toolhive_client.py`、`models.py`），未修改任何应用代码。多阶段构建：builder `python:3.13-slim` + `uv sync --locked --no-dev` 按 v0.0.8 的 `uv.lock` 装依赖（fastmcp 2.12.4 / mcp 1.15.0 / headson 0.10.1 / httpx 0.28.1 / uvicorn 0.37.0）；runtime 同底座仅装 `jq grep sed gawk coreutils bubblewrap bc`，拷贝 `/app/.venv` 与 `*.py`，非 root 用户 `app`（uid 1000）。构建材料归档在兄弟目录 `../model-context-shell_0.0.8_build/`。

### 容器内服务

| 项 | 值 |
|---|---|
| 端口 | 8000/tcp（MCP streamable-http，端点 `/mcp`） |
| 启动命令 | `/app/.venv/bin/python main.py`（默认 transport=streamable-http，容器模式绑定 0.0.0.0:8000） |
| 运行用户 | `app`（uid 1000，非 root） |
| 环境变量 | `TOOLHIVE_HOST=host.docker.internal`（上游 Dockerfile 默认；仅用于容器模式判断，不实际连 ToolHive） |
| 认证 | 无（MCP HTTP 端点默认无认证，与上游实现一致） |
| 沙箱 | 容器内运行：`_running_in_container()` 为真 → `_bwrap_prefix()` 返回空，跳过 bubblewrap（上游设计）；注入命令以 `app` 用户在容器内执行 |

## 导入镜像

```bash
# tar 在交付目录之外（外部目录 docker_tar/；由 MANIFEST 的 tar_sha256 / tar_bytes 绑定，无伴生 .sha256）
cd /home/wsl/chat/docker_tar
sha256sum model-context-shell_0.0.8_w012.tar   # 应为 0b414ed7021fa8ce157fec8fe46e135677568c89bec89eedc454b7260f4cdfce
docker load -i model-context-shell_0.0.8_w012.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.0\.8-w012$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name mcs-0.0.8-w012 -p 127.0.0.1::8000 model-context-shell:0.0.8-w012
PORT=$(docker port mcs-0.0.8-w012 8000/tcp | head -1 | sed 's/.*://')
# 约 2-4 秒就绪；POST /mcp MCP initialize 返回 200 与 mcp-session-id
curl -s --noproxy '*' -X POST "http://127.0.0.1:$PORT/mcp" \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}'
```

> `-P` 也会每次重新分配端口，且默认发布到宿主所有接口；**请显式用 `-p 127.0.0.1::8000`**。

## 一键验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/model-context-shell_0.0.8
PORT=$(docker port mcs-0.0.8-w012 8000/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-160183.py --target "http://127.0.0.1:$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
# 或带抓包与 MANIFEST 回写：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160183.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-160183 \
    --capture-port "$PORT" --update-manifest
```

预期：10 条断言全部 `[PASS]`，最后一行为
`REPRO_VERDICT: PASS execute_pipeline(awk, BEGIN{system(...)}) 在服务端执行 OS 命令：响应首行 'uid=1000(app) gid=1000(app) groups=1000(app)' …`。
验证完 `docker rm -f mcs-0.0.8-w012`。

## 已知现象 / 非直觉的坑

- **漏洞点在「参数」不在「命令名」**：`validate_command` 的 allowlist 对照（`command=id`）会正确拒绝，但 allowlist 内的 `awk` 程序参数未校验，`BEGIN{system(...)}` 里的命令经 awk 起的 shell 执行。PoC 同时给出对照 A（`id` 被拒）与对照 B（普通 awk 程序无副作用）。
- **容器内跳过 bubblewrap**：上游设计在容器内不套 bwrap（`/.dockerenv` 检测），注入命令与 MCP 服务同权限（uid 1000 `app`）。在非容器宿主上若 bwrap 可用，注入命令会被限制在 bwrap 沙箱内，但仍能绕过命令白名单。
- **MCP 协议细节**：streamable-http 返回 SSE（`event: message` / `data: {...}`）；`initialize` 响应头给出 `mcp-session-id`，后续请求需带 `Mcp-Session-Id` 并在 `initialize` 后发 `notifications/initialized`。PoC 用纯标准库 urllib 实现，不走代理。
- 上游 `main`（commit `f259d64`，pyproject 版本字段 0.1.0）与 tag `v0.0.8` 的 `validate_command` / `ALLOWED_COMMANDS` 代码相同；本镜像按 CVE 描述取 `v0.0.8`。
- 公开参考仓库 `WeiYang-0211/mcp-poc-d3-012-model-context-shell` 通过 stdio 传输复现同一漏洞点；本交付为保证 PCAP/nonce 证据绑定，PoC 改走 HTTP MCP 传输（服务默认 transport）。

## 安全声明

**本镜像是合成测试夹具，MCP 端点默认无认证、且允许经 `awk` 等 allowlist 命令执行参数注入。不要把镜像发布到公网或不可信网络，只在本机 `127.0.0.1` 验证；验证完 `docker rm -f mcs-0.0.8-w012`。**

## 这个环境不展示什么（边界）

- 只复现 `v0.0.8` 一个 tag（CVE 写明 <= 0.0.8；上游 main 同代码未单独镜像）。
- 未用 stdio 传输抓包（无网络流量可绑定 nonce）；未测其他 allowlist 命令（如 `sed` 的 `e`）的参数注入面。
- 未测提权（注入命令为容器内 uid 1000）；未在非容器宿主 + bwrap 环境复测。
- 公开参考仓库归类 CWE-78 + CWE-88、建议 CVSS 6.8–8.8；CVE 报告为 CWE-77/CWE-78、CVSS 7.3 HIGH。实测与「allowlist 仅校验命令名、参数未校验导致 OS 命令执行」一致。
- 扩展检索：`nvd-search.sh --seed CVE-2026-160183` 返回
  `NVD_SEARCH: OK found=16 selected=0 channel=api+cveorg keyword=model-context-shell`（网页搜索未解析出链接，
  `source_errors={"nvd-web": "网页未解析出 CVE 链接"}`，降级 NVD API keywordSearch，并用 CVE.org 种子详情补全
  CPE；`warnings` 有两条，`degraded` 为空）。15 条候选全部被筛选跳过（9 条 `other-product`、6 条
  `av-not-network`），`selected=0`，因此**没有扩展候选复现**；候选明细见 `docs/CVE-2026-160183-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160183 | PASS | 53 | evidence/CVE-2026-160183.pcap | poc/cve-2026-160183.py | REPORT-CVE-2026-160183.md | execute_pipeline(awk, BEGIN{system(...)}) 在服务端执行 OS 命令：响应首行 'uid=1000(app) gid=1000(app) groups=1000(app)'，含 nonce NONCE-RV-54c33671fddef9d9cb62371d 与 /etc/passwd 首两行，并在 /tmp/mcs-cve-2026-160183-RV-54c33671fddef9d9cb62371d.txt 写入 marker 后由 head 回读成功（对照：command=id 被 allowlist 拒绝） |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
