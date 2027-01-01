# ffmpeg_mcp（commit 461f97a）漏洞复现镜像

radzevich/ffmpeg_mcp（滚动发布，commit `461f97a1bca52f5c0805e3ca5df7ddb0e3d5dc2a`）的 MCP HTTP 服务最小复现镜像，
用于验证 **CVE-2026-162946**（`main.py` 的 `run_ffmpeg_command` 对 `command` 参数做 `shell=True` 执行，
仅检查 `startswith("ffmpeg")` 前缀，未认证 MCP 端点 `/mcp` 可远程执行任意 OS 命令）。

## 镜像

- 镜像：`ffmpeg_mcp:461f97a`（`docker images` 中自发现，tag 带 commit 短号）
- digest：`sha256:e5811811de83e96db34f314f282a2f4f2ec989915c6dddb26717b710b37596f7`
- 内容：`python:3.11-slim` + `ffmpeg 7.1.6-0+deb13u1` + `fastmcp 4.2.12` / `httpx 0.29.0` / `starlette 1.11.2`；
  `/app/main.py` 为上游 commit 原文件（sha256 `ee61500f5a993e0327d8263e320d64110be192393bec904415b0f2320a9f2945`，未修改）
- 启动命令（镜像默认 CMD）：`fastmcp run main.py --transport http --host 0.0.0.0 --port 8000`
- 服务端口：容器 8000/tcp（MCP Streamable-HTTP 端点 `/mcp`，健康检查 `GET /health`）

## 外部 tar 与导入

- 交付 tar 不在本目录内，由交付方放在外部 tar 目录（默认 sibling `<本目录>_artifacts`，本轮由流水线
  统一放在外部 tar 目录；文件名含版本与 `w037`，不随交付目录下发）。
- 导入与校验：

```bash
docker load -i <交付的 tar 文件>
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep 'ffmpeg_mcp:461f97a'
# 校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准：
sha256sum <交付的 tar 文件>   # 应等于 MANIFEST.image.tar_sha256
```

## 运行与端口

```bash
docker run -itdP --name ffmpeg-mcp ffmpeg_mcp:461f97a
docker port ffmpeg-mcp 8000/tcp      # -P 每次重新分配宿主端口，必须现查
PORT=$(docker port ffmpeg-mcp 8000/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' http://127.0.0.1:$PORT/health
# {"status":"healthy","service":"mcp-server"}
```

- 默认凭据：无（服务没有任何认证，这是被复现漏洞的一部分）。
- 镜像内进程以 root 运行（上游 Dockerfile 默认，未降权）。

## 一键验证

```bash
REPRO_NONCE=RV-demo python3 poc/cve-2026-162946.py --target http://127.0.0.1:$PORT
# 末行应为 REPRO_VERDICT: PASS ...
```

或走验证器（自动抓包 + 回写 MANIFEST）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-162946.py \
    --target http://127.0.0.1:$PORT --cve CVE-2026-162946 \
    --capture-port $PORT --update-manifest --force
```

## 已知现象

- 容器启动后约 10–15 秒才开始监听 8000（FastMCP/uvicorn 启动），`/health` 在此之前连接失败；
  验证脚本会自动轮询等待。
- `create_sandbox` 工具依赖外网 `https://www.random.org`（上游实现），容器无外网时该工具会报错；
  漏洞利用不需要它（`sandbox` 传 `/tmp` 即可）。
- 上游 `Dockerfile` 的依赖安装无 lock 文件，本镜像按当前 PyPI 最新解析到 `fastmcp 4.2.12`。
- 抓包在 `any` 接口上用 dumpcap，写盘有缓冲；PoC 结尾等待 1.5 秒让最后一批包落盘后才退出。

## 瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes：`895270260`（上游 Dockerfile 等价构建：完整 ffmpeg 依赖 + `uv` 安装）
- after_bytes：`634234600`（最终镜像，`docker image inspect` 实测）
- methods：`slim-base(python:3.11-slim)`、`apt-no-install-recommends`、`apt-lists-removed-same-layer`、
  `pip-no-cache-dir`、`pycache-removed`

## 安全声明

- 该镜像**无任何认证**且可执行任意命令（以 root 运行），仅供本地隔离环境漏洞复现；
  `docker run -P` 默认发布到宿主所有接口，**严禁暴露公网或不可信网络**；用完立即 `docker rm -f`。
- 复现结束后应删除实验容器与镜像的宿主机映射端口。

## 本环境不展示什么（边界）

- 只证明 commit `461f97a` 上的 `run_ffmpeg_command` 命令注入成立；未验证上游后续修复 commit。
- 未覆盖 MCP 的 `sse`/`stdio` 传输，也未覆盖 `put_file`/`get_file`/`upload_file` 等其它工具的越权面。
- 镜像里没有原项目的 GCS 集成运行所需凭据，`*_gcs` 工具未测试。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162946 | PASS | 182 | evidence/CVE-2026-162946.pcap | poc/cve-2026-162946.py | REPORT-CVE-2026-162946.md | 未认证 POST http://127.0.0.1:32828/mcp (fastmcp http) tools/call run_ffmpeg_command: command='ffmpeg -version >/dev/null 2>&1; id; cat /etc/hostname; echo NONCE=<nonce>' returns uid=0(root), hostname=2fb6602e8211, NONCE=RV-46b8c3e9fb47d7073f2f1223; arbitrary read /etc/passwd (root:x:0:0:...) and write+readback of /tmp/w037-cve-2026-162946-RV-46b8c3e9fb47d7073f2f1223.txt succeeded; controls: 'id' rejected by startswith guard, nonexistent sandbox rejected, plain ffmpeg -version clean |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
