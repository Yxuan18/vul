# fastapi-guard 8.1.0 —— 复现镜像 + CVE-2026-156533 复现交付

本目录是交付根目录。包含一个基于 PyPI `fastapi-guard==8.1.0`（导入包 `guard`，配套
`guard-core==4.4.0`）的复现镜像（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156533`（CWE-770，CVSS 3.1 **7.5 HIGH**）：`PureASGISecurityMiddleware` 对
  用 `@guard.bypass(["all"])` 装饰的路由整包缓冲响应体（`guard/asgi.py` 的 `_build_call_next()`
  把每个 `http.response.body` 分片 `+=` 进同一个 bytes 对象，等下游应用结束才发送），公开流式
  路由的响应因此全部留在 worker 内存里——首字节延迟 = 整段生成时间、VmRSS 随响应体尺寸无上限
  增长，可被并发请求耗尽内存（DoS）。8.1.2 修复（改为流式下发）。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156533.md` —— 漏洞复现报告
- `poc/cve-2026-156533.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-156533.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156533-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档
- `fastapi-guard_8.1.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156533 | PASS | 2102 | evidence/CVE-2026-156533.pcap | poc/cve-2026-156533.py | REPORT-CVE-2026-156533.md | fastapi-guard 8.1.0: 非 bypass 流式路由 1MiB ttfb=0.01s 立即流式；@guard.bypass(["all"]) 路由 8MiB/32MiB 响应 TTFB=0.82s/3.46s（=生成耗时，整包缓冲后才发出），服务进程 VmRSS 峰值增量 +26.8MiB/+65.5MiB（与响应体同量级，ratio=2.45，无大小上限），body 均完整含本次 nonce |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i fastapi-guard_8.1.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'fastapi-guard:8.1.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `fastapi-guard:8.1.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像 `python:3.12-slim`（经本机镜像加速器拉取）；`pip install` 用 `requirements.txt`
  （`pip freeze` 固化依赖：`fastapi-guard==8.1.0`、`guard-core==4.4.0`、`fastapi==0.168.4`、
  `starlette==1.11.2`、`uvicorn==0.58.0`、`pydantic==2.14.4`、`h11==0.16.0` 等 29 个包）。
- 构建材料归档在兄弟目录 `fastapi-guard_8.1.0_build/docker/`（`Dockerfile`、`app.py`、
  `requirements.txt`、`requirements-8.1.2.txt`、`Dockerfile.fixed`；8.1.2 对照镜像未交付）。
- `app.py` 是一个最小 FastAPI 演示应用，监听 `0.0.0.0:8000`：
  - `GET /healthz` —— 存活校验 + 已安装包版本
  - `GET /api/status` —— 服务进程 `VmRSS`（读 `/proc/self/status`）、`pid`、版本
  - `GET /api/public/stream?kb=<n>&delay_ms=<ms>` —— **`@guard.bypass(["all"])`** 流式路由
    （CVE-2026-156533 落点）：以 256 KiB 分片生成 `kb` KiB 响应体，每片间隔 `delay_ms` 毫秒
  - `GET /api/normal/stream?kb=<n>&delay_ms=<ms>` —— 未装饰的同一流式生成器（对照：走
    `PureASGISecurityMiddleware` 常规流式路径，不经过 bypass 分支）
  - 两个 stream 端点把请求头 `X-Repro-Nonce`（或 query `nonce=`）写进响应 body 首尾
    （`BEGIN nonce=...` / `END nonce=...`），用于证据绑定
- `SecurityConfig`：`enable_redis=False`、`enable_rate_limiting=False`、`enable_ip_banning=False`、
  `enable_penetration_detection=False`；`passive_mode` 为默认 `False`（`passive_mode=True` 时
  bypass 分支不调用 `call_next`，不触发缺陷）；`app.state.guard_decorator = SecurityDecorator(config)`；
  中间件为 `app.add_middleware(PureASGISecurityMiddleware, config=config)`。

## 启动与访问

```bash
docker run -dP --name fastapi156533-target "$IMG"   # -P 每次随机映射端口
PORT=$(docker port fastapi156533-target 8000/tcp | sed -n '1s/.*://p')
curl --noproxy '*' "http://127.0.0.1:$PORT/healthz"   # {"status":"ok","fastapi_guard":"8.1.0",...}
```

访问宿主机映射端口务必带 `--noproxy '*'`（PoC 本身用 `http.client` 直连，不走代理）。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST，约 11 s；PoC 会传输约 41 MiB 响应体，
抓包 2102 帧 / 44 MB）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156533.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-156533 \
    --capture-port "$PORT" --iface lo --force --update-manifest --project "$PWD"
# 末行应为 REPRO_VERIFY: PASS
```

手工最小复现（看首字节时间与进程内存）：

```bash
# 对照：未加 bypass 的流式路由（1 MiB，4 片×200 ms）——首字节立即到达
curl --noproxy '*' -sS -o /dev/null -w 'normal  ttfb=%{time_starttransfer}s total=%{time_total}s\n' \
  "http://127.0.0.1:$PORT/api/normal/stream?kb=1024&delay_ms=200"
# 触发：bypass(["all"]) 路由（同参数）——首字节要等整包生成完
curl --noproxy '*' -sS -o /dev/null -w 'bypass  ttfb=%{time_starttransfer}s total=%{time_total}s\n' \
  "http://127.0.0.1:$PORT/api/public/stream?kb=1024&delay_ms=200"
# 量级测试（8 MiB / 32 MiB 响应）：观察 /api/status 的 rss_kb 在请求期间上升
curl --noproxy '*' -sS "http://127.0.0.1:$PORT/api/status"; echo
curl --noproxy '*' -sS -o /dev/null -w 'bypass32 ttfb=%{time_starttransfer}s total=%{time_total}s\n' \
  "http://127.0.0.1:$PORT/api/public/stream?kb=32768&delay_ms=24"
curl --noproxy '*' -sS "http://127.0.0.1:$PORT/api/status"; echo
```

## 默认凭据

**无**——不需要任何凭据；`@guard.bypass(["all"])` 路由本身跳过全部 guard 检查（与本 CVE 的
"未认证远程攻击者"前提一致）。镜像内无用户/口令体系。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **bypass 路由的首字节时间 = 服务端生成时间**：`/api/public/stream?kb=1024&delay_ms=200`
   在 8.1.0 上 `ttfb`≈0.8 s（4 片×200 ms），而响应头带 `content-length`（非 chunked）；这是漏洞
   本身（整包缓冲），不是网络问题。
2. **同一应用、不加 `@guard.bypass(["all"])` 的 `/api/normal/stream` 是流式的**（`ttfb`≈0.00 s，
   `Transfer-Encoding: chunked`）。两者对比即对照/触发。
3. **VmRSS 峰值增量约为响应体 1~2 倍**：`captured["body"] += chunk` 每次拼接会复制已累积的 bytes，
   拼接瞬间新旧两份同时在内存；单次请求结束后大块内存通常归还 OS，基线回落。
4. **`/api/status` 在请求进行中仍可访问**（生成器每片 `asyncio.sleep` 让出事件循环），
   所以客户端可以边传边看 `rss_kb`。
5. 若 `fastapi-guard` 是 8.1.2，则 `/api/public/stream` 也是流式下发（`ttfb`≈0.00 s，
   `chunked`，RSS 不增长）——那是修复后的正常行为。

## 安全声明

- 该镜像演示的是**内存放大 / 资源耗尽**型缺陷：`/api/public/stream` 可以让服务端按请求体大小
  占用等量（甚至 1~2 倍）内存。**不要暴露到公网或不可信网络**，也不要在共享环境上对同一实例
  发并发大请求（默认容器内存 2 GiB 时 ~40 并发 32 MiB 即可打满，为推论未实测）。
- 容器内没有任何真实凭据或生产数据；示例应用只做内存生成，不写盘。
- 镜像仅用于漏洞复现与验证，请勿用于生产。

## 边界与说明

- 只验证了 `PureASGISecurityMiddleware` + `@guard.bypass(["all"])` 路由（NVD 描述范围）；
  经典 `SecurityMiddleware` 未测。
- 未触发真实 OOM/崩溃（为保护宿主，单次最大 32 MiB、无并发）。详见
  `REPORT-CVE-2026-156533.md` §7。
- 任务简报写作"缓冲突发请求体"；NVD 原文、修复 commit 与源码实测为 **bypass(["all"]) 路由的
  响应体**被完整缓冲，本交付以实测为准（报告 §7 有专门说明）。
- 扩展检索与候选处理记录见 `docs/CVE-2026-156533-nvd-candidates.md`。
- 构建/验证命令中的 `<kit>` 指提供本流程脚本的插件 kit 目录（`scripts/repro-verify.sh` 等）。
