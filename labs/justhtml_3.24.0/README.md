# justhtml 3.24.0 —— 复现镜像与 5 条 CVE 交付包

本目录是 Python HTML5 解析库 **justhtml** 的漏洞复现交付包：一个最小复现镜像
（`role=repro`，同一镜像内并存受影响版本 **3.24.0** 与修复对照版本 **3.25.0**），
覆盖 1 条种子 CVE 与 4 条扩展候选 CVE，全部 5 条都在**同一个最终镜像 digest** 上
由 `repro-verify.sh` 跑过（各带独立 PCAP 与 nonce 绑定）。

- 软件 / 版本：`justhtml` / `3.24.0`（最后受影响版本；CVE 记录的版本线是"before 3.25.0"，
  `3.25.0` 是修复版本，镜像内作为对照端并存）
- 镜像：`justhtml:3.24.0`（digest、外部 tar 校验和见 `MANIFEST.json` 的 `image` 块）
- 每条 CVE 三件套：`poc/cve-<id>.py`、`REPORT-CVE-<id>.md`、`evidence/CVE-<id>.pcap`
- 扩展检索记录：`docs/CVE-2026-163457-nvd-candidates.md`

## 镜像导入与启动

镜像 tar 在交付目录**之外**的外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/`，文件名为
`justhtml_3.24.0.tar`；校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准，
不依赖 `.tar.sha256` 伴生文件）。拿到 tar 后：

```bash
docker load -i justhtml_3.24.0.tar
docker images | grep 'justhtml'
# 若用 -P（随机端口）启动，端口每次都会重新分配，用 docker port 现查：
docker run -d --name justhtml-repro --cpus 1 -P justhtml:3.24.0
docker port justhtml-repro
# 推荐：显式只绑回环
docker run -d --name justhtml-repro --cpus 1 \
  -p 127.0.0.1:18450:8080 -p 127.0.0.1:18451:8081 justhtml:3.24.0
```

容器内两个服务（`ENTRYPOINT` 一次启两个，只监听容器内 8080 / 8081）：

| 容器端口 | justhtml | 说明 |
|---|---|---|
| 8080 | 3.24.0 | 受影响版本（`/opt/jh-3.24.0`） |
| 8081 | 3.25.0 | 修复对照（`/opt/jh-3.25.0`） |

## 一键验证

```bash
curl -sS --noproxy '*' http://127.0.0.1:18450/health   # justhtml_version=3.24.0
curl -sS --noproxy '*' http://127.0.0.1:18451/health   # justhtml_version=3.25.0

# 种子 CVE（二次方解析耗时；3.24.0 端要 4-8 秒，3.25.0 端 < 0.5 秒）
REPRO_NONCE=manual python3 poc/cve-2026-163457.py --target 127.0.0.1:18450
```

每个 PoC 都只依赖标准库，直接 `python3 poc/cve-<id>.py --target 127.0.0.1:18450` 即可重跑，
末行是 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`（PASS 退出码 0）。`REPRO_NONCE` 环境变量会
作为 `X-Repro-Nonce` 头带进每个请求（抓包 nonce 绑定用）。

HTTP 接口（由镜像内 `/opt/app/server.py` + `/opt/app/worker.py` 提供，stdlib-only）：

| 方法 / 路径 | 请求体 | 响应 |
|---|---|---|
| `GET /health` | — | 构建指纹、`justhtml_version`、超时/大小上限 |
| `POST /parse` | HTML | 默认 sanitizing 解析路径 `JustHTML(html).to_html()` + `elapsed_ms`、`skip_subtree_calls` |
| `POST /markdown` | HTML 片段 | `JustHTML(html, fragment=True).to_markdown()`，附 CommonMark 渲染结果（`markdown-it-py 4.4.0`，`html=True`, `maxNesting=1000`） |
| `POST /sanitize-style` | HTML 片段 | 用"允许 style 属性/`<style>` + color/list-style 两个属性、禁止 url() 资源函数"的策略清洗后的 HTML |

每次请求都在**独立子进程**里执行（地址空间上限 1 GiB、墙钟超时 25 s，超时杀子进程）。

## 漏洞清单

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163457 | PASS | 67 | evidence/CVE-2026-163457.pcap | poc/cve-2026-163457.py | REPORT-CVE-2026-163457.md | justhtml 3.24.0 default sanitizing parse of '<math><mi><a>'*2048 (26624 bytes) took 4892ms with 2048 _skip_subtree lookaheads (N=1024 -> 1278.7ms, growth 3.8x => quadratic); fixed 3.25.0 same input 74ms / 1 lookahead (ratio 67x); benign control 0.9ms |
| CVE-2026-163462 | PASS | 65 | evidence/CVE-2026-163462.pcap | poc/cve-2026-163462.py | REPORT-CVE-2026-163462.md | justhtml 3.24.0 to_markdown() of '<b>intro<p></p><img alt="photo"></b><br><code>&l...' emits 'intro\n\n<img alt="photo">\n`<script>alert(1)</script>`' (no blank line after the standalone <img>); the CommonMark render of that Markdown contains live <script>alert(1)</script>, i.e. escaped code is executed as script; fixed 3.25.0 emits 'intro\n\n<img alt="photo">\n\n`<script>alert(1)</script>`' and renders &lt;script&gt;alert(1)&lt;/script&gt; inside <code> only |
| CVE-2026-163461 | PASS | 85 | evidence/CVE-2026-163461.pcap | poc/cve-2026-163461.py | REPORT-CVE-2026-163461.md | justhtml 3.24.0 to_markdown() of nested anchors through a table (<a href="/outer"><table><a href="/inner">sample</a></table></a>) emits '[[sample](/inner)<table></table>](/outer)' -- two destinations, inner wins in CommonMark render '<p>[<a href="/inner">sample</a><table></table>](/outer)</p>' and the outer /outer leaks as visible text; backtick URL 'a`b`c' emitted raw as '[[sample](a`b`c)<table></table>](/outer)'; fixed 3.25.0 emits '[sample<table></table>](/outer)' rendering '<a href="/outer">sample...' (one destination, inner URL dropped); CVE-text XSS claim not reproduced (no live script/remote image) |
| CVE-2026-163460 | PASS | 77 | evidence/CVE-2026-163460.pcap | poc/cve-2026-163460.py | REPORT-CVE-2026-163460.md | justhtml 3.24.0 to_markdown() of '<ol><li>'*43 + '<pre>&lt;script&gt;...' clamps the fenced-code indent at 128 columns (42*3=126 fit; 3.25.0 stays at 126); the fence closes early and the CommonMark render contains the live tag <script>alert(1)</script>; depth 42 on 3.24.0 and depths 43/52 on fixed 3.25.0 keep &lt;script&gt;alert(1)&lt;/script&gt; inside <code> |
| CVE-2026-163455 | PASS | 113 | evidence/CVE-2026-163455.pcap | poc/cve-2026-163455.py | REPORT-CVE-2026-163455.md | justhtml 3.24.0 sanitise of '<li style="color: red; list-style: \'/*\' url(https://evil.test/x*/)">item</li>' keeps '<li style="color: red; list-style: \'/*\' url(https://evil.test/x*/)">item</li>' (url(https://evil.test/...) hidden behind quoted '/*' survives); <style> variant keeps "<style>li { list-style: '/*' url(https://evil.test/x*/) }</style>"; double-quote variant keeps '<li style=\'color: red; list-style: "/*" url(https://evil.test/x*/)\'>item</li>'; fixed 3.25.0 drops it in all three: '<li style="color: red">item</li>' / '<style></style>' |

总计 5 条：PASS=5 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

逐条结论、前置条件、对照表与"没测的部分"见对应的 `REPORT-CVE-<id>.md`。

## 镜像瘦身审计摘要

- `profile`: `repro-rebuild`（repro 镜像允许重建瘦身）
- `before_bytes` = 1115573995（朴素构建：非 slim 的 `python:3.12` 底座 + 不清理 pip 缓存/wheel）
- `after_bytes` = 128118533（最终镜像 `docker image inspect .Size` 实测）
- `methods`: 换 slim 底座（`python:3.12-slim-bookworm`）、`pip --no-cache-dir`、
  同层 `rm -rf /tmp/wheels /root/.cache/pip`、两个版本各自 `--target` 隔离安装、不写 `.pyc`
  （`PYTHONDONTWRITEBYTECODE=1`）
- `verified_digest` = 最终镜像 digest（与 `MANIFEST.json` 的 `image.digest` 相同）
- 细节数值以 `MANIFEST.json` 的 `image.slimming` 为准。

## 默认凭据与安全声明

- 本镜像**没有**账号口令、没有数据库：只有两个只读解析 HTTP 端点，无需认证。
- 服务把不可信 HTML 交给解析库，属于"本来就该隔离跑"的形态：容器请只绑回环（`-p 127.0.0.1:...`），
  **严禁把端口暴露到公网或不可信网络**（`-P` 会发布到宿主所有接口，务必避免直接使用 `-P`）。
- 镜像以 root 运行（python 官方镜像默认），容器内无特权参数需求：不要加 `--privileged` /
  `--cap-add` / `--device` / `--network host`。
- 报告里出现的 `https://evil.test/...`、`<script>alert(1)</script>` 等只是复现用占位内容
  （`evil.test` 为保留测试域名），不是真实目标。

## 已知现象

- `POST /markdown` 用的 `markdown-it-py` 默认 `maxNesting=20`，会截断深层列表嵌套；
  本镜像显式设成 `maxNesting=1000`，否则 CVE-2026-163460 的深层列表看不到。
- CVE-2026-163461 的 CVE 描述里"执行脚本 / 加载被拦截的远程图片"的 XSS 说法**未**在本环境复现：
  实测确认的是 `to_markdown()` 输出两个目的地、内层目的地成为活链接、外层目的地泄漏为可见文本
  （与上游修复 commit 的 CHANGELOG 一致）。详见 `REPORT-CVE-2026-163461.md` §7。
- CVE-2026-163455 需要"允许 style 属性/`<style>` 的自定义策略"才会出现；默认策略不保留 style。
- 种子 CVE 的 3.24.0 触发要 4-8 秒（取决于宿主 CPU）；容器建议 `--cpus 1` 以稳定计时。

## 这个环境不展示什么（边界）

- HTTP 包装服务只是承载：它把库调用放进带资源上限的一次性子进程，所以"DoS 打死 worker"表现为
  该次请求耗时数秒/被超时杀掉，而不是把整机拖死。
- 渲染器是 `markdown-it-py 4.4.0`（CommonMark，允许原始 HTML），**不是** `cmark-gfm` / GitHub
  真实页面渲染；未在真实平台验证 XSS 渲染差异。
- 只实测了 `3.24.0`（受影响）与 `3.25.0`（修复）两个版本，没有对 3.0.0–3.23.x 逐个二分。
- 未测任何真实业务系统集成后的影响面（吞吐、超时设置、并发）。

## 目录结构

```
MANIFEST.json                     交付契约（镜像/tar/slimming/5 条 CVE 条目）
README.md                         本文件（索引导航）
REPORT-CVE-<id>.md                每条 CVE 的复现报告
poc/cve-<id>.py                   每条 CVE 的可独立运行 PoC
evidence/CVE-<id>.pcap            每条 CVE 的真实抓包（+ SHA256SUMS、MAP.tsv）
docs/CVE-2026-163457-nvd-candidates.md   扩展检索候选与复现结果
```
