# openhtmltopdf 1.2.7 —— 复现镜像 + 五条 DoS 漏洞复现交付

本目录是交付根目录。包含一个基于 Maven Central `io.github.openhtmltopdf` 1.2.7 的最小可复现环境
（`role=repro`，一个把调用方 HTML 交给**真实** openhtmltopdf 渲染器出 PDF / 图像的 HTTP 服务）与五条
漏洞的三件套（PoC / PCAP / 报告）：

| CVE | 类型 | 结论 | 一句话 |
|---|---|---|---|
| CVE-2026-157869 | CWE-835 无限循环（7.5） | PASS | openhtmltopdf-pdfbox image-map `area shape="poly"` 自接触多边形，耳切三角剖分无退出条件，渲染线程 100% CPU 永不返回 |
| CVE-2026-157870 | CWE-835 无限循环（7.5） | PASS | openhtmltopdf-core 重复背景图 `background-size: 0px 0px` → 平铺步进为 0，死循环并填满堆（`java.lang.OutOfMemoryError`） |
| CVE-2026-157871 | CWE-407 指数复杂度（7.5） | PASS | openhtmltopdf-core 嵌套 `page-break-after: avoid` run 跨页重排最多两次，布局时间随嵌套深度指数增长 |
| CVE-2026-157872 | CWE-770（7.5） | PASS | openhtmltopdf-java2d 每个 `opacity<1` 元素分配整页离屏图像且嵌套同时保留，无上限致 `java.lang.OutOfMemoryError` |
| CVE-2026-157879 | CWE-1284（7.5） | PASS | openhtmltopdf-core 表格单元格接受任意 `rowspan` 并为跨度分配 grid 行，超大 rowspan 致 `java.lang.OutOfMemoryError` |

- 受影响：`io.github.openhtmltopdf:openhtmltopdf-pdfbox` / `openhtmltopdf-core` 1.1.6–1.2.7、
  `openhtmltopdf-java2d` 1.1.111–1.2.7；修复版本 **1.2.8**（同一修复提交
  `openhtmltopdf/openhtmltopdf@ddb34dfe708ad0b2cfbe601f7c195b67c5e94aa0` 覆盖上述多项）。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、5 条 CVE 条目、nonce、PCAP 绑定）
- 五条报告：`REPORT-CVE-2026-157869.md` / `REPORT-CVE-2026-157870.md` / `REPORT-CVE-2026-157871.md` /
  `REPORT-CVE-2026-157872.md` / `REPORT-CVE-2026-157879.md`
- PoC：`poc/cve-2026-157869.py` … `poc/cve-2026-157879.py`（各自自包含）
- 证据：`evidence/CVE-*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索记录：`docs/CVE-2026-157869-nvd-candidates.md`（未执行检索；多 CVE 种子：`expand 0 selected (multi-CVE seed)`）
- 镜像 tar：`openhtmltopdf_1.2.7.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157869 | PASS | 70 | evidence/CVE-2026-157869.pcap | poc/cve-2026-157869.py | REPORT-CVE-2026-157869.md | openhtmltopdf 1.2.7 pdf 渲染自接触 poly image-map <area shape=poly coords=2,4,2,1,4,0,2,2,7,2,4,5> 在 8s 内无响应（HTTP 0, 8.01s）；/stats 显示渲染任务 id=2 仍 RUNNING elapsed_ms=8010 cpu_ms=7986（约一个核 100% CPU 忙循环）；rect 对照 C1 ok、触发后 C2 仍 200；1.2.8 同一 payload 1.48s 返回 HTTP 200 |
| CVE-2026-157870 | PASS | 121 | evidence/CVE-2026-157870.pcap | poc/cve-2026-157870.py | REPORT-CVE-2026-157870.md | openhtmltopdf 1.2.7 pdf 渲染 background-size:0px 0px + repeat 的背景图：请求 12.0s 无响应=True（HTTP 0）；/stats 显示触发任务 RUNNING elapsed_ms=12030 cpu_ms=8595；渲染线程随后以 java.lang.OutOfMemoryError: Java heap space 结束（18.2s 后观测到）；16px 对照 C1 正常 200、触发后 C2 仍 200；1.2.8 同一 payload 1.71s 返回 HTTP 200 |
| CVE-2026-157871 | PASS | 80 | evidence/CVE-2026-157871.pcap | poc/cve-2026-157871.py | REPORT-CVE-2026-157871.md | openhtmltopdf 1.2.7 pdf 渲染 858 字节嵌套 13 层 page-break-after:avoid run 耗时 16.78s（返回 200），深度 8 对照 2.57s（6.5×），/stats 显示渲染任务 cpu_ms=15201 / elapsed_ms=16774；1.2.8 同一 payload 1.59s 返回 HTTP 200 |
| CVE-2026-157872 | PASS | 73 | evidence/CVE-2026-157872.pcap | poc/cve-2026-157872.py | REPORT-CVE-2026-157872.md | openhtmltopdf-java2d 1.2.7 image 模式渲染 4000px/90 层嵌套 opacity 元素（1198 字节）1.77s 内抛 java.lang.OutOfMemoryError: 'Java heap space'，栈位于 Java2DOutputDevice.pushOpacity；同一 HTML 走 pdf 模式 200（C2），单层 opacity image 模式 200（C1）；1.2.8 同一 payload 3.83s 返回 HTTP 200 |
| CVE-2026-157879 | PASS | 73 | evidence/CVE-2026-157879.pcap | poc/cve-2026-157879.py | REPORT-CVE-2026-157879.md | openhtmltopdf 1.2.7 pdf 渲染 rowspan='2000000000' 表格（296 字节）12.83s 内抛 java.lang.OutOfMemoryError: 'Java heap space'，栈位于 TableSectionBox.ensureRows<-addCell；rowspan=2 对照 200、触发后 C2 仍 200；1.2.8 同一 payload 1.70s 返回 HTTP 200 |

总计 5 条：PASS=5 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum openhtmltopdf_1.2.7.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i openhtmltopdf_1.2.7.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'openhtmltopdf:1.2.7$' | head -1)
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `openhtmltopdf:1.2.7` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `eclipse-temurin:17-jre`（本机经加速器 `docker.1ms.run` 拉取），JVM 参数默认 `-Xmx256m`
  （调小堆只为更快/更稳定复现 OOM；漏洞本身与堆大小无关）。
- 依赖（Maven Central 解析）：
  - `io.github.openhtmltopdf:openhtmltopdf-pdfbox:1.2.7`（→ `pdfbox 3.0.8`、`pdfbox-io`、`fontbox`、
    `xmpbox`、`graphics2d 3.0.1`、`commons-logging 1.4.0`、`openhtmltopdf-core:1.2.7`）
  - `io.github.openhtmltopdf:openhtmltopdf-java2d:1.2.7`
- `/opt/app/classes`：`RenderServer.java`（JDK 自带 `com.sun.net.httpserver`）包装**真实** openhtmltopdf：
  - `GET /health` → `{"status":"ok","service":"openhtmltopdf-render","library_version":"1.2.7","java_version":"17.0.21.1"}`
  - `GET /img.png` → 16x16 PNG
  - `GET /stats` → 每个渲染任务（独立线程）的状态/耗时/线程 CPU 时间（ThreadMXBean `cpu_ms`）、最近完成/失败任务的
    错误类与异常栈；`active[]` 是仍在 RUNNING 的任务
  - `POST /render?mode=pdf` → body 为 HTML，调 `PdfRendererBuilder().withHtmlContent(html, baseUri).toStream(out).run()`
  - `POST /render?mode=image` → body 为 HTML，调 `Java2DRendererBuilder().useLayoutGraphics(...).withHtmlContent(html, baseUri).toPageProcessor(new DefaultPageProcessor(...)).runPaged()`
  - 成功 200：`{"ok":true,"id":N,"mode":"pdf|image","ms":..,"bytes":..,"pages":..}`；
    失败 500：`{"ok":false,"id":N,"mode":..,"ms":..,"cpu_ms":..,"error_class":"java.lang.OutOfMemoryError","error":"Java heap space","stack":"..."}`
  - 每次渲染在独立线程执行（HTTP 处理线程等它结束），因此一个卡死的渲染不阻塞其他请求，`/stats` 能观测到
    仍在 RUNNING 的线程及其 CPU 时间——这是刻意保留的观测能力，不是漏洞的一部分。
- 镜像默认 `PORT=8080`、`JAVA_OPTS="-Xmx256m"`、`EXPOSE 8080`、无认证。构建材料（`Dockerfile`、
  `RenderServer.java`、pom/依赖解析脚本、1.2.8 对照构建上下文）已归档到兄弟目录
  `openhtmltopdf_1.2.7_build/`。

## 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'openhtmltopdf:1.2.7$' | head -1)
docker run -d --name oht127-vuln --cpus 2 --memory 640m -p 127.0.0.1:18081:8080 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18081/health
# {"status": "ok", "service": "openhtmltopdf-render", "library_version": "1.2.7", "java_version": "17.0.21.1"}
```

- `--cpus 2 --memory 640m` 只是把 DoS 的破坏面限制在容器内（本机资源不受影响）；`-p 127.0.0.1:<端口>:8080`
  只绑本机回环。
- 跑完建议 `docker rm -f oht127-vuln`：157869/157870 会留下一个 100% CPU 的渲染线程，清理容器即回收。

修复版对照（可选，非交付镜像）：用归档的 `openhtmltopdf_1.2.7_build/ctx-1.2.8/`（同一 Dockerfile +
RenderServer.class + `io.github.openhtmltopdf:*:1.2.8` 依赖）：

```bash
cd openhtmltopdf_1.2.7_build/ctx-1.2.8 && docker build -t <image_prefix>/openhtmltopdf:1.2.8-fixed .
docker run -d --name oht128-fixed --cpus 2 --memory 640m -p 127.0.0.1:18082:8080 <image_prefix>/openhtmltopdf:1.2.8-fixed
```

（`<image_prefix>` 是配置的镜像命名空间前缀；交付文档不写字面量。）

## 一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）

```bash
cd <交付目录>
OPENHTML_FIXED_TARGET=http://127.0.0.1:18082 bash <kit>/scripts/repro-verify.sh \
    poc/cve-2026-157869.py --target http://127.0.0.1:18081 --cve CVE-2026-157869 \
    --capture-filter "tcp port 18081 or tcp port 18082" --iface lo --project . --update-manifest
# 末行应为 REPRO_VERIFY: PASS；另 4 条把 157869 换成 157870 / 157871 / 157872 / 157879 即可
```

每条 CVE 跑之前建议 `docker restart oht127-vuln oht128-fixed`（清掉上一条可能留下的忙循环线程/堆状态）。
`OPENHTML_FIXED_TARGET` 是可选的修复版对照开关（不设则跳过 F1，其余断言不变）。

手工最小复现（不经验证器，nonce 自己给）：

```bash
REPRO_NONCE=manual-nonce-01 OPENHTML_FIXED_TARGET=http://127.0.0.1:18082 \
    python3 poc/cve-2026-157869.py --target http://127.0.0.1:18081
# 末行应为 REPRO_VERDICT: PASS ...
```

访问宿主机映射端口务必带 `--noproxy '*'`（PoC 里已显式禁用代理）。

## 默认凭据

**无认证**——`RenderServer` 是复现靶，不带任何认证机制；漏洞的前提是应用把不可信 HTML 交给
openhtmltopdf 渲染。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **`POST /render` 的 HTML 必须是良构 XML（XHTML）**：openhtmltopdf 用 XML 解析器读 HTML，
   `<area ...>`、`<img ...>` 这类空元素要写成自闭合（`<area ... />`），否则返回 500
   `XRRuntimeException: The element type "area" must be terminated`。PoC 里的载荷都已是良构的。
2. **1.2.7 上 157869 / 157870 的触发请求“没有响应”是预期**：渲染线程卡在死循环里（157870 会在约 20s 后
   因堆耗尽以 `OutOfMemoryError` 结束），客户端只能等到自己超时；判定看 `/stats` 的 RUNNING + `cpu_ms`
   和后续 OOM 记录，而不是 HTTP 状态码。
3. **157872 只在 `mode=image`（openhtmltopdf-java2d）上 OOM**：同一 HTML 走 `mode=pdf` 正常 200（PDF 输出不
   使用 Java2D 离屏 opacity 组）——这是公告明确说明的边界，也是对照 C2。
4. **OOM 后进程仍存活**：渲染线程里 `catch Throwable` 后返回 500，JVM 继续服务（对照 C2 立刻 200）。
   真实应用可能直接崩溃/重启；这只是本靶的观测便利。
5. **`/stats` 的 `recent_done` 只保留最近 6 条已完成任务、`recent_failed` 最近 4 条**，`active` 是所有 RUNNING 任务。

## 安全声明

- 本镜像是**漏洞复现靶**，故意包含可被单次 HTTP 请求触发的 CPU 死循环与堆耗尽（DoS）。
  **严禁暴露到公网或不可信网络**，只能在本机回环或隔离实验网使用。
- 建议启动时加 `--cpus 2 --memory 640m`（或更小）限制容器资源，跑完 `docker rm -f` 清理。
- 镜像不申请 `--privileged` / `--cap-add` / `--device` / `--network host`；无任何凭据、无宿主挂载。

## 边界与未做事项

- 本轮为**多 CVE 种子**（同轮给出 5 条），按规则不做 NVD / CVE.org 扩展检索：`expand 0 selected (multi-CVE seed)`，
  详见 `docs/CVE-2026-157869-nvd-candidates.md`。
- 未验证 1.0.x（`com.openhtmltopdf`，公告称无修复版）与 1.1.6–1.2.6 / 1.1.111–1.2.6 的中间版本；只对比了
  1.2.7（受影响）与 1.2.8（修复）。
- 未运行 openhtmltopdf 官方测试套件；载荷取自 1.2.8 修复提交里的上游回归测试
  （`ResourceLimitsTest`）并按需调参（157871 深度 13 而非上游的 40，以控制本机 CPU 占用）。
- 157871 的墙钟耗时依赖机器与 JIT 预热（本机深度 13 约 16.4–16.8s，深度 8 对照冷态 2.5s / 热态 0.5s）；
  157870 的 OOM 时间依赖堆大小（-Xmx256m 下约 21s）。
- 修复对照 F1 在 157872 / 157879 的 PCAP 中只抓到请求帧（抓包随 PoC 退出 stop，响应 200 由 PoC 观测并打印）；
  其余三条的 F1 响应帧在 PCAP 内。
