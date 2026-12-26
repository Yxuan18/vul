# ux4g 3.0.2 —— CVE-2026-158620 漏洞复现环境（UX4G Design System Select 组件 DOM XSS）

本目录是 **一个** 漏洞的复现交付：`ux4g-web-components`（UX4G Design System）Select 组件
把 `<option>` 文本（`opt.text`）拼进 `innerHTML` 造成的 DOM XSS。结论与证据见
`REPORT-CVE-2026-158620.md`、`poc/cve-2026-158620.py`、`evidence/CVE-2026-158620.pcap`，
机器可读契约见 `MANIFEST.json`。

## 交付物与导入

镜像 tar 不在本目录内（交付方另行提供，放在交付目录之外的外部目录），校验和以
`MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：

- `tar_sha256`：`158d1038f3cd11a875deda316f6aa2cf87ad0ca999494da190df7bef57816d26`
- `tar_bytes`：`585018880`

```bash
docker load -i *.tar                       # 在该 tar 所在目录执行
sha256sum *.tar                            # 应等于上面 MANIFEST 的 tar_sha256
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3\.0\.2$' | head -1)
echo "$IMG"                                # 镜像 tag 形如 <命名空间>/ux4g:3.0.2
docker image inspect "$IMG" --format '{{.Id}}'   # 应等于 MANIFEST 的 image.digest
```

- 镜像 digest：`sha256:488ec55ad145fd034c5974375ddd9f073c4afa7c1a99befea63cfcb2610821ef`
- 镜像大小：579,275,582 字节（约 553 MiB）

## 镜像瘦身审计（slimming）

- `profile`：`repro-rebuild`
- `before_bytes`：1,005,689,795（同一内容的朴素构建：`apt-get install chromium python3`
  带 recommends、无清理、无裁剪）
- `after_bytes`：579,275,582（约 -42.4%）
- 手段（methods）：
  - `slim-base-debian-bookworm-slim`（底座用 debian:bookworm-slim）
  - `apt-no-install-recommends-same-layer-cleanup`（`--no-install-recommends` + 同层清 apt lists/cache）
  - `prune-chromium-gpu-vulkan-mesa-llvm-libs`（删 `/usr/lib/chromium` 的 Vulkan/校验层、
    `libvk_swiftshader`、`/usr/lib/x86_64-linux-gnu/dri`、`libLLVM-15.so.1`、`libz3.so.4`）
  - `drop-docs-man-locale-icons-x11-zoneinfo`（删 doc/man/locale/icons/mime/X11/zoneinfo/gconv）
  - `drop-apt-lists-cache-and-pycache`
- 注意：`/usr/lib/chromium/locales` **必须保留**（实测删掉它后 Chromium 直接 `Trace/breakpoint
  trap`，headless 也起不来）；这是踩过的坑，别再删。

## 启动

镜像内服务监听容器 8080/tcp（HTTP harness + 容器内无头 Chromium）。

```bash
docker run -itdP --name ux4g-repro "$IMG"
docker port ux4g-repro 8080          # 例：8080/tcp -> 0.0.0.0:32982
```

- `-P` 每次重建容器都会重新分配宿主端口，**必须用 `docker port` 现查**，别写死端口。
- 访问宿主机端口时加 `--noproxy '*'`（避免全局代理劫持本地流量）。
- 容器需要能执行 Chromium（镜像自带 `/usr/bin/chromium` 156，启动时带 `--no-sandbox`）；
  不申请 `--privileged`/`--cap-add`/`--device`，不需要挂载宿主目录。

## 一键验证

```bash
PORT=$(docker port ux4g-repro 8080 | head -1 | sed 's/.*://')

# 1) 健康检查：应返回 {"ok": true, ..., "has_chrome": true}
curl --noproxy '*' "http://127.0.0.1:$PORT/health"

# 2) 直接看演示页（被转义写入 <option> 的 label）
curl --noproxy '*' "http://127.0.0.1:$PORT/app/select?lib=3.0.2&variant=single&label=Standard+post"

# 3) 完整 PoC（对照/触发/修复版对照 + 外带 beacon，打印逐项 PASS/FAIL）
python3 poc/cve-2026-158620.py --target "http://127.0.0.1:$PORT"

# 4) 带抓包与 nonce 绑定的正式验证（写/更新 MANIFEST；--force 覆盖已有 pcap）
repro-verify.sh poc/cve-2026-158620.py --target "http://127.0.0.1:$PORT" \
    --cve CVE-2026-158620 --capture-port "$PORT" --project . --update-manifest
```

PoC 只看 HTTP 响应（页面 DOM、beacon 记录）来判断，末行输出
`REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`；HTTP 200 本身不算通过。

路由速查：

| 路由 | 作用 |
|---|---|
| `GET /health` | 健康检查（含 `libs` 与 chrome 是否存在） |
| `GET /app/select?lib=<3.0.2\|3.0.3\|3.4.0>&variant=<single\|multi>&label=<text>` | 演示页：label 被服务端 HTML 转义后写入 `<option>`，并种下受害者 cookie `ux4g_session=VICTIM-SESSION-158620` |
| `GET /visit?lib=..&variant=..&label=..&nonce=..&step=..` | 用容器内真实无头 Chromium 载入该页并返回加载后 DOM + beacon |
| `GET /cb?n=<nonce>&s=<step>&d=<data>` | 注入脚本的外带收集端点 |
| `GET /result?n=<nonce>` | 查询该 nonce 的 beacon/visit 记录 |

## 默认凭据

- **没有登录/口令**（这是一个纯前端组件的复现页）。
- 演示页会设置 cookie `ux4g_session=VICTIM-SESSION-158620`，作为「被 XSS 偷走的会话」标记；
  可用环境变量 `VICTIM_TOKEN` 覆盖（`docker run -e VICTIM_TOKEN=...`）。
- harness 监听端口可用 `PORT` 环境变量改（默认 8080）；Chromium 路径可用 `CHROME_BIN` 覆盖。

## 已知现象（不是坏）

- `/visit` 的响应 `stderr_tail` 里常见 `GLDisplayEGL::Initialize failed` /
  `Exiting GPU process due to errors during initialization` —— headless 下 `--disable-gpu` 的
  正常噪声，DOM 抓取不受影响。
- 每次 `/visit` 都会新起一个无头 Chromium（约 0.7–1.5 秒）；容器内 `--dump-dom
  --virtual-time-budget=5000`，整体 PoC 约 3–6 秒。
- 3.0.2 / 3.0.3 的 `/visit` 返回 DOM 约 300KB：这两个版本的运行时把 vendor JS 作为**内联
  `<script>`** 注入 `<head>`，所以 dump 出来的 DOM 里带着整段脚本源码（正常）；
  3.4.0 改为模块方式，DOM 只有 ~2.5KB。
- `/app/select` 的 `label` 在页面源码里总是转义形态（`&lt;img ...`）——这是**故意**的：
  它证明「服务端把 label 正常转义写进 `<option>`」并不足以防护，漏洞发生在运行时把
  `option.text` 再拼进 `innerHTML` 的那一步。
- 镜像内 `ux4g.css`（3.0.2/3.0.3）只删掉了指向外部 Google Fonts 的 `@import`（避免页面发外网
  请求）；`design-system.js` 三个版本都是 npm 包原样文件（sha256 见
  `REPORT-CVE-2026-158620.md` §3）。

## 安全声明

- 本环境**无任何认证**，且 `/visit` 会让容器内的 Chromium 去加载带攻击者 label 的页面，
  属于可被滥用的演示接口。**严禁把它暴露到公网或任何不可信网络**，只在本机/隔离实验网里用。
- 用完请 `docker rm -f ux4g-repro`。

## 这个环境不展示什么（边界）

- 只在**无 CSP** 页面复现。3.0.2 的运行时靠注入内联 `<script>` 工作，在
  `script-src 'self'` 之类严格 CSP 下套件根本初始化不了（3.3.3 起才改成模块加载）。
- 只实测了 npm 包构建（`ux4g-web-components` 3.0.2 / 3.0.3 / 3.4.0）；官方 CDN
  `cdn.ux4g.gov.in` 在本机解析不到，未直接测 CDN 上的 `UX4G@3.3.x/ux4g.js`。
- 公告写「All versions prior to 3.4.0」；实测 npm 3.0.3 起 Select 这条 sink 已改
  `textContent`，所以按「3.0.2 可打 / 3.0.3 与 3.4.0 不可打」如实交付，详见报告 §7。
- 未测多选分支里 `value="${opt.value}"` 的属性注入路径、也未测公告同批其它组件
  （context alert / popover / combobox 等，属其它 CVE）。
- 浏览器只用了 Debian bookworm 的 Chromium 156 无头模式，未在 Firefox/Safari/桌面环境复测。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158620 | PASS | 118 | evidence/CVE-2026-158620.pcap | poc/cve-2026-158620.py | REPORT-CVE-2026-158620.md | UX4G Select 3.0.2 DOM XSS confirmed: option label <img src=x onerror=...> rendered as a live element in .ux4g-select-option-label (single) and .ux4g-select-checkbox-label (multi), body[data-xss=1] set and the injected script exfiltrated document.cookie (ux4g_session=VICTIM-SESSION-158620) to /cb with nonce RV-3d916e471050f162de9cf902; controls: benign label on 3.0.2 and same payload on 3.0.3/3.4.0 stay text-only, no execution, no beacon |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
