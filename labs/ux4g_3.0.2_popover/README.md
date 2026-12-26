# ux4g 3.0.2 —— CVE-2026-158622 漏洞复现环境（UX4G Design System Popover 组件 DOM XSS）

本目录是 **一个** 漏洞的复现交付：`ux4g-web-components`（UX4G Design System）Popover
组件把属性/被引用元素里的内容当 HTML 插入气泡（`div.innerHTML`）造成的 DOM XSS。
结论与证据见 `REPORT-CVE-2026-158622.md`、`poc/cve-2026-158622.py`、
`evidence/CVE-2026-158622.pcap`，机器可读契约见 `MANIFEST.json`。

## 交付物与导入

镜像 tar 不在本目录内（交付方另行提供，放在交付目录之外的外部目录），
本批外部 tar 文件名为 `ux4g_3.0.2_popover.tar`；校验和以 `MANIFEST.json` 的
`image.tar_sha256` / `image.tar_bytes` 为准：

- `tar_sha256`：`5366c1ed5c8d7497532866fc6b39648278d67335bc4016cec7ff425fbedc711d`
- `tar_bytes`：585049088

```bash
docker load -i *.tar                       # 在该 tar 所在目录执行
sha256sum *.tar                            # 应等于上面 MANIFEST 的 tar_sha256
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3\.0\.2_popover$' | head -1)
echo "$IMG"                                # 镜像 tag 形如 <命名空间>/ux4g:3.0.2_popover
docker image inspect "$IMG" --format '{{.Id}}'   # 应等于 MANIFEST 的 image.digest
```

- 镜像 digest：`sha256:08ecc7ff3159f4444b993e202ccb522fe83b335a5a10026586e68947dda9330c`
- 镜像大小：579,304,600 字节（约 553 MiB）

## 镜像瘦身审计（slimming）

- `profile`：`repro-rebuild`
- `before_bytes`：1,005,718,847（同一内容的朴素构建：`apt-get install chromium python3`
  带 recommends、无清理、无裁剪）
- `after_bytes`：579,304,600（约 -42.4%）
- 手段（methods）：
  - `slim-base-debian-bookworm-slim`（底座用 debian:bookworm-slim）
  - `apt-no-install-recommends-same-layer-cleanup`（`--no-install-recommends` + 同层清 apt lists/cache）
  - `prune-chromium-gpu-vulkan-mesa-llvm-libs`（删 `/usr/lib/chromium` 的 Vulkan/校验层、
    `libvk_swiftshader`、`/usr/lib/x86_64-linux-gnu/dri`、`libLLVM-15.so.1`、`libz3.so.4`）
  - `drop-docs-man-locale-icons-x11-zoneinfo`（删 doc/man/locale/icons/mime/X11/zoneinfo/gconv）
  - `drop-apt-lists-cache-and-pycache`
- 注意：`/usr/lib/chromium/locales` **必须保留**（删掉它后 Chromium 直接
  `Trace/breakpoint trap`，headless 也起不来）。

## 启动

镜像内服务监听容器 8080/tcp（HTTP harness + 容器内无头 Chromium）。

```bash
docker run -itdP --name ux4g-popover-158622 "$IMG"
docker port ux4g-popover-158622 8080          # 例：8080/tcp -> 0.0.0.0:32985
```

- `-P` 每次重建容器都会重新分配宿主端口，**必须用 `docker port` 现查**，别写死端口。
- 访问宿主机端口时加 `--noproxy '*'`（避免全局代理劫持本地流量）。
- 容器需要能执行 Chromium（镜像自带 `/usr/bin/chromium` 156，启动时带 `--no-sandbox`）；
  不申请 `--privileged`/`--cap-add`/`--device`，不需要挂载宿主目录。

## 一键验证

```bash
PORT=$(docker port ux4g-popover-158622 8080 | head -1 | sed 's/.*://')

# 1) 健康检查：应返回 {"ok": true, ..., "has_chrome": true}
curl --noproxy '*' "http://127.0.0.1:$PORT/health"

# 2) 直接看演示页（攻击者文本按属性转义，模板引擎的做法）
curl --noproxy '*' "http://127.0.0.1:$PORT/app/popover?lib=3.0.2&variant=benign&title=Help"

# 3) 完整 PoC（对照/三种触发/修复版对照 + 外带 beacon，打印逐项 PASS/FAIL）
python3 poc/cve-2026-158622.py --target "http://127.0.0.1:$PORT"

# 4) 带抓包与 nonce 绑定的正式验证（写/更新 MANIFEST；--force 覆盖已有 pcap）
repro-verify.sh poc/cve-2026-158622.py --target "http://127.0.0.1:$PORT" \
    --cve CVE-2026-158622 --capture-port "$PORT" --project . --update-manifest --force
```

PoC 只看 HTTP 响应（页面 DOM、beacon 记录）来判断，末行输出
`REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`；HTTP 200 本身不算通过。

路由速查：

| 路由 | 作用 |
|---|---|
| `GET /health` | 健康检查（含 `libs` / `variants` 与 chrome 是否存在） |
| `GET /app/popover?lib=<3.0.2\|3.0.3\|3.4.0>&variant=<benign\|attr\|html\|contentid>&payload=<text>&title=<text>` | 演示页：`attr`=payload 转义进 `data-ux-action-html`；`html`=转义进 `data-ux-content` 且设 `data-ux-html="true"`；`contentid`=payload 放进 `<template id="feedback-content">` 并由 `data-ux-content-id` 引用；`benign`=正常数据。种下受害者 cookie `ux4g_session=VICTIM-SESSION-158622` |
| `GET /visit?lib=..&variant=..&payload=..&nonce=..&step=..` | 用容器内真实无头 Chromium 载入该页（页面自带一次模拟点击打开气泡）并返回加载后 DOM + beacon |
| `GET /cb?n=<nonce>&s=<step>&d=<data>` | 注入脚本的外带收集端点 |
| `GET /result?n=<nonce>` | 查询该 nonce 的 beacon/visit 记录 |

## 默认凭据

- **没有登录/口令**（这是一个纯前端组件的复现页）。
- 演示页会设置 cookie `ux4g_session=VICTIM-SESSION-158622`，作为「被 XSS 偷走的会话」标记；
  可用环境变量 `VICTIM_TOKEN` 覆盖（`docker run -e VICTIM_TOKEN=...`）。
- harness 监听端口可用 `PORT` 环境变量改（默认 8080）；Chromium 路径可用 `CHROME_BIN` 覆盖。

## 已知现象（不是坏）

- `/visit` 的响应 `stderr_tail` 里常见 `GLDisplayEGL::Initialize failed` /
  `ANGLE Display::initialize error` / `Failed to call method: org.freedesktop.DBus…` ——
  headless 下 `--disable-gpu` 的正常噪声，DOM 抓取不受影响。
- 每次 `/visit` 都会新起一个无头 Chromium（约 1–2 秒）；容器内 `--dump-dom
  --virtual-time-budget=5000`，一次完整 PoC（12 项、含 9 次 `/visit`）约 20 秒。
- 3.0.2 / 3.0.3 的 `/visit` 返回 DOM 约 300KB：这两个版本的运行时把 vendor JS 作为**内联
  `<script>`** 注入页面，所以 dump 出来的 DOM 里带着整段脚本源码（正常）；
  3.4.0 改为模块方式，DOM 只有 ~2.5KB。PoC 的 DOM 断言只解析真正的
  `<div class="ux4g-popover">` 元素（解析器会跳过 `<script>` 块内容），不会被脚本里的
  模板字符串误判。
- `/app/popover` 的 `payload` 在页面源码里总是转义形态（`&lt;img ...`）——这是**故意**的：
  它证明「服务端把输入正常转义写进属性」并不足以防护，漏洞发生在运行时把属性值
  （浏览器已解码）再拼进 `innerHTML` 的那一步。
- 注入脚本的外带 `/cb` 请求在容器内网络命名空间发出（Chromium 直连容器 8080），
  不会出现在宿主侧 `tcp port <宿主端口>` 的抓包里；外带记录随 `/visit` 的 JSON 响应
  体出现在抓包内。
- 镜像内 `ux4g.css`（3.0.2/3.0.3）只删掉了指向外部 Google Fonts 的 `@import`（避免页面
  发外网请求）；`design-system.js` 三个版本都是 npm 包原样文件（sha256 见报告 §3）。

## 安全声明

- 本环境**无任何认证**，且 `/visit` 会让容器内的 Chromium 去加载带攻击者 payload 的页面，
  属于可被滥用的演示接口。**严禁把它暴露到公网或任何不可信网络**，只在本机/隔离实验网里用。
- 用完请 `docker rm -f ux4g-popover-158622`。

## 这个环境不展示什么（边界）

- 只在**无 CSP** 页面复现。3.0.2 的运行时靠注入内联 `<script>` 工作，在
  `script-src 'self'` 之类严格 CSP 下套件根本初始化不了（3.3.4 起才改成模块加载）。
- 只实测了 npm 包构建（`ux4g-web-components` 3.0.2 / 3.0.3 / 3.4.0）；官方 CDN
  `cdn.ux4g.gov.in` 在本机解析不到，未直接测 CDN 上的 `UX4G@3.3.x/ux4g.js`。
- 公告写「All versions prior to 3.4.0」；实测 npm 3.0.3 只把 `data-ux-action-html`
  改成转义，`data-ux-content-id` 与 `data-ux-html=true` 仍可打，3.4.0 才全部修复
  （带净化器）。详见报告 §7。
- `data-ux-content-id` 路径（触发器 C）的前提是应用把攻击者 HTML 放进被引用元素 /
  `<template>`；若应用把用户输入转义成**文本**写进模板，克隆出来是文本节点、不会执行。
- 未测 Tooltip 分支、未测 `data-ux-title`/`data-ux-subtitle`/`data-ux-icon`/`data-ux-label`
  全字段矩阵、未测公告同批其它组件（context alert / select / combobox 等，属其它 CVE）；
  浏览器只用了 Debian bookworm 的 Chromium 156 无头模式。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158622 | PASS | 190 | evidence/CVE-2026-158622.pcap | poc/cve-2026-158622.py | REPORT-CVE-2026-158622.md | UX4G Popover 3.0.2 DOM XSS confirmed: attacker text escaped into the trigger attributes / rich <template> is re-parsed as live HTML by the popover -- data-ux-action-html (attr), data-ux-content with data-ux-html=true (html) and data-ux-content-id (content-id) all rendered a live <img src=x onerror=...> inside .ux4g-popover, set body[data-xss=1] and exfiltrated document.cookie (ux4g_session=VICTIM-SESSION-158622) to /cb with nonce RV-d63b02fdaa342e679eef413b; controls: benign 3.0.2 popover and the same payloads on 3.4.0 stay inert (escaped text / onerror stripped), no execution, no beacon; 3.0.3 only escapes action-html, content-id still executes |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
