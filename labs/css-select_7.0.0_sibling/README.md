# css-select 7.0.0 —— 复现镜像 + CVE-2026-160132 复现交付（含扩展候选 CVE-2026-156578）

本目录是交付根目录。包含一个基于 `css-select` **7.0.0**（npm 已发布包，漏洞版）与同版本 +
本地对照补丁的复现镜像（`role=repro`），以及两条漏洞复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-160132`（CVSS 3.1 **7.5 HIGH** / CVSS 4.0 8.7 HIGH，CWE-407 Inefficient Algorithmic
  Complexity）：`css-select` 7.0.0 的通用兄弟组合器（`~`）匹配函数 `sibling()`（`src/general.ts` 的
  `SelectorType.Sibling`）对每个前驱兄弟重复调用内层匹配器、不缓存结果。应用把不受信任的平坦 HTML
  交给 `selectAll`/`selectOne` 且选择器是链式 `~`（最左侧标签不存在时最坏，如 `article ~ div ~ div`）
  会触发三次方级匹配，同步占满 CPU。7.0.0 上 1600 个平坦 `div`（17600 字节）实测 `selectAll` 需
  **3736–10940 ms**（随容器负载波动），上游 PR #1995 本地移植对照仅 **19.6–36 ms**（约 190 倍），
  首位加 `<article>` 的对照仅 0.2 ms；400/800/1600 缩放 58.6/484.3/3736.1 ms（指数 3.00）。
- 扩展候选 `CVE-2026-156578`（NVD/CVE.org 关键词扩展选中，`discovered_from: CVE-2026-160132`；
  CVSS 3.1 7.5 / CVSS 4.0 8.7，CWE-407）：`css-select` 6.0.0–7.0.0 的后代组合器走**未缓存祖先遍历**
  （`src/general.ts` 的 `SelectorType.Descendant`，缓存只在 `hasExpensiveSubselector` 为真时启用）。
  7.0.0 上 1536 层嵌套 `div`（16896 字节）+ `article div div` 实测 `selectAll` 需 **8458 ms**
  （`matches=0`），深度 512→1536 缩放 27.4 倍（指数 3.01）；扁平 HTML、外包 `<article>`、`div div`
  对照均 < 25 ms。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-160132.md` / `REPORT-CVE-2026-156578.md` —— 漏洞复现报告（含 pcap 逐请求摘要、对照与边界）
- `poc/cve-2026-160132.py` / `poc/cve-2026-156578.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-160132.pcap`、`evidence/CVE-2026-156578.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-160132-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档（关键词 `css-select`，
  通道 `api+cveorg`；命中 12、候选 11、已选 1；选中 `CVE-2026-156578` 已复现，其余 10 条跳过）
- 镜像 tar 在交付目录之外的外部目录（默认 sibling `<项目>_artifacts`，本项目放在交付人指定的
  `/home/wsl/chat/docker_tar/`）；交付目录内不含任何 tar，校验和以 `MANIFEST.json` 的
  `tar_sha256` / `tar_bytes` 为准。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160132 | PASS | 170 | evidence/CVE-2026-160132.pcap | poc/cve-2026-160132.py | REPORT-CVE-2026-160132.md | css-select 7.0.0 selectAll('article ~ div ~ div') on 1600 flat <div> (17600 B, matches=0) took 3736.1 ms vs PR#1995 fixed control 19.58 ms (190.9x) and article-present control fast; /healthz during trigger delayed 3585 ms vs 1.7 ms idle (event loop blocked); selectOne 800 445.3 ms vs 4.80 ms (92.7x); scaling 400/800/1600 = 58.6/484.3/3736.1 ms (exponent 3.00); nonce echoed |
| CVE-2026-156578 | PASS | 114 | evidence/CVE-2026-156578.pcap | poc/cve-2026-156578.py | REPORT-CVE-2026-156578.md | css-select 7.0.0 selectAll('article div div') on 1536-deep nested <div> (16896 B, matches=0) took 8458.0 ms vs flat-HTML control fast, <article>-wrapped control fast (matches 1535), 'div div' control fast; /healthz during trigger delayed 8680 ms vs 3.3 ms idle (event loop blocked); scaling depth 512->1536: 309.1->8458.0 ms (27.4x, exponent 3.01); selectOne depth 512 314.2 ms; nonce echoed |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（tar 在交付目录之外；校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"
sha256sum <外部目录>/*.tar    # 应等于上面的 tar_sha256，大小等于 tar_bytes

# 2) 导入
docker load -i <外部目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':7.0.0-sibling-day046$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：镜像 tag 为 `css-select:7.0.0-sibling-day046`（未带本机私有命名空间前缀）；导入后按上面的
`grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像：builder `node:22-bookworm-slim`（经本机镜像加速器拉取）→ runtime `debian:bookworm-slim`
  + 仅复制 `node` 二进制与 `libstdc++6`（多阶段瘦身，见下）。Node.js v22.24.0。
- 镜像内两份独立 `npm ci --omit=dev` 安装（同一份 `package-lock.json`）：`css-select@7.0.0`、
  `htmlparser2@12.0.0` 及传递依赖。
- `/opt/vuln` = npm 原样 `css-select@7.0.0`（漏洞版，label `css-select-7.0.0-vulnerable`）。
- `/opt/fixed` = 同一安装 + **上游 PR #1995 的本地移植补丁**（label `css-select-7.0.0-fixed-pr1995`）：
  在 `dist/general.js` 的 `SelectorType.Sibling` 分支加入 `WeakMap` 兄弟结果缓存（仅当
  `hasExpensiveSubselector || hasTraversal`、非上下文依赖、`cacheResults !== false` 时启用），
  并在 `dist/compile.js`、`dist/helpers/selectors.js` 增加 `hasTraversal` / `canReadContext` 逻辑，
  与 PR #1995 head 的行为一致。该补丁**只修复兄弟组合器（CVE-2026-160132）**，不改变 descendant 匹配；
  差分测试 44 组（含 `cacheResults:false` 与 `selectOne`）匹配结果与漏洞版完全一致。
  关键文件 sha256：
  - 漏洞版 `dist/general.js` = `a847e6a69f74bcba5f2882f1eae7a66a0881f37088acf2da5bc7d92c73dbfb86`
  - 修复对照 `dist/general.js` = `85c2b3d43487b2e320709d659bedfc1f6fe95b44e3d742d4ac4f1d5c55e381c3`
  - 漏洞版 `compile.js` = `27da1ece47985019611526f6429b92ef0553c113991c847452991e2cf2bef392`，
    `helpers/selectors.js` = `f7d3e5bab010892f7e243e3176d20c1ab9491cb99cfb5e2484319723c83bf076`
  - 两者 `/healthz` 均报 `css_version=7.0.0`。
- 构建材料（`Dockerfile`、`Dockerfile.before`、`app.mjs`、`patch-fixed.mjs`、`package.json`、
  `package-lock.json`、`start.sh`）归档在兄弟目录 `css-select_7.0.0_sibling_build/docker/`，不随交付保留。
- `/app/start.sh`（实际为 `/opt/vuln/start.sh`）拉起两个独立的 `node app.mjs` 进程：
  - 容器 `8000` → `css-select 7.0.0`（漏洞版）
  - 容器 `8001` → `css-select 7.0.0` + PR #1995 本地移植（兄弟组合器修复对照；对 descendant 无修复）
- 端点（无需认证）：
  - `GET /healthz` —— `{ok, label, css_version, node, max_body_bytes, max_elements, selector_max_chars, nonce}`
  - `POST /select` —— JSON body `{"html": "...", "selector": "...", "mode": "selectAll"|"selectOne"}`
    → `{ok, label, css_version, selector, mode, matches, bytes, elements, parse_ms, select_ms, nonce}`
  - 请求头 `X-Repro-Nonce` 会回显到响应体 `nonce` 字段、响应头与容器日志。

## 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- `before_bytes`: **232571375**（单阶段 `node:22-bookworm-slim` + npm cache 的基线镜像 `Dockerfile.before` 实测）
- `after_bytes`: **203643792**（最终镜像实测，-28.9 MB / 约 -12.4%）
- `methods`: `multi-stage-build`, `debian-bookworm-slim-runtime-base`, `node-runtime-binary-only-copy`,
  `drop-npm-cli-and-npm-cache`, `apt-no-install-recommends`, `same-layer-cleanup`
- `verified_digest`: `sha256:2fffe61eedf205ea968825f25cc7fc2481522249a06801a102dbc3250a1b2122`（= 最终镜像 digest；`slim-audit.sh` 写入）

## 启动与访问

```bash
# 建议只绑 127.0.0.1；如需 -P 由 Docker 随机分配宿主端口，用 docker port 现查（每次启动端口不同）
docker run -d --name css-select-sibling-day046-target \
    -p 127.0.0.1:18260:8000 -p 127.0.0.1:18261:8001 IMG
curl --noproxy '*' -sS http://127.0.0.1:18260/healthz   # vulnerable
curl --noproxy '*' -sS http://127.0.0.1:18261/healthz   # fixed-pr1995（仅兄弟组合器对照）
```

若用 `docker run -P`，用 `docker port <容器名>` 现查宿主端口（每次启动端口不同）。

一键验证（种子约 10-15 秒；扩展候选约 20-30 秒；在漏洞版上会同步阻塞数秒）：

```bash
python3 poc/cve-2026-160132.py --target http://127.0.0.1:18260
python3 poc/cve-2026-156578.py --target http://127.0.0.1:18260
# 各自末行应为：REPRO_VERDICT: PASS ...
```

官方判定（抓包 + nonce 校验 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160132.py \
    --target http://127.0.0.1:18260 --cve CVE-2026-160132 \
    --capture-filter "tcp port 18260 or tcp port 18261" --iface lo --timeout 120 --update-manifest
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156578.py \
    --target http://127.0.0.1:18260 --cve CVE-2026-156578 \
    --capture-filter "tcp port 18260" --iface lo --timeout 180 --update-manifest
```

## 默认凭据

无（服务无认证，任何能访问端口的人都能提交 `html`/`selector`）。

## 已知现象（不是镜像坏了）

- **漏洞版上的慢查询正是 CVE 现象**：1600 个平坦 `div` + `article ~ div ~ div` 会同步阻塞约
  4–11 秒（随 CPU 负载波动）；1536 层嵌套 `div` + `article div div` 约 4–11 秒。两者都返回 HTTP 200
  与 `matches=0`；请以 `select_ms` 字段为准，不要看 HTTP 状态码。
- **不是所有选择器都慢**：`article ~ div`（单个 `~`）、`article + div + div`（相邻 `+`）、
  首位带 `<article>` 的 `article ~ div ~ div`、以及嵌套文档上的 `div div` 都很快（见两份报告 §6）。
- **防失控护栏**：演示服务限制请求体 ≤ 32768 字节、元素数 ≤ 2500、选择器 ≤ 256 字符，越界返回
  HTTP 413。这是为了让单次实验可测量，**不是漏洞修复**。
- **8001 不是两个 CVE 的通用修复版**：它只带 PR #1995 的兄弟组合器缓存补丁；对
  `CVE-2026-156578`（descendant）没有修复，所以扩展候选的对照都在 8000 上完成。
- 服务没有超时中断能力：`selectAll` 是同步 CPU 计算，占用事件循环期间无法取消。
- 抓包：本机 dumpcap 的 pcapng 输出有约 1 秒写缓冲，两个 PoC 默认在结束前 linger 2.0 秒（`--linger`），
  保证末尾响应写入 pcap 后 `repro-verify.sh` 才停止抓包。

## 安全声明

本镜像仅用于本地漏洞复现实验：无认证、可被任意输入触发长 CPU 计算（DoS）。**严禁暴露到公网或
不可信网络**；请只绑定 `127.0.0.1`，实验结束后 `docker rm -f css-select-sibling-day046-target`。

## 边界（这个环境不展示什么）

- **没有官方修复版本**：截至 2026-12-27，npm 最新仍是 7.0.0；种子 CVE 的上游 PR #1995 为 open、
  未合并（`package.json` 仍 7.0.0）；扩展候选 CVE-2026-156578 的上游 issue #1990 仍 open、无修复 PR。
  `8001` 的 "fixed" 是 PR #1995 的本地移植对照，不是任何已发布修复版本。
- 只验证了 `css-select 7.0.0`；未安装 5.x/6.0.0 复核受影响范围（种子记录 "through 7.0.0"，
  扩展记录 6.0.0–7.0.0）。
- 未在 cheerio / jsdom 等上层框架或真实应用中测试；只测了单请求 CPU 时间、缩放与一次事件循环
  `/healthz` 延迟，未测并发。
- 扩展检索：`nvd-search.sh` 关键词 `css-select`（来源 CPE），通道 `api+cveorg`（NVD 网页搜索未解析
  出 CVE 链接，降级 NVD API + CVE.org；`warnings` 已记录来源回退），命中 12、候选 11、已选 1
  （`CVE-2026-156578`，已复现为 PASS）；其余 10 条按 `other-product` 7 / `av-not-network` 1 /
  `no-cvss` 2 跳过；候选不再递归。详见 `docs/CVE-2026-160132-nvd-candidates.md`。
