# css-select 7.0.0 —— 复现镜像 + CVE-2026-156578 复现交付

本目录是交付根目录。包含一个基于 `css-select` **7.0.0**（npm 已发布包，漏洞版）与
同版本 + 本地对照补丁（恢复 descendant 结果缓存，修复对照）的复现镜像（`role=repro`）与一条
漏洞复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156578`（CVSS 3.1 **7.5 HIGH** / CVSS 4.0 8.7 HIGH，CWE-407 Inefficient Algorithmic
  Complexity）：`css-select` 6.0.0–7.0.0 的 descendant 组合器在纯标签选择器下走**未缓存祖先遍历**
  （`src/general.ts` 的 `SelectorType.Descendant`，缓存只在 `hasExpensiveSubselector` 为真时启用）。
  应用把不受信任的深度嵌套 HTML 交给 `selectAll`/`selectOne` 且选择器是纯标签 descendant 链
  （最左侧标签不存在时最坏，如 `article div div`）会触发近似 O(n³) 的 `getElementParent` 回溯，
  同步占满 CPU。7.0.0 上 1536 层嵌套（16938 字节）实测 `selectAll` 需 **4880.76 ms**，本地补丁
  修复对照仅 **2.039 ms**（2393.7×），同尺寸扁平 HTML 对照 0.579 ms。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156578.md` —— 漏洞复现报告（含 pcap 逐请求摘要、对照与边界）
- `poc/cve-2026-156578.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-156578.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156578-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档（关键词 `css-select`，
  通道 `api+cveorg`；命中 11、候选 10，全部跳过，`selected=0`，未复现额外 CVE）
- `css-select_7.0.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156578 | PASS | 104 | evidence/CVE-2026-156578.pcap | poc/cve-2026-156578.py | REPORT-CVE-2026-156578.md | css-select 7.0.0 selectAll('article div div') over 1536-deep nested <div> HTML (16938 bytes, matches=0) took 4881 ms vs patched-cache control 2.04 ms (2394x) and flat-HTML control 0.58 ms; selectOne depth=512 194 ms vs 0.31 ms; depth x3 (512->1536) time x27.1; both /healthz OK (css_version=7.0.0), nonce echoed |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"
sha256sum *.tar    # 应等于上面的 tar_sha256，大小等于 tar_bytes

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'css-select:7.0.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `css-select:7.0.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像 `node:22-slim`（经本机镜像加速器拉取）；镜像内两份独立 `npm ci --omit=dev` 安装
  （均锁定同一份 `package-lock.json`）：`css-select@7.0.0`、`htmlparser2@12.0.0` 及传递依赖。
- `/opt/vuln` = npm 原样 `css-select@7.0.0`（漏洞版，label `css-select-7.0.0-vulnerable`）。
- `/opt/fixed` = 同一安装 + **本地对照补丁**（修复对照，label `css-select-7.0.0-fixed-patched`）：
  在 `node_modules/css-select/dist/general.js` 的 `SelectorType.Descendant` 分支去掉
  `!hasExpensiveSubselector ||` 门控，使 descendant 结果缓存始终生效（对应 PR #94 的缓存 / PR #1033
  收窄前的行为；这是研究者写文建议的修复方向）。两个 `general.js` 的 sha256：
  漏洞版 `a847e6a69f74bcba5f2882f1eae7a66a0881f37088acf2da5bc7d92c73dbfb86`，
  修复对照 `e1d953922ea50f1fafb8678ce993f92d300e584dd157ef354e013dcedffe029d`。
  两者 `/healthz` 均报 `css_version=7.0.0`，唯一差异是缓存门控。
- 构建材料（`Dockerfile`、`app.mjs`、`patch-fixed.mjs`、`package.json`、`package-lock.json`、
  `start.sh`）归档在兄弟目录 `_build/docker/`，不随交付保留。
- `/app/start.sh` 拉起两个相同 `app.mjs`（`/opt/vuln/app.mjs` 与 `/opt/fixed/app.mjs`）：
  - 容器 `8000` → `css-select 7.0.0`（漏洞版）
  - 容器 `8001` → `css-select 7.0.0` + 本地补丁（修复对照）
- 端点（无需认证）：
  - `GET /healthz` —— `{ok, label, css_version, node, max_body_bytes, max_depth, nonce}`
  - `POST /select` —— JSON body `{"html": "...", "selector": "...", "mode": "selectAll"|"selectOne"}`
    → `{ok, label, css_version, selector, mode, matches, bytes, depth, parse_ms, select_ms, nonce}`
  - 请求头 `X-Repro-Nonce` 会回显到响应体 `nonce` 字段、响应头与容器日志。

## 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'css-select:7.0.0$' | head -1)
# 建议只绑 127.0.0.1；如需 -P 由 Docker 随机分配宿主端口，用 docker port 现查（每次启动端口不同）
docker run -d --name css-select156578-target \
    -p 127.0.0.1:18200:8000 -p 127.0.0.1:18201:8001 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18200/healthz   # vulnerable
curl --noproxy '*' -sS http://127.0.0.1:18201/healthz   # fixed-patched
```

若用 `docker run -P`，用 `docker port <容器名>` 现查宿主端口（每次启动端口不同）。

一键验证（约 8 秒；1536 层嵌套在漏洞版上会同步阻塞约 5 秒）：

```bash
python3 poc/cve-2026-156578.py --target http://127.0.0.1:18200 --fixed http://127.0.0.1:18201
# 末行应为：REPRO_VERDICT: PASS ...（含 select_ms 对照数值）
```

官方判定（抓包 + nonce 校验 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156578.py \
    --target http://127.0.0.1:18200 --cve CVE-2026-156578 \
    --capture-filter "tcp port 18200 or tcp port 18201" --iface lo --update-manifest
```

## 默认凭据

无（服务无认证，任何能访问端口的人都能提交 `html`/`selector`）。

## 已知现象（不是镜像坏了）

- **漏洞版上的深嵌套查询很慢**：1536 层嵌套 `div` + `article div div` 时 `/select` 同步阻塞约 5 秒
  才返回（`matches=0`，HTTP 200）；说明 `select_ms` 字段而不是 HTTP 状态码。这**正是** CVE 现象。
- **防失控护栏**：演示服务限制请求体 ≤ 32768 字节、估算嵌套深度 ≤ 1800、选择器 ≤ 256 字符，越界
  返回 HTTP 413 `body_too_large` / `nesting_depth_exceeds_limit`。这是为了让单次实验可测量
  （最坏约 8–12 秒），**不是**漏洞修复；7.0.0 库本身仍会同步阻塞事件循环。
- **`div div` 不慢**：公告描述举例 `div div`，但实测在嵌套 `div` 文档上它会立即匹配最近祖先
  （`matches=1535`、`select_ms≈0.6 ms`）。真正的慢路径需要最左侧标签不存在，例如 `article div div`
  （见报告 §7）。
- 服务没有超时中断能力：`selectAll` 是同步 CPU 计算，占用事件循环期间无法取消。

## 安全声明

本镜像仅用于本地漏洞复现实验：无认证、可被任意输入触发长 CPU 计算（DoS）。**严禁暴露到公网或
不可信网络**；请只绑定 `127.0.0.1`，实验结束后 `docker rm -f css-select156578-target`。

## 边界（这个环境不展示什么）

- **没有官方修复版本**：截至 2026-12-22，npm 最新仍是 7.0.0，上游 issue #1990 仍 open、无修复
  PR/commit。`8001` 的"fixed"是本地对照补丁，不是某个已发布版本。
- 只验证了 `css-select 7.0.0`；未安装 5.x/6.0.0 复核受影响范围（研究者写文提到 5.2.0 同样慢、
  5.2.2 不复现）。
- 未在 cheerio / jsdom 等上层框架或真实应用中测试；只测了单请求 CPU 时间与相邻请求间隔，未测并发。
- 扩展检索：NVD 网页搜索分支不可用（未解析出 CVE 链接），降级为 NVD API + CVE.org；命中 11 条候选
  全部被筛掉（`other-product` 7、`av-not-network` 1、`no-cvss` 2），`selected=0`，未复现其他 CVE。
