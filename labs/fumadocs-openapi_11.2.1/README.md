# fumadocs-openapi 11.2.1 —— 复现镜像 + CVE-2026-156854 / CVE-2026-156853 复现交付

本目录是交付根目录。包含一个基于 `fumadocs-openapi` **11.2.1**（npm 官方 tarball，漏洞版）与
`fumadocs-openapi` **11.2.2**（修复对照，同一镜像内另一套包安装）的复现镜像（`role=repro`）与两条
漏洞复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156854`（CVSS 3.1 **7.2 HIGH**，CWE-918）：`createProxy()` 在未配置 `allowedOrigins`
  时（公告所述默认 proxy 路由写法）对查询参数 `url` 直接服务端 `fetch()` 且不做任何 origin 校验，
  成为**开放正向代理**；未认证攻击者可用它读取内网地址（本复现中是仅绑容器 loopback 的
  「cloud-metadata」服务）的响应。11.2.2 修复为：`allowedOrigins` 缺省只允许同源、重定向目标逐跳校验、
  未配置时 `console.warn`。
- 扩展（NVD + CVE.org 关键词 `fumadocs-openapi`，候选 `CVE-2026-156853`，CVSS 3.1 **5.4 MEDIUM**，
  CWE-918）：即使配置了 `allowedOrigins`，11.2.1 也只校验初始 `url` 的 origin，随后 `fetch()` 默认跟随
  重定向；被允许 origin 上的 302 指向内网即可绕过白名单读出响应（同 harness 的 `/api/proxy-allowed`
  + `/redirect-to-internal` 复现）。11.2.2 的 `proxyFetch()` 以 `redirect: 'manual'` 逐跳校验重定向
  origin，拒绝并 400。与种子共用同一镜像/环境，同一个修复提交 `6c949cb5...`。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、2 条 CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156854.md` / `REPORT-CVE-2026-156853.md` —— 漏洞复现报告（种子 / 扩展）
- `poc/cve-2026-156854.py` / `poc/cve-2026-156853.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-156854.pcap` / `evidence/CVE-2026-156853.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156854-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档
- `fumadocs-openapi_11.2.1.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156854 | PASS | 101 | evidence/CVE-2026-156854.pcap | poc/cve-2026-156854.py | REPORT-CVE-2026-156854.md | fumadocs-openapi 11.2.1 无 allowedOrigins 的 createProxy() 为开放正向代理：未认证请求 /api/proxy?url=http://127.0.0.1:19100/internal/secret 返回 200 并回读内网机密 INTERNAL-METADATA-TOKEN-156854/FLAG-INTERNAL-156854（含 nonce）；已配置 allowedOrigins 的路由被 302 重定向到内网同样 200 读出机密；宿主直连 19100 失败、缺 url 与直接内网 origin 均 400；11.2.2 同一请求均 400 (origin/redirect origin is not allowed, 无机密)，其 allowedOrigins 路由到公网 origin 仍 200 |
| CVE-2026-156853 | PASS | 80 | evidence/CVE-2026-156853.pcap | poc/cve-2026-156853.py | REPORT-CVE-2026-156853.md | fumadocs-openapi 11.2.1 的 createProxy() allowlist 可被重定向绕过：配置 allowedOrigins=[http://127.0.0.1:19200] 的 /api/proxy-allowed 接收 url=http://127.0.0.1:19200/redirect-to-internal（302→127.0.0.1:19100）后返回 200 并回读内网机密 INTERNAL-METADATA-TOKEN-156854/FLAG-INTERNAL-156854（含 nonce）；同路由直接指向内网 origin 被 400 拒绝、宿主直连 19100 失败；11.2.2 同一重定向请求 400 redirect origin not allowed（无机密），allowlist 正常代理仍 200 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i fumadocs-openapi_11.2.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'fumadocs-openapi:11.2.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `fumadocs-openapi:11.2.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像 `node:22-bookworm-slim`（经本机镜像加速器拉取）；镜像内直接解包两份 npm 官方 tarball
  （未安装其它依赖，因为漏洞模块零依赖）：
  - `/opt/fo1121/package` —— `fumadocs-openapi@11.2.1`
  - `/opt/fo1122/package` —— `fumadocs-openapi@11.2.2`
- 构建材料归档在兄弟目录 `_build/docker/`（`Dockerfile`、`app.mjs`、`start.sh` 与两个 npm tarball）。
- `/app/start.sh` 拉起 4 个纯标准库 node 进程：
  - 容器 `8010` → `fumadocs-openapi 11.2.1` proxy harness（漏洞版，label `vulnerable`）
  - 容器 `8011` → `fumadocs-openapi 11.2.2` proxy harness（修复对照，label `fixed`）
  - 容器 `127.0.0.1:19100` → 「cloud-metadata」内网服务（**只绑容器 loopback，不发布端口**）
  - 容器 `127.0.0.1:19200` → 「extranet-api」被允许的公网上游（**只绑容器 loopback，不发布端口**）
- 每个 proxy 进程（`/app/app.mjs`，Next.js App Router route handler 的等价最小 harness，调用的是
  发布包原样的 `dist/server/proxy.js` 里的 `createProxy()`）暴露：
  - `GET /api/proxy?url=...` —— `createProxy()` **无参**（缺省配置，即公告的漏洞场景）
  - `GET /api/proxy-allowed?url=...` —— `createProxy({ allowedOrigins: ["http://127.0.0.1:19200"] })`
  - `GET /healthz` —— 返回实际安装的 `fumadocs_openapi` 版本与路由配置
- 内网服务 `GET /internal/secret` 返回 `INTERNAL-METADATA-TOKEN-156854` / `FLAG-INTERNAL-156854`
  并回显请求头 `X-Repro-Nonce`；公网上游 `GET /api/public` 返回正常 JSON，`GET /redirect-to-internal`
  返回 `302 Location: http://127.0.0.1:19100/internal/secret`。

## 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'fumadocs-openapi:11.2.1$' | head -1)
docker run -d --name fumadocs156854-target \
    -p 127.0.0.1:18210:8010 -p 127.0.0.1:18211:8011 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18210/healthz   # fumadocs_openapi=11.2.1
curl --noproxy '*' -sS http://127.0.0.1:18211/healthz   # fumadocs_openapi=11.2.2
```

宿主机映射端口若已被占用（同批次其他实验），把 `18210`/`18211` 换成空闲端口，并在 PoC 的
`--target`/`--fixed-target` 以及抓包 filter 里使用相同端口即可。

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156854.py \
    --target "http://127.0.0.1:18210" --cve CVE-2026-156854 \
    --capture-filter "tcp port 18210 or tcp port 18211" --iface lo \
    --force --update-manifest --project "$PWD"
```

手工最小复现（PoC 只依赖 Python 标准库）：

```bash
python3 poc/cve-2026-156854.py --target http://127.0.0.1:18210 --fixed-target http://127.0.0.1:18211
# 扩展候选 CVE-2026-156853（allowedOrigins 被 302 重定向绕过，同一环境/端口）
python3 poc/cve-2026-156853.py --target http://127.0.0.1:18210 --fixed-target http://127.0.0.1:18211
```

## 默认凭据

**无凭据体系** —— proxy 路由本身不认证调用者（这正是 SSRF 可未认证触发的原因）。镜像内没有真实用户
或口令。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **11.2.2 启动日志有一条 `console.warn`**：`createProxy() was called without allowedOrigins or
   filterRequest. Requests will be restricted to the proxy route's own origin...` —— 这是修复版在
   `/api/proxy` 无参调用时的预期行为，不是镜像坏了。
2. **11.2.2 的 `/api/proxy`（缺省）连公网 origin 也会 400**：修复把缺省 `allowedOrigins` 设为
   代理路由自身的 origin（同源）。要验证「正常代理仍可用」，用 `/api/proxy-allowed`（已配置
   `allowedOrigins: ["http://127.0.0.1:19200"]`）。
3. **proxy 的错误响应是 JSON 字符串**（如 `"[Proxy] The origin \"http://127.0.0.1:19100\" is not allowed."`），
   因为 `createProxy()` 用 `Response.json(<string>)` 返回；PoC 的解析兼容对象与字符串。
4. **宿主 `127.0.0.1:19100` 无监听是正常的**：内网服务只在容器 loopback 上，未发布端口；只有通过
   proxy 才能读到它（这正是 SSRF 的证明点）。
5. **抓包可能 0 帧**：若自写 PoC 没有预热/收尾延迟，请参考交付 PoC 的 `sleep(0.8)` 与 `sleep(1.5)`；
   两个 proxy 端口都要抓时用 `--capture-filter "tcp port 18210 or tcp port 18211"`。
6. **容器以 root 运行**：node 进程未设非 root 用户（不影响漏洞判定）。
7. **镜像里只有发布包 tarball，没有 `node_modules`**：`dist/server/proxy.js` 零依赖，`import` 它即可
   复现；`fumadocs-openapi/server` 的其它导出（需要 `fumadocs-core`/`react` 等）未安装、也未使用。

## 安全声明（必读）

该镜像内含可被未认证请求代理到任意地址的演示 proxy（11.2.1），以及只在容器 loopback 上的
「内网机密」演示服务；`-P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验网络使用，严禁暴露公网、
办公网或任何不可信网络。** 本 README 的启动命令已把端口绑定在 `127.0.0.1`。用完及时
`docker rm -f fumadocs156854-target`。

## 这个交付不展示什么（边界）

- 不展示「应用显式配置了严格 `allowedOrigins`（且不跟随到其它 origin 的重定向）」的场景里触发 A 成立；
  此漏洞在该配置下不成立（`/api/proxy-allowed` 即是对照）。
- 不在真实 Next.js 运行时上跑；harness 是等价的最小 Node `http` 分发，但漏洞代码是 npm 包原样文件。
- 不展示真实云元数据地址 `169.254.169.254`（容器内没有该服务，用容器 loopback `127.0.0.1:19100` 模拟
  内网端点），也不展示 DNS 重绑定 / IPv6 回环等其它 SSRF 变体。
- 不展示容器逃逸或宿主影响。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、2 条 CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-156854.md` —— 种子漏洞复现报告
- `REPORT-CVE-2026-156853.md` —— 扩展候选（重定向绕过 allowlist）复现报告
- `poc/cve-2026-156854.py`、`poc/cve-2026-156853.py` —— 可独立运行的 PoC
- `evidence/CVE-2026-156854.pcap`、`evidence/CVE-2026-156853.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156854-nvd-candidates.md` —— 扩展检索候选文档
- `fumadocs-openapi_11.2.1.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
