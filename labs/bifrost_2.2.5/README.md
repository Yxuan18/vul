# Bifrost 2.2.5（transports / bifrost-http）—— 复现镜像 + CVE-2026-156788（默认配置推理接口免认证 + 通配 CORS）复现交付

本目录是交付根目录。包含一个基于上游 Bifrost **transports v2.2.5** `bifrost-http` 网关
（Go；源码 tag `transports/v2.2.5`，经 `golang:1.27.0-alpine3.24` 从源码构建）的复现镜像
（`role=repro`）与一条种子漏洞的复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156788`（CWE-1188，CVSS 3.1 **7.3 HIGH**）：`transports/bifrost-http/lib/config.go`
  的 `DefaultClientConfig` 在 v2.2.5 里 `EnforceAuthOnInference: false` 且
  `AllowedOrigins: []string{"*"}`；governance 插件把 `EnforceAuthOnInference` 作为
  `IsVkMandatory`，因此**默认的新部署对推理接口 `/v1/chat/completions` 不要求任何认证**，
  无凭据请求直接用运营者配置的 provider key 向上游发请求并回传响应；同时 CORS 通配
  （通配语义下 ACAO 回显任意 `Origin`），任意网页可跨源读取该响应。修复版本 **2.2.6** 把
  `DefaultClientConfig.EnforceAuthOnInference` 翻转为 `true`（并在 `loadClientConfig`
  对缺省的新部署解析为 `true`），同样的无认证请求返回 401 `virtual_key_required`。
- 镜像里同时跑 **v2.2.5（漏洞目标，容器端口 18787）** 与 **v2.2.6（修复对照，容器端口 18788）**，
  两者加载**相同的** `config.json`（不含 `client` 段，一个 `openai` provider 指向镜像内
  mock OpenAI 兼容服务 `127.0.0.1:18080`）；两监听之间的唯一差别是各自版本自带
  `EnforceAuthOnInference` 默认值。
- 扩展检索文档见 `docs/CVE-2026-156788-nvd-candidates.md`（NVD / CVE.org 关键词扩展）。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156788.md` —— 漏洞复现报告（含 pcap 逐请求/响应摘要、对照表、边界）
- `poc/cve-2026-156788.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-156788.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv`
- `docs/CVE-2026-156788-nvd-candidates.md` —— NVD/CVE.org 关键词扩展检索候选文档
- `bifrost_2.2.5.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156788 | PASS | 100 | evidence/CVE-2026-156788.pcap | poc/cve-2026-156788.py | REPORT-CVE-2026-156788.md | v2.2.5 默认配置: Origin http://evil.example 预检 200 + 无认证跨源 POST /v1/chat/completions 200 回显 nonce(响应带 ACAO 回显任意源, X-Bifrost-Routing-Info-Key=mock-operator-key, mock 返回 MOCK-OWNER-KEY-USED), 第二个 Origin http://attacker.test 同样放行; 对照 v2.2.6 同请求 401 virtual_key_required, 带 x-bf-vk 才 200 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准，无 .tar.sha256 伴生文件）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i bifrost_2.2.5.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'bifrost:2.2.5$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST.json 的 image.digest

# 3) 导入回环校验后的镜像 digest
#    sha256:017af275d17851810e5bbb06ed9b718473653c27d94235f809ff24b7a37bf14e
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），
MANIFEST 的 `image.tag` 只记录 `bifrost:2.2.5` 这段仓库名:版本；导入后按上面的 `grep`
取实际镜像名即可。

## 启动与访问

```bash
# 推荐：固定宿主端口（仅绑 loopback）
docker run -d --name bifrost-repro \
  -p 127.0.0.1:18087:18787 -p 127.0.0.1:18088:18788 "$IMG"
docker port bifrost-repro     # 确认映射：18787->18087，18788->18088

# 或随机宿主端口（本次取证即如此：18787->32783，18788->32784）
# docker run -d --name bifrost-repro -p 127.0.0.1::18787 -p 127.0.0.1::18788 "$IMG"
# docker port bifrost-repro
```

- 容器端口 **18787** → 容器内 `127.0.0.1:8787` 的 **bifrost-http v2.2.5**（漏洞目标）
- 容器端口 **18788** → 容器内 `127.0.0.1:8788` 的 **bifrost-http v2.2.6**（修复对照）
- 容器内还有 `127.0.0.1:18080` 的 mock OpenAI 兼容 provider（只由两个 bifrost 进程访问）
- 两个容器端口都是原始 TCP 转发（`0.0.0.0:18787→127.0.0.1:8787`、
  `0.0.0.0:18788→127.0.0.1:8788`），bifrost 进程本身只绑 loopback。
- 启动约 10-20 秒（首次要跑 SQLite 迁移；`docker logs bifrost-repro` 末尾出现
  `[supervisor] ready: 2.2.5 -> 0.0.0.0:18787, 2.2.6 -> 0.0.0.0:18788` 即就绪）。
- **安全提示**：这是为复现而生的实验环境，推理接口在 v2.2.5 上**默认无认证**，且 2.2.6 上也保留
  了一个合法 virtual key `sk-bf-mock-legit-vk-9c1e2f`；镜像内 provider key 是 mock 假值
  (`sk-mock-operator-provider-key-7f3a9c`)。请只绑定 loopback（上面的 `-p 127.0.0.1:...`），
  **严禁暴露到公网或不可信网络**（`-P` 会发布到宿主所有接口）。

## 一键验证

```bash
# 目标版存活（应 200）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18087/health
# 修复版存活（应 200）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18088/health

# 漏洞复现 PoC（末行应 REPRO_VERDICT: PASS ...）
python3 poc/cve-2026-156788.py --target http://127.0.0.1:18087 \
  --control-target http://127.0.0.1:18088

# 带抓包的一体化严格验证（需要 dumpcap；末行应 REPRO_VERIFY: PASS）
# 注：本次取证用的是动态端口 32783/32784，下面按固定端口 18087/18088 写
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156788.py \
  --target http://127.0.0.1:18087 --cve CVE-2026-156788 \
  --capture-filter "tcp port 18087 or tcp port 18088" --iface lo \
  --force --update-manifest
```

PoC 关键判定：
- v2.2.5（18087）：`Origin: http://evil.example` 的 `OPTIONS /v1/chat/completions` 预检 200 且
  `Access-Control-Allow-Origin: http://evil.example`；**无任何认证头**的
  `POST /v1/chat/completions` 返回 **200**，响应体含 `MOCK-OWNER-KEY-USED RV-<本次 nonce>`
  （mock provider 只在收到 `Authorization: Bearer ...` 时返回 200），响应头
  `X-Bifrost-Routing-Info-Key: mock-operator-key` 表明消耗的是运营者 provider key，
  `Access-Control-Allow-Origin` 回显任意源；换 `Origin: http://attacker.test` 同样放行。
- v2.2.6（18088）：同样的无认证跨源 POST 返回 **401** `virtual_key_required`（不回显 nonce）；
  带合法 `x-bf-vk: sk-bf-mock-legit-vk-9c1e2f` 返回 200（正常功能不受影响）。
- 手工复现（无需 PoC）：
  ```bash
  curl -sS --noproxy '*' -i -X POST http://127.0.0.1:18087/v1/chat/completions \
    -H 'Content-Type: application/json' -H 'Origin: http://evil.example' \
    -d '{"model":"openai/gpt-4o-mini","messages":[{"role":"user","content":"hello"}]}' | head -20
  # v2.2.5 -> 200 + ACAO 回显 + provider 回复；同样请求换 18088 -> 401 virtual_key_required
  ```

## 镜像构成（与上游的差异）

- 基础镜像 `docker.1ms.run/library/python:3.12-slim`；两个 `bifrost-http` 二进制在
  `golang:1.27.0-alpine3.24`（与上游 `transports/Dockerfile` 同一 digest）里从官方源码
  tag `transports/v2.2.5` / `transports/v2.2.6` 构建，`CGO_ENABLED=1 -tags sqlite_static
  -extldflags '-static'`（静态链接，`python:3.12-slim` 内直接运行）。
  - 用 `go.work` 指向本地模块源码（core/framework/plugins/transports，同上游
    `Dockerfile.local` 做法），因为评测环境里 `proxy.golang.org` 上没有 `github.com/maximhq/bifrost/core@v1.11.1`
    等已发布模块版本（返回 404）；第三方依赖仍从 Go 代理下载。
  - `go:embed all:ui` 需要的 `transports/bifrost-http/ui` 用占位 `index.html` 满足
    （静态前端不在本 CVE 复现路径上）。
  - 二进制 sha256：
    `main-2.2.5 = 4795c72c5ec4afd2945b9e3ab224759945b7021bbf5e8c468aa609210df3ddf6`，
    `main-2.2.6 = 8d3fe6702a40e39a1e69aaeec9e0936ea40a76f46e168b777893743987967722`。
- 启动方式：`python3 /opt/repro/supervisor.py` 作为容器主进程，以非 root 用户 `bifrost`
  （uid 1000）运行：mock provider（127.0.0.1:18080）+ v2.2.5（`-app-dir /app/data225
  -port 8787 -host 127.0.0.1`）+ v2.2.6（`-app-dir /app/data226 -port 8788 -host 127.0.0.1`）
  + 两个 TCP 转发器（0.0.0.0:18787→8787、0.0.0.0:18788→8788）。
- `config.json`（两份相同：`/app/data225/config.json`、`/app/data226/config.json`，原件
  `/opt/repro/config.json`）：
  - `providers.openai.keys[0]`：`value: "env.BIFROST_MOCK_PROVIDER_KEY"`（容器 ENV
    `sk-mock-operator-provider-key-7f3a9c`）、`models: ["*"]`
  - `providers.openai.network_config.base_url: "http://127.0.0.1:18080"` —— **与默认部署的
    主要差异**：把 openai provider 指到镜像内 mock（评测环境没有真实 LLM API 密钥；
    `ValidateExternalURL` 对 loopback 放行，无需 `allow_private_network`）。
  - `governance.virtual_keys[0]`：`value: "sk-bf-mock-legit-vk-9c1e2f"`、`allow_all_providers: true`
    —— 用于证明 v2.2.6 修复后合法凭据仍可用（也是上游示例配置里的常见写法）。
  - **没有 `client` 段** —— 与上游默认部署一致：v2.2.5 走 `DefaultClientConfig`
    (`EnforceAuthOnInference=false`、`AllowedOrigins=["*"]`)，v2.2.6 缺省解析为 `true`。
    `config_store`/`logs_store` 也按上游默认（各 app-dir 下 SQLite）。
- `mock_openai.py`：最小 OpenAI 兼容 provider（`GET /v1/models`、`POST /v1/chat/completions`，
  支持非流式与 SSE）。只在 `Authorization: Bearer ...` 存在时返回 200（否则 401），把请求消息里
  的 `RV-...` nonce 回显为 assistant content `MOCK-OWNER-KEY-USED <nonce>`，并写
  `/app/run/mock.jsonl`（每次请求的 `authorization_present` / `authorization_prefix` / `tokens`）。
- 构建材料（`Dockerfile`、`supervisor.py`、`mock_openai.py`、`config.json`、两个二进制、
  `build-bins.sh`、源码 tarball）在构建后由 `clean-delivery.sh` 归档到兄弟目录
  `bifrost_2.2.5_build/`，不在交付目录内。

## 已知现象

- 容器启动后前 10-20 秒内 `/health` 可能连接失败（bifrost 要先建 SQLite、跑迁移再监听）；
  稍等重试，或看日志里 `[supervisor] ready: ...`。
- `X-Bifrost-Routing-Info-Key: mock-operator-key` / `X-Bifrost-Provider: openai` 等响应头只在
  v2.2.5 给无认证请求返回 200 时出现；v2.2.6 的无认证请求在 governance 插件里就被 401 拒绝。
- 通配 CORS 在 v2.2.5/v2.2.6 都保留（`AllowedOrigins: ["*"]` 默认未变）；通配语义下 ACAO 是
  **回显请求 Origin**、不带 `Access-Control-Allow-Credentials`；本接口不需要凭据，因此页面
  `fetch` 不需要 `credentials: 'include'` 就能读到响应。
- mock 只对 `/v1/chat/completions` 返回对话；streaming 请求也有 SSE 实现，但 PoC 一律非流式。
- 一个容器内两个实例共用同一个 mock provider（`127.0.0.1:18080`），每次请求都独立完成。
