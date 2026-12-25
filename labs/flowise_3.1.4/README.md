# Flowise 3.1.4 —— 漏洞复现交付（真实官方镜像 + 未认证公开端点泄露节点 secret）

本目录是交付根目录。包含一个基于**官方 `flowiseai/flowise:3.1.4` Docker 镜像**的可复现环境
（`role=repro`，未改动镜像内容，只加了启动参数）与两条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-158234`（CVSS 3.1 **7.5 HIGH**，CWE-212，本次**种子**）：Flowise 3.1.0–3.1.4 的
  `sanitizeFlowDataForPublicEndpoint()` 脱敏覆盖不全 —— 未认证请求 `GET /api/v1/public-chatflows/:id`
  或 `GET /api/v1/public-chatbotConfig/:id` 时，`flowData` 里 `type: "code"` 输入（Custom Function 的
  JavaScript 函数体、CustomMCP 的 `mcpServerConfig` JSON 内 `"Authorization": "Bearer <token>"`）、
  `inputParams` 缺失/过期条目的 `password` 值、无 `inputParams` 节点的全部 inputs **原样返回**。
  正常声明 `type: password` 的输入、`headers` 里的 `Authorization`、`credential` 引用仍会被剥离（对照）。
- `CVE-2026-156573`（CVSS 3.1 **5.3 MEDIUM**，本次由 NVD/CVE.org 扩展发现，`discovered_from` 指向种子）：
  `GET /api/v1/public-chatbotConfig/:id` 不看 `isPublic`，匿名者（知道 chatflow 的 UUID）能读到
  **非公开** chatflow 的 `flowData`（节点图 / 系统提示词 / 输入），即使没有 `chatbotConfig` 也一样
  （`uploadsConfig` 恒非空）。

交付契约与证据：

- `MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 报告：`REPORT-CVE-2026-158234.md`、`REPORT-CVE-2026-156573.md`
- PoC：`poc/cve-2026-158234.py`、`poc/cve-2026-156573.py`
- 证据：`evidence/CVE-2026-158234.pcap`、`evidence/CVE-2026-156573.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选：`docs/CVE-2026-158234-nvd-candidates.md`（关键词 `flowise`，命中 160 / 候选 159 / 已选 5；
  1 条复现 PASS、4 条未复现及原因见文档）
- 镜像 tar：`flowise_3.1.4.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，**不要**
  依赖 `.tar.sha256` 伴生文件）
- 构建/启动脚本与中间材料在兄弟归档目录 `flowise_3.1.4_build/`（`docker/run-vuln.sh` 为一键起靶脚本）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158234 | PASS | 79 | evidence/CVE-2026-158234.pcap | poc/cve-2026-158234.py | REPORT-CVE-2026-158234.md | Flowise 3.1.4 匿名 GET /api/v1/public-chatflows/:id 与 /api/v1/public-chatbotConfig/:id 返回 200，原样泄露 Custom Function code 输入密钥、CustomMCP mcpServerConfig 内 Bearer token、inputParams 缺失条目的 password 值；对照：isPublic=false 匿名 401、已声明 password/headers Authorization/credential 引用均被剥离 |
| CVE-2026-156573 | PASS | 29 | evidence/CVE-2026-156573.pcap | poc/cve-2026-156573.py | REPORT-CVE-2026-156573.md | Flowise 3.1.4 匿名 GET /api/v1/public-chatbotConfig/:id 对 isPublic=false 的 chatflow 返回 200，响应含其 flowData（Custom Function code 输入密钥、CustomMCP Bearer token、系统提示词 canary）；对照：同 chatflow 匿名 /api/v1/public-chatflows/:id 返回 401 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar                       # 约 5.4 GB 的 tar（Flowise 镜像本身很大）
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.1.4$' | head -1); echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
python3 -c "import json;print(json.load(open('MANIFEST.json'))['image']['digest'])"
```

说明：镜像本地标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags）；`MANIFEST.json`
的 `image.tag` 只记录 `flowise:3.1.4` 这段仓库名:版本，导入后按上面的 `grep ':3.1.4$'` 取实际镜像名即可。

## 启动（一键）

```bash
# 镜像约 5.7 GB，容器默认入口 `flowise start`，容器内监听 3000（用户 node）
docker run -d --name flowise158234-vuln \
    -e EXPIRE_AUTH_TOKENS_ON_RESTART=true \
    -p 127.0.0.1:18340:3000 "$IMG"

# 就绪探测（约 10–25 秒）
curl --noproxy '*' -sS http://127.0.0.1:18340/api/v1/ping   # => pong
```

- **必须加 `-e EXPIRE_AUTH_TOKENS_ON_RESTART=true`**：官方 3.1.4 镜像内自带的 `connect-sqlite3@0.9.17`
  与同镜像的 `sqlite3` 不兼容，不加这个变量时容器启动阶段抛
  `TypeError: this.db.exec is not a function` 并退出（`packages/server/src/enterprise/middleware/passport/SessionPersistance.js`
  里 `initializeDBClientAndStore()`）。设了它后 session 用 express-session 默认 MemoryStore，服务正常起来。
  这是**镜像的启动问题，不是漏洞条件**，也不改变公开端点行为。
- 一键脚本（load tar + 起容器 + 轮询就绪）在归档目录：`flowise_3.1.4_build/docker/run-vuln.sh`
  （`bash run-vuln.sh [宿主端口=18340] [容器名=flowise158234-vuln]`）。
- 端口：本 README 用 `-p 127.0.0.1:18340:3000` 显式绑定（只绑宿主回环）。若用 `-P`，每次端口会
  重新随机分配，用 `docker port flowise158234-vuln 3000/tcp` 现查。
- 访问宿主机映射端口务必带 `--noproxy '*'`（PoC 内已用 `ProxyHandler({})` 强制不走代理）。
- 清理：`docker rm -f flowise158234-vuln`。

## 默认凭据

官方镜像**不带任何默认账号**（Flowise 3.x OSS 首次启动没有内置用户）。PoC 自己按真实 API 流程初始化：
`POST /api/v1/account/register` 建唯一管理员（`admin@repro.local` / `FlowiseRepro!2345`，名字
`repro-admin`），再 `POST /api/v1/auth/login` 拿 JWT（`token` cookie）+ `connect.sid`（passport session），
之后管理员请求带 `x-request-from: internal` 头（Flowise UI 同款；`/api/v1/*` 非白名单路径在 3.1.4 要求
API key，带该头走 JWT）。**这些都是 PoC 的测试凭据，不是镜像内置凭据**；需要其它凭据时改 PoC 顶部常量即可。

## 一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）

```bash
cd <交付目录>
# 种子 CVE-2026-158234
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158234.py \
    --target http://127.0.0.1:18340 --cve CVE-2026-158234 \
    --capture-port 18340 --iface lo --project "$PWD" --update-manifest
# 末行：REPRO_VERIFY: PASS

# 扩展候选 CVE-2026-156573（同一实例）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156573.py \
    --target http://127.0.0.1:18340 --cve CVE-2026-156573 \
    --capture-port 18340 --iface lo --project "$PWD" --update-manifest
# 末行：REPRO_VERIFY: PASS
```

（`evidence/<ID>.pcap` 已存在时重跑需先删或加 `--force`；重跑会换 nonce 并回写 MANIFEST。）
手工最小复现：`REPRO_NONCE=manual-01 python3 poc/cve-2026-158234.py --target http://127.0.0.1:18340`
（末行 `REPRO_VERDICT: PASS ...`）。PoC 幂等：重复跑会复用/更新同名 chatflow，不会无限新建。

## 已知现象（非缺陷，避免误判）

1. **不加 `EXPIRE_AUTH_TOKENS_ON_RESTART=true` 容器启动即退**：见上，日志里
   `TypeError: this.db.exec is not a function`。
2. **首次 `/api/v1/account/register` 之后再次 register 返回 HTTP 400
   `{"statusCode":400,"success":false,"message":"You can only have one organization"}`**：
   这是 OSS 只允许一个组织的正常行为；PoC 忽略它并直接登录。
3. **`GET /api/v1/public-chatflows/:id` 没有 `/` 列表**：路由只支持 `/:id`（`routes/public-chatflows/index.ts`），
   不带 id 会报 412。chatflow id 由 PoC 创建后保存/复用。
4. **`GET /api/v1/public-chatbotConfig/:id` 对不存在的 id 返回 HTTP 500**（不是 404），body 里
   `Error: chatflowsService.getSinglePublicChatbotConfig - Chatflow ... not found`。
5. **curl 加 `x-request-from: internal` 走 JWT 需要同时带 `token` 与 `connect.sid` 两个 cookie**：
   Flowise 3.1.4 的 JWT strategy 在 `AuthStrategy.ts` 里要求 `req.user`（session 反序列化来的）已存在，
   只带 `token` 会 401 `{"message":"Invalid or Missing token"}`。
6. **镜像 / tar 很大**（镜像 5.7 GB，tar 约 5.4 GB）：`docker save` 开始阶段可能几分钟没有字节落盘
   （overlay2 逐层打 tar），属正常；打包后还有一次 `docker load` 回环校验。
7. **抓包在宿主 `lo`**（`-p 127.0.0.1:<端口>:3000`），非容器内抓包；全 HTTP 明文，无 TLS。

## 安全声明（必读）

该镜像运行的是一个**真实 Flowise 3.1.4**，默认监听 3000，按本文启动后会绑定到 `127.0.0.1:<端口>`。
它演示的两个漏洞都面向**未认证**网络请求；如用 `-P` 或把端口暴露到 0.0.0.0，等于把可读 secret 的
chatflow 数据暴露给任何能连上的人。Flowise 首启无认证但其后需自建管理员（PoC 里的测试口令很弱）。
**仅在隔离的本地实验网络使用，严禁暴露公网、办公网或任何不可信网络。** 用完及时 `docker rm -f`。

## 这个交付不展示什么（边界）

- 只在真实 **3.1.4** 上实测；3.1.0–3.1.3 未逐一验证（源码同函数同逻辑，属推断）。
- **没有修复版对照**：上游 `FlowiseAI/Flowise` 仓库已归档、tag 里没有 `flowise@3.1.5`
  （`flowise@3.1.4` 是最后一个 `flowise@*` server tag），没有可跑的修复版镜像。改用同端点上的
  对照（`isPublic=false` 匿名 401、正常 `password`/`headers` 被剥离、`credential` 引用被删）证明
  脱敏逻辑确实执行、只是覆盖不全。
- `CVE-2026-158234` 的泄漏面：`code` 类型输入（Custom Function 函数体硬编码密钥、CustomMCP
  `mcpServerConfig` 里的 Bearer token）在**正常 UI 保存的 flowData** 里就存在；`inputParams`
  缺失/过期的 password 泄漏需要导入/迁移/手写 flowData（PoC 里验证了该形状，未逐节点核对
  3.1.4 里哪些真实节点定义会缺 `inputParams`）。未测 `chatflow.mcpServerConfig` 顶层列
  （`getSinglePublicChatflow` 直接返回整个 ChatFlow 实体，同样没脱敏；本次 body 未设置该列）。
- `CVE-2026-156573` 需要知道 chatflow 的 UUID（不可枚举）；未做后续利用（prompt injection、用泄露
  key 调上游模型）。
- 扩展检索选中 5 条，只复现了 1 条（`CVE-2026-156573`），其余 4 条未复现及原因见
  `docs/CVE-2026-158234-nvd-candidates.md`。
- 未覆盖企业版/多租户/云版。

## 目录

```
flowise_3.1.4/
├── MANIFEST.json
├── README.md
├── REPORT-CVE-2026-158234.md
├── REPORT-CVE-2026-156573.md
├── flowise_3.1.4.tar
├── docs/CVE-2026-158234-nvd-candidates.md
├── evidence/{CVE-2026-158234.pcap, CVE-2026-156573.pcap, SHA256SUMS, MAP.tsv}
└── poc/{cve-2026-158234.py, cve-2026-156573.py}
flowise_3.1.4_build/        # 归档：docker/run-vuln.sh、work/nvd-search-*.json 等构建期材料
```
