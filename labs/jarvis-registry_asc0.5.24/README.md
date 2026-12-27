# Jarvis Registry asc0.5.24 漏洞复现交付（CVE-2026-160207）

- 目标软件：Jarvis Registry（`ascending-llc/jarvis-registry`）`asc0.5.24`，FastAPI 服务
  `registry.dispatcher:app`（A2A HTTP+JSON 代理路由 `/proxy/a2a/{agent_path}/{http_json_path:path}`）。
- 漏洞：`http_json_proxy()` 未归一化 `http_json_path`，带 `a2a-proxy-ops` scope 的 managed-agent
  Bearer 调用者可用 `%2e%2e` 路径穿越，把请求发到**未被 ACL 授权**的其他 AgentCore runtime /
  Foundry project 的 URL（CWE-22）。
- 复现结论：**PASS**（详见 `REPORT-CVE-2026-160207.md`、`MANIFEST.json` 与状态表）。

## 交付物与外部 tar

- 本目录是交付目录（不含 tar）；镜像 tar 放在**交付目录之外**的自定义目录
  `/home/wsl/chat/docker_tar/jarvis-registry_asc0.5.24_day034.tar`
  （sha256 `836510b9df47e1bd66210a8286333888b10dec0d4cc9d852655b98985d0b90f6`，703,759,872 字节；
  与 `MANIFEST.json` 的 `image.tar_sha256`/`image.tar_bytes` 一致，没有 `.tar.sha256` 伴生文件）。
- 导入镜像（若 tar 被移动，用 `*.tar` 自发现）：

```bash
sha256sum /home/wsl/chat/docker_tar/jarvis-registry_asc0.5.24_day034.tar   # 应等于上面 sha256
docker load -i /home/wsl/chat/docker_tar/jarvis-registry_asc0.5.24_day034.tar
docker images | grep jarvis-registry   # 应看到 asc0.5.24-day034
```

- 镜像 tag `jarvis-registry:asc0.5.24-day034`，digest
  `sha256:a74969df6cde55f25884258da2f6dc26ca748b6c7b39f6c6eace2a21b2465c32`（与 `MANIFEST.json`
  的 `image.digest` 一致），680,827,534 字节。
- 交付目录内：`poc/cve-2026-160207.py`、`REPORT-CVE-2026-160207.md`、`evidence/CVE-2026-160207.pcap`
  + `evidence/SHA256SUMS` + `evidence/MAP.tsv`、`docs/CVE-2026-160207-nvd-candidates.md`、`MANIFEST.json`。

## 启动与验证

```bash
# 1) 启动（只绑 127.0.0.1；首次就绪约 60–90 秒：mongod + redis + migration + seed + mock upstream + uvicorn）
docker run -d --name jarvis-registry-day034 -p 127.0.0.1::7860 jarvis-registry:asc0.5.24-day034

# 2) 查端口（注意：用 -P / ::7860 时每次启动宿主机端口都会重新分配）
P=$(docker port jarvis-registry-day034 7860/tcp | head -1 | sed 's/.*://')
echo "$P"

# 3) 健康检查：应返回 HTTP 200 与 {"status":"healthy","service":"mcp-gateway-registry"}
curl -s --noproxy '*' http://127.0.0.1:$P/health

# 4) 一键验证：运行 PoC，末行应为 REPRO_VERDICT: PASS ...
python3 poc/cve-2026-160207.py --target http://127.0.0.1:$P

# 5) 严格验证（抓包 + nonce 绑定 + 回写 MANIFEST；PCAP 已存在时需要 --force 覆盖）
KIT=/home/wsl/yixuan_skills/vul/kit
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160207.py \
  --target http://127.0.0.1:$P --cve CVE-2026-160207 \
  --capture-port $P --update-manifest --report REPORT-CVE-2026-160207.md --force
```

- 访问 `http://127.0.0.1:$P/proxy/a2a/agentcore-alpha/v1/card`（不带 Authorization）应看到
  HTTP 401 `{"detail":"Managed-agent Bearer token required for proxy routes"}`。
- PoC 自带全部凭据（lab JWT 内嵌在 `poc/cve-2026-160207.py` 中），无需手工登录。
- 容器内除 `7860` 外还有仅 loopback 的 mongod（`127.0.0.1:27017`）、redis（`127.0.0.1:6379`）与
  mock HTTPS upstream（`127.0.0.1:443`），不对宿主发布。
- mock upstream 仅在容器内把 `bedrock-agentcore.us-east-1.amazonaws.com` 与
  `labacct.services.ai.azure.com` 解析到 `127.0.0.1`（容器内解析表别名，不修改宿主网络/解析）；
  在容器外访问这两个真实域名不会命中本 lab。

## 默认凭据与夹具（均为 lab 数据，非真实凭据）

- 本镜像**没有**登录账号/口令；`/proxy/*` 路由的唯一凭据是 managed-agent Bearer JWT。
- PoC 内嵌的 `a2a-proxy-ops` token 由镜像内固定 lab RSA 密钥（`/opt/lab/keys/jwt_private.pem`，
  lab 生成）签发，client_id `a2a-client-day034-lab`、subject lab 用户 `507f1f77bcf86cd7994390a1`、
  有效期至 2076 年；仅为本离线实验夹具，**不是真实凭据**。
- 预置 4 个 A2A agent：`agentcore-alpha` / `foundry-alpha`（lab 用户有 VIEW ACL）与
  `agentcore-victim` / `foundry-victim`（无 ACL，作为越权目标），由 `/opt/lab/seed.py` 幂等写入
  容器内 MongoDB 库 `jarvis`。
- 容器内 MongoDB / Redis 无认证但只监听容器 loopback；不发布到宿主。
- 配置固化在镜像 `/opt/lab/registry.env`（含 lab 用固定值/占位 OpenAI key，非真实秘密）；镜像
  未提供运行时环境变量覆盖，如需改动请在容器内编辑该文件后重启容器。

## 镜像瘦身审计摘要（`repro-rebuild`）

- profile：`repro-rebuild`；before_bytes `1323023641` → after_bytes `680827534`（约减 48.5%）；
  `verified_digest` = `sha256:a74969df6cde55f25884258da2f6dc26ca748b6c7b39f6c6eace2a21b2465c32`
  （与 `MANIFEST.json` 的 `image.slimming` 一致）。
- methods：`multi-stage-build`、`uv-export-frozen-no-dev`、`apt-no-install-recommends`、
  `apt-lists-cleanup-same-layer`、`drop-unused-heavy-python-deps`（awscli、matplotlib、fontTools、
  kiwisolver、PIL/pillow.libs、sqlalchemy、langchain_community、hf_xet、beartype、anthropic、
  zstandard、uvloop）、`drop-pycache-and-pip-cache`、`reuse-mongod-binary-from-mongo-image`、
  `no-build-tools-in-runtime`。

## 已知现象（正常，不是镜像坏了）

- **启动慢**：首次 `/health` 可用通常需要 60–90 秒（migration、seed、mock upstream 启动），期间
  日志可能先出现连接失败/重试；请轮询 `/health` 直到 200。
- **Weaviate 未启动**：本镜像不含 Weaviate，后台 `vector-orphan-sweep` 会周期性打印
  `WeaviateConnectionError` 日志噪声；不影响 `/health` 与 `/proxy/a2a/*` 复现。
- **首个 AgentCore 代理请求略慢**（约 1 秒，注册/签发 federation JWT）；之后正常。
- **`/proxy/*` 无 token 返回 401、scope 不足返回 403、无 ACL 直连 victim 返回 403**——都是预期
  对照行为，不是故障。
- 容器内 mock upstream 的 HTTPS 证书由 lab CA 签发（CA 已加入镜像系统信任库）；只有在容器内
  发起的上游请求才会被 mock 承接。
- 镜像以 `registry` 用户（uid 1000）运行 uvicorn；mock upstream 由入口脚本以 root 绑定
  `127.0.0.1:443` 后降权运行。入口脚本会向容器 `/etc/hosts` 追加 lab 别名行（不涉及宿主）。

## 安全声明

- 这是**故意保留漏洞（CVE-2026-160207）**的复现镜像，且默认 lab 凭据是弱/固定的。
- 严禁暴露到公网或不可信网络：请只用 `-p 127.0.0.1::7860` 这类 loopback 发布；**不要**用
  `-P` 发布到所有接口（`-P` 每次会重新分配宿主机端口，且会把服务暴露到宿主所有网卡）。
- 不要在镜像内放置任何真实密钥/凭据；所有 lab 密钥、证书、token 都是离线夹具。

## 边界：这个环境不展示什么

- 不覆盖真实 Azure AD 联邦换 token（离线不可达）；Foundry 侧用非联邦（plain）agent 演示路径
  越界，请求携带调用者 managed-agent token；AgentCore 侧完整复现 registry 自签 federation JWT。
- 镜像里没有 asc0.6.0 修复版可执行对照（修复语义来自上游修复 commit 与 release tag）。
- PoC 只测了 GET；`http_json_proxy` 同样允许 POST/DELETE/PUT，但未逐一实测。
- 未启动 Weaviate / auth-server / frontend；未访问真实 AWS/Azure 控制面。
- 关键词扩展检索（`nvd-search.sh`，关键词 `jarvis-registry`）：通道 `cveorg`（NVD 网页搜索未
  解析出 CVE 链接）；`found=1` 仅为种子自身、`selected=0` → 无扩展候选可复现，详见
  `docs/CVE-2026-160207-nvd-candidates.md`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160207 | PASS | 112 | evidence/CVE-2026-160207.pcap | poc/cve-2026-160207.py | REPORT-CVE-2026-160207.md | Jarvis Registry asc0.5.24 http_json_proxy: a2a-proxy-ops caller with percent-encoded ../ reached AgentCore victim-runtime (AGENTCORE-OTHER-RUNTIME-SECRET-CVE-2026-160207-7d1c9a4e) via registry-minted federation JWT (aud=lab-agentcore-aud) and Foundry project-beta (FOUNDRY-OTHER-PROJECT-SECRET-CVE-2026-160207-7d1c9a4e); controls: no token 401, mcp-only scope 403, direct victim agents 403 ACL, normal/safe paths stay in alpha |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
