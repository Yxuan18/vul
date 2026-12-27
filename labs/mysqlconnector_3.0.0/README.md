# MySqlConnector 3.0.0 / CVE-2026-160212 漏洞复现交付

## 交付内容

- 镜像：`mysqlconnector:3.0.0-day040`（role=`repro`），digest
  `sha256:f858657ff1ef05b6ab4379e7c1a8234b334f47767b02f9702f7a39524b44ef36`，
  镜像体积 225,994,636 字节（约 216 MiB）。
- 镜像 tar：位于**交付目录之外**的 `/home/wsl/chat/docker_tar/`（文件
  `mysqlconnector_3.0.0_day040.tar`，230,358,528 字节，sha256
  `bd7078f7f8dfee78d876914720454240663719e4973db7cc94004645093f75fe`）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（不要依赖
  `.tar.sha256` 伴生文件——本交付没有生成该文件）：
  ```bash
  sha256sum /home/wsl/chat/docker_tar/mysqlconnector_3.0.0_day040.tar
  docker load -i /home/wsl/chat/docker_tar/mysqlconnector_3.0.0_day040.tar
  docker images --format '{{.Repository}}:{{.Tag}}' | grep '3.0.0-day040'
  ```
- 漏洞条目（详见 `REPORT-CVE-2026-160212.md`）：
  - 种子 `CVE-2026-160212` —— MySqlConnector 2.4.0–3.0.0 `VerifyCA`/`VerifyFull`
    证书校验延后至认证之后，TLS 中间人可重放 `mysql_native_password` 握手响应获得应用数据库会话。
    实测漏洞版 2.4.0 / 3.0.0，修复对照 3.1.0。
  - 扩展检索（NVD + CVE.org）命中仅种子自身，无其它同产品候选，未扩张；候选文档
    `docs/CVE-2026-160212-nvd-candidates.md`。

## 镜像瘦身审计摘要（`slimming.profile=repro-rebuild`）

- before：971,493,437 字节（单阶段 `dotnet/sdk:8.0` 基础镜像、保留 SDK/源码/NuGet 缓存的朴素构建镜像
  `mysqlconnector:3.0.0-day040-before`）
- after：225,994,636 字节（最终镜像 `mysqlconnector:3.0.0-day040`）
- 手段：`multi-stage-build`、`slim-runtime-base`（`debian:bookworm-slim`）、
  `extract-dotnet-runtime-tarball`、`drop-sdk-and-nuget-cache`、`no-install-recommends`、
  `clean-apt-lists`、`drop-docs-man-locale`、`copy-chown-single-layer`。
- `verified_digest` 与 `image.digest` 相同；瘦身后已重新运行 `verify-image.sh` 与
  `repro-verify.sh` 并绑定最终 digest。

## 启动

```bash
# 推荐：只绑宿主回环（HTTP API 无鉴权，不要暴露到公网/不可信网络）
docker run -d --name mc160212-day040 \
    -p 127.0.0.1:18440:8080 mysqlconnector:3.0.0-day040

# 若使用 -P 随机端口：每次重建端口都会变，务必用 docker port 现查；
# 注意 -P 会发布到宿主所有接口，仅限隔离实验环境使用。
docker port mc160212-day040
```

容器内监听：

| 端口 | 绑定 | 用途 |
|---|---|---|
| 8080/tcp | 0.0.0.0（容器内） | HTTP 控制 API（`/healthz`、`/run?scenario=...`） |
| 3306/tcp | 127.0.0.1（容器内） | 真实服务端（MySQL 协议 + TLS，CA-A 签发证书） |
| 13306/tcp | 127.0.0.1（容器内） | MITM 代理（自签证书 TLS，转发到 3306） |

## 默认凭据（实验用，非真实凭据）

- 数据库：`appdb`
- 账号 / 口令：`appuser` / `Lab-Pa55w0rd-MC160212!`
- `vault.secret` 值：`MC160212-VAULT-SECRET-7e4c9b1a5d9f`
- 测试证书在镜像 `/app/certs/`：`ca_a.pem`（可信 CA）、`ca_b.pem`（无关 CA）、
  `server.crt`（CA-A 签发）、`mitm.crt`（自签）。

## 一键验证

```bash
# 服务存活（可看到 vulnerable 2.4.0/3.0.0 与 fixed 3.1.0 版本信息）
curl --noproxy '*' http://127.0.0.1:18440/healthz

# 直接运行 PoC（16 项断言；末行 REPRO_VERDICT: PASS/FAIL）
REPRO_NONCE=TESTNONCE python3 poc/cve-2026-160212.py \
    --target http://127.0.0.1:18440

# 完整验证（自动抓包 + nonce 绑定 + 校验）
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-160212.py \
    --target http://127.0.0.1:18440 --cve CVE-2026-160212 \
    --capture-port 18440 --project . --update-manifest
```

预期：`REPRO_VERDICT: PASS`；`evidence/CVE-2026-160212.pcap` 含 nonce 与 15 个场景的
HTTP JSON 证据。

## 镜像里是什么

- `debian:bookworm-slim` + `.NET Runtime 8.0.11`（仅运行时，SDK 不进最终镜像）+ `python3`；
  非 root 用户 `lab` 运行。
- 三个 `net8.0` 客户端探针（`/app/clients/`）：
  - `vuln240/probe240.dll` —— `MySqlConnector` 2.4.0（受影响下界）
  - `vuln/probe300.dll` —— `MySqlConnector` 3.0.0（受影响上界）
  - `fixed/probe310.dll` —— `MySqlConnector` 3.1.0（修复对照）
- `/app/mysql_lab.py`：
  - **真实服务端**（3306）：MySQL 握手 v10、`CLIENT_SSL`、`mysql_native_password`、TLS（CA-A 证书），
    校验 scramble 响应并返回 OK / 结果集（`SELECT secret FROM vault LIMIT 1`）。
  - **MITM**（13306）：转发真实服务端初始握手；以自签证书终止客户端 TLS；把客户端在 TLS 内发出的
    `HandshakeResponse41` 原样重放到 MITM 自建的真实服务端 TLS 连接；认证成功后在攻击者侧连接查询
    vault secret；所有场景记录握手响应长度/sha256、是否转发、真实服务端认证结果与 secret。
  - **HTTP API**（8080）：`/healthz`、`/run?scenario=<name>`；每个响应回显请求头 `X-Repro-Nonce`。

可用场景（`/run?scenario=...`）：

- `baseline_direct_240` / `baseline_direct_300` / `baseline_direct_310`：直连真实服务端（CA-A 有效）
- `mitm_trusted_300_verifyca` / `mitm_trusted_300_verifyfull` / `mitm_trusted_310_verifyfull`：
  MITM 自签证书被显式信任（`SslCa=mitm.crt`）的中继对照
- `mitm_vuln_240_verifyca` / `mitm_vuln_240_verifyfull` / `mitm_vuln_300_verifyca` /
  `mitm_vuln_300_verifyfull` / `mitm_vuln_300_noca_verifyfull`：漏洞触发场景
- `mitm_vuln_300_wrongpass_verifyca`：错误口令负对照（真实服务端拒绝重放）
- `mitm_fixed_310_verifyca` / `mitm_fixed_310_verifyfull` / `mitm_fixed_310_noca_verifyfull`：
  3.1.0 修复对照（TLS 握手阶段拒绝证书、无握手响应、无认证）

## 已知现象

- 漏洞版（2.4.0 / 3.0.0）在触发场景中，客户端 `OpenAsync()` 最终会抛
  `MySqlException: SSL Authentication Error`（内层 `AuthenticationException: The remote certificate was
  rejected due to the following error: RemoteCertificateChainErrors`），栈帧在
  `ServerSession.ConnectAsync`（2.4.0 第 579 行、3.0.0 第 608 行）——**这是预期现象**：证书校验在
  认证后才执行，而此时握手响应已经发出并被 MITM 重放，真实服务端认证会话已建立。
- 修复版 3.1.0 也抛 `SSL Authentication Error`，但内层为
  `The remote certificate was rejected by the provided RemoteCertificateValidationCallback.`，栈帧在
  `SslStream.CompleteHandshake` → `ServerSession.InitSslAsync`（3.1.0 第 1833 行），且 MITM 未收到
  任何 MySQL 握手响应。
- 修复对照场景中 MITM 的 `client_tls_state` 为 `closed_before_handshake_response`：客户端的 .NET
  TLS 栈在证书回调返回 false 后发送 alert 并关闭；Python 服务端 SSL 包装可能已返回（TLS 1.2 时序），
  随后读取握手响应得到 EOF。判定以“未收到握手响应、未转发、真实服务端未认证、无 secret”为准。
- 场景按请求串行执行；`.NET` 探针每次冷启动约 0.3–0.5 秒，16 项断言总耗时约 10–20 秒。
- 真实服务端是协议级 Python 实现（不是 mysqld）；`caching_sha2_password`、MariaDB 零配置 TLS 未覆盖。

## 安全声明

- 本镜像的数据库口令、CA 与证书均为实验用途的固定测试值，**默认口令弱**；HTTP API 无鉴权且能触发
  本地连接与查询。
- 严禁将容器端口暴露到公网或不可信网络；请使用 `-p 127.0.0.1:PORT:8080` 仅绑定回环。
- 镜像内服务只接受容器内回环连接（3306/13306）与 HTTP 8080；不含真实业务数据。

## 边界（这个环境不展示什么）

- 不展示真实 `mysqld` 上的行为；只验证客户端 MySqlConnector 的证书校验时序与握手响应重放。
- 不覆盖 2.4.0–3.0.x 的每个中间版本（实测 2.4.0、3.0.0、3.1.0）。
- 不覆盖跨主机网络、NAT、连接池、并发连接、TLS 1.3 服务端侧状态、`caching_sha2_password`、
  `sha256_password`、`mysql_clear_password`、MariaDB 零配置 TLS 等路径。
- 不展示受害者客户端 `OpenAsync()` 成功的攻击场景：漏洞成立点是攻击者重放后获得已认证会话，
  客户端侧事后报错不影响该结论。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160212 | PASS | 165 | evidence/CVE-2026-160212.pcap | poc/cve-2026-160212.py | REPORT-CVE-2026-160212.md | MySqlConnector 2.4.0 and 3.0.0 VerifyCA/VerifyFull (SslCa=unrelated CA / no SslCa) sent the 89-byte mysql_native_password handshake response over the MITM's untrusted self-signed TLS cert; MITM replayed the exact bytes to the real lab MySQL, got auth OK and read the vault secret; 3.1.0 rejected the cert during TLS handshake with no response sent, no auth, no secret; direct-valid-CA and trusted-MITM relay controls succeeded, wrong-password relay rejected; nonce=RV-fbabb374e7e4fff7c5a8bb32 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
