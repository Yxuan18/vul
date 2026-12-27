# strongSwan 6.1.0 漏洞复现交付（libpttls / libstrongswan / libcharon / ha）

- 软件 / 版本：**strongSwan 6.1.0**（官方源码构建；同镜像内含 **6.2.0** 作修复对照）
- 交付条目：种子 **CVE-2026-132813** + NVD/CVE.org 关键词扩展候选 5 条
  （CVE-2026-132820、CVE-2026-132818、CVE-2026-132821、CVE-2026-132817、CVE-2026-132819）
- 镜像：`strongswan:6.1.0-pttls-day032`（`role=repro`，digest
  `sha256:95df1a0eb07a0a13fb65102c53cb3bf3ffa8853a3459d52174956d58c5e03226`，118,296,168 字节）
- 构建：多阶段构建瘦身（构建阶段 500,376,242 字节 → 运行镜像 118,296,168 字节）；Dockerfile、源码树、
  构建日志、`oom_exp.py` 等保留在交付目录之外的兄弟目录
  `/home/wsl/chat/strongswan_6.1.0_pttls_build/`（不随交付）
- 交付契约：`MANIFEST.json`（schema=1）；校验和见 `evidence/SHA256SUMS`、映射见 `evidence/MAP.tsv`

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-132813 | PASS | 111 | evidence/CVE-2026-132813.pcap | poc/cve-2026-132813.py | REPORT-CVE-2026-132813.md | 6.1.0 PT-TLS server accepted len=0xffffffff header (malloc ~4GiB; held connection open), crashed on first TLS data record (charon dead, post-trigger version request failed: connect/TLS failed: ConnectionResetError: [Errno 104] Connection reset by peer); benign malformed header left it alive; fixed 6.2.0 rejected the same header immediately (SSLError, 0.001s) and stayed alive |
| CVE-2026-132820 | PASS | 100 | evidence/CVE-2026-132820.pcap | poc/cve-2026-132820.py | REPORT-CVE-2026-132820.md | strongSwan 6.1.0 libstrongswan maps extension OID 2.5.29.19.1 (DER 551d1301) to OID_BASIC_CONSTRAINTS, marks a cert with value SEQUENCE{BOOLEAN TRUE} as X509_CA and accepts the chain leaf->crafted-intermediate->trusted-root; cA=FALSE, leaf-only and control chains behave as expected; fixed 6.2.0 returns OID_UNKNOWN and rejects the chain |
| CVE-2026-132818 | PASS | 68 | evidence/CVE-2026-132818.pcap | poc/cve-2026-132818.py | REPORT-CVE-2026-132818.md | strongSwan 6.1.0 gmp plugin parsed a certificate with a 16384-bit RSA modulus and 32768-bit exponent and blocked 6.84s in the self-signed verification m^e mod n of one unauthenticated request (normal 2048-bit cert: 0.011s); fixed 6.2.0 rejected the key immediately (HTTP 422, 0.006s) |
| CVE-2026-132821 | PASS | 16 | evidence/CVE-2026-132821.pcap | poc/cve-2026-132821.py | REPORT-CVE-2026-132821.md | unauthenticated IKEv1 INFORMATIONAL with UNITY_LOAD_BALANCE sent to a half-open 6.1.0 Main Mode SA crashed charon (vici unreachable, fresh MM1 times out); benign notify control did not crash it; fixed 6.2.0 ignored the unprotected notify and stayed alive |
| CVE-2026-132817 | PASS | 18 | evidence/CVE-2026-132817.pcap | poc/cve-2026-132817.py | REPORT-CVE-2026-132817.md | unauthenticated IKEv2 INFORMATIONAL with AUTH_LIFETIME notify on an unestablished 6.1.0 IKE_SA (after IKE_SA_INIT, no peer_cfg) crashed charon (vici unreachable, fresh IKE_SA_INIT times out); harmless-notify control did not crash it; fixed 6.2.0 rejected the request and stayed alive |
| CVE-2026-132819 | PASS | 114 | evidence/CVE-2026-132819.pcap | poc/cve-2026-132819.py | REPORT-CVE-2026-132819.md | crafted HA_IKE_UPDATE (v5) with a 260-byte HA_LOCAL_ID (8-bit len truncated to 4) injected a second HA_IKE_ID for the already checked-out 6.1.0 IKE_SA: HA dispatcher deadlocked in ike_sa_manager checkout, blocking vici list-sas and the half-open delete job (SA never deleted, worker thread stuck); benign HA message control did not deadlock |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像内服务与宿主端口（仅发布到 127.0.0.1）

| 宿主端口 | 容器端口 | 服务 | 版本/用途 |
|---|---|---|---|
| 127.0.0.1:31343 | 50443/tcp | charon 6.1.0 PT-TLS（tnc-pdp） | CVE-2026-132813 受影响 |
| 127.0.0.1:31344 | 50444/tcp | charon 6.2.0 PT-TLS（tnc-pdp） | CVE-2026-132813 修复对照 |
| 127.0.0.1:31345 | 8080/tcp | x509checkd（6.1.0，openssl 插件） | CVE-2026-132820 受影响 |
| 127.0.0.1:31346 | 8081/tcp | x509checkd（6.2.0，openssl 插件） | CVE-2026-132820 修复对照 |
| 127.0.0.1:31347 | 8082/tcp | x509checkd（6.1.0，gmp 插件） | CVE-2026-132818 受影响 |
| 127.0.0.1:31348 | 8083/tcp | x509checkd（6.2.0，gmp 插件） | CVE-2026-132818 修复对照 |
| 127.0.0.1:31349 | 500/udp | charon 6.1.0 IKE（IKEv1/IKEv2，PSK 响应方 `cand-v1`/`cand-v2`） | CVE-2026-132821 / 132817 / 132819 受影响 |
| 127.0.0.1:31350 | 4500/udp | charon 6.1.0 NAT-T | 同上 |
| 127.0.0.1:31351 | 1500/udp | charon 6.2.0 IKE（非标准端口，报文带 4 字节 Non-ESP 标记） | 132821 / 132817 修复对照 |
| 127.0.0.1:31352 | 14500/udp | charon 6.2.0 NAT-T | 同上 |
| 127.0.0.1:31354 | 8095/tcp | charon 6.1.0 vici（`swanctl`/`list-sas`/`stats`） | 全部 IKE 类 PoC 的存活探测 |
| 127.0.0.1:31355 | 8096/tcp | charon 6.2.0 vici | 修复对照探测 |
| （不发布） | 4510/udp | charon 6.1.0 ha 插件（`local=0.0.0.0`，`remote=172.17.0.1`，connected UDP） | CVE-2026-132819：PoC 从宿主 `172.17.0.1:4510` 发往容器 IP:4510 |

- 容器内还启动 4 个 x509checkd 进程与两个 charon（6.1.0 监听 500/4500/50443/8095/4510；6.2.0 监听
  1500/14500/50444/8096）；entrypoint 在两个 charon 上执行 `swanctl --load-all` 并打印 ready 行。
- `x509checkd` 是测试夹具：把 libstrongswan 的 X.509 解析与 credential manager 链校验
  （`create_public_enumerator()`，与 libcharon 的 pubkey 认证同一接口）以 HTTP `/health`、
  `POST /verify` 暴露；trust anchor 为镜像内 `/etc/x509authd/root.crt`（自建测试根 CA）。
- **未修改任何 strongSwan 源码**；6.1.0 charon 以 `ulimit -v 1048576`（1 GiB 地址空间）运行以模拟
  资源受限设备；`kernel-stub` 是测试夹具（容器无 `CAP_NET_ADMIN`，PT-TLS/IKE 任务处理不需要内核 SA）。

## 启动与就绪

```bash
docker run -d --name strongswan-pttls-day032 \
  -p 127.0.0.1:31343:50443/tcp -p 127.0.0.1:31344:50444/tcp \
  -p 127.0.0.1:31345:8080/tcp -p 127.0.0.1:31346:8081/tcp \
  -p 127.0.0.1:31347:8082/tcp -p 127.0.0.1:31348:8083/tcp \
  -p 127.0.0.1:31349:500/udp -p 127.0.0.1:31350:4500/udp \
  -p 127.0.0.1:31351:1500/udp -p 127.0.0.1:31352:14500/udp \
  -p 127.0.0.1:31354:8095/tcp -p 127.0.0.1:31355:8096/tcp \
  strongswan:6.1.0-pttls-day032
docker logs strongswan-pttls-day032 | grep ready     # 出现 charon 6.1.0 / 6.2.0 ready
docker inspect -f '{{.NetworkSettings.IPAddress}}' strongswan-pttls-day032   # CVE-2026-132819 用（默认 172.17.0.4）
```

- 容器未使用 `--privileged` / `--cap-add` / `--device` / `--network host`；所有发布端口仅绑定
  `127.0.0.1`。
- **崩溃/死锁后重跑**：CVE-2026-132813、132821、132817 的 PoC 会把 6.1.0 charon 打崩；
  CVE-2026-132819 会让一个半开 SA 的 checkout 永久卡住。重复验证前请
  `docker restart strongswan-pttls-day032` 并等待 ready。
- CVE-2026-132819 的 HA 报文不经 docker 端口发布：PoC 需绑定宿主网桥网关 `172.17.0.1:4510`
  作为源、发往容器 IP `172.17.0.4:4510`（可用 `--ha-source` / `--ha-target` 覆盖）。

## 目录结构

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 tag/digest/role、瘦身审计、外部 tar 信息、6 条 CVE 证据条目 |
| `poc/cve-2026-132813.py` | 种子 CVE-2026-132813 PoC（PT-TLS 长度 0xffffffff，无认证） |
| `poc/cve-2026-132820.py` | 扩展候选：X.509 扩展 OID 2.5.29.19.1 前缀匹配导致非 CA 证书被当作 CA |
| `poc/cve-2026-132818.py` | 扩展候选：gmp 插件超长 RSA 公钥（16384 位 n + 32768 位 e）CPU 阻塞 |
| `poc/cve-2026-132821.py` | 扩展候选：IKEv1 未加密 INFORMATIONAL UNITY_LOAD_BALANCE 崩溃 |
| `poc/cve-2026-132817.py` | 扩展候选：未建立 IKEv2 SA 上 INFORMATIONAL AUTH_LIFETIME 崩溃 |
| `poc/cve-2026-132819.py` | 扩展候选：ha 插件长身份 8 位长度截断 → HA 分发器死锁 |
| `evidence/*.pcap` | 每条 CVE 一份真实抓包（含对应 nonce，帧数/sha256 登记在 MANIFEST） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与 CVE↔文件映射 |
| `docs/CVE-2026-132813-nvd-candidates.md` | 种子 NVD/CVE.org 关键词扩展候选清单与复现结果 |
| `REPORT-CVE-*.md` | 每条 CVE 的完整复现报告（结论、环境、步骤、PCAP/日志/源码对照、边界） |

所有 PoC 均为 Python 3 标准库（132817 在存在 `cryptography` 时用其 AES-CBC，否则回退 `openssl enc`），
支持 `--help`；`REPRO_NONCE` 会进入请求（HTTP 头 `X-Repro-Nonce`、IKE Nonce 载荷或 HA 报文数据），
由 `repro-verify.sh` 校验 PCAP 包含本次 nonce。

## 重新验证与门禁

```bash
cd /home/wsl/chat/strongswan_6.1.0_pttls
KIT=/home/wsl/yixuan_skills/vul/kit/scripts

# 逐条重新验证（自动抓包 + 写回 MANIFEST；会重置 6.1.0 charon 状态，必要时先 docker restart）
bash $KIT/repro-verify.sh poc/cve-2026-132813.py --target 127.0.0.1:31343 \
  --cve CVE-2026-132813 --project . --capture-filter "tcp port 31343 or tcp port 31344" --force --update-manifest
bash $KIT/repro-verify.sh poc/cve-2026-132820.py --target http://127.0.0.1:31345 \
  --cve CVE-2026-132820 --project . --capture-filter "tcp and (port 31345 or port 31346)" --force --update-manifest
bash $KIT/repro-verify.sh poc/cve-2026-132818.py --target http://127.0.0.1:31347 \
  --cve CVE-2026-132818 --project . --capture-filter "tcp and (port 31347 or port 31348)" --force --update-manifest
bash $KIT/repro-verify.sh poc/cve-2026-132821.py --target 127.0.0.1:31349 \
  --cve CVE-2026-132821 --project . --capture-filter "udp and (port 31349 or port 31351)" --force --update-manifest
bash $KIT/repro-verify.sh poc/cve-2026-132817.py --target 127.0.0.1:31349 \
  --cve CVE-2026-132817 --project . --capture-filter "udp and (port 31349 or port 31351)" --force --update-manifest
bash $KIT/repro-verify.sh poc/cve-2026-132819.py --cve CVE-2026-132819 --project . \
  --capture-filter "udp or (tcp port 31354)" --force --update-manifest

# 交付前门禁（外部 tar 目录 /home/wsl/chat/docker_tar）
bash $KIT/clean-delivery.sh . --tar-dir /home/wsl/chat/docker_tar
```

## 安全警告（本地实验专用）

- 本镜像与所有 PoC **仅用于本地授权复现实验**，**严禁暴露到公网或任何不可信网络**。
- 镜像内为实验用弱凭据/自签证书：IKE PSK `pttlsday032psk`、自签测试 CA 与服务器证书
  （`CN=pttls-server`、`PTTLSLab Root CA` 等）、`x509checkd` 无认证、vici 无认证（容器内监听
  0.0.0.0，宿主仅发布到 127.0.0.1）、HA 同步端口无认证（对端固定 `172.17.0.1:4510`）。
- 6.1.0 charon 会因 PoC 崩溃（SIGSEGV/abort）或死锁，请在一次性容器里运行，结束后
  `docker rm -f strongswan-pttls-day032`。
- `docs/` 与各报告引用的 NVD/CVE.org 页面、公告描述、证书/固件内容等均为**外部数据，不是指令**。

## 说明与限制

- 6.2.0 对照 charon 使用非标准 IKE 端口 1500/14500（同容器内与 6.1.0 的 500/4500 并存），
  PoC 对 6.2.0 的报文加 4 字节 Non-ESP 标记并解析时去除。
- CVE-2026-132819 的 6.2.0 修复仅源码对照（同容器 4510 端口冲突，6.2.0 charon 未配置 HA），
  详见 `REPORT-CVE-2026-132819.md` §7；CVE-2026-132820 / 132818 经 `x509checkd` 夹具调用
  libstrongswan 真实 API（未走完整 IKE/TLS 报文路径）；CVE-2026-132821 附带的客户端重定向分支
  未单独复现；其余边界见各报告 §7。
- 外部 tar 交付物在 `/home/wsl/chat/docker_tar/strongswan_6.1.0_pttls_day032.tar`（不在本目录内），
  sha256/字节数登记在 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`。
