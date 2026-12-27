# strongSwan 6.1.0 —— 复现镜像 + CVE-2026-132820 种子与 5 条扩展候选复现交付

本目录是交付根目录：一个 strongSwan **6.1.0**（受影响版本）的漏洞复现镜像（`role=repro`，内置
6.2.0 修复对照），以及种子 CVE-2026-132820 与其 NVD/CVE.org 关键词扩展候选（5 条）的 PoC、抓包
证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 种子报告：`REPORT-CVE-2026-132820.md`；扩展候选报告：`REPORT-CVE-2026-132818.md` /
  `REPORT-CVE-2026-132821.md` / `REPORT-CVE-2026-132817.md` / `REPORT-CVE-2026-132816.md` /
  `REPORT-CVE-2026-132819.md`
- PoC：`poc/cve-2026-1328*.py`；证据：`evidence/CVE-2026-1328*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档（NVD/CVE.org 关键词检索与逐条复现结果）：`docs/CVE-2026-132820-nvd-candidates.md`
- 构建材料（Dockerfile、源码包、PKI 生成脚本、构建日志）归档在兄弟目录 `../strongswan_6.1.0_build/`

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-132820 | PASS | 98 | evidence/CVE-2026-132820.pcap | poc/cve-2026-132820.py | REPORT-CVE-2026-132820.md | strongSwan 6.1.0 libstrongswan maps extension OID 2.5.29.19.1 (DER 551d1301) to OID_BASIC_CONSTRAINTS (50), marks a cert with value SEQUENCE{BOOLEAN TRUE} as X509_CA and accepts the chain leaf->crafted-intermediate->trusted-root (charon_pubkey_auth_accept=true); cA=FALSE and leaf-only controls are rejected; strongSwan 6.2.0 control rejects the same chain (result 0) |
| CVE-2026-132818 | PASS | 70 | evidence/CVE-2026-132818.pcap | poc/cve-2026-132818.py | REPORT-CVE-2026-132818.md | strongSwan 6.1.0 gmp plugin parsed a certificate with a 16384-bit RSA modulus and 32768-bit exponent and blocked 4.58s in the self-signed verification m^e mod n of one unauthenticated request (normal 2048-bit cert: fast); strongSwan 6.2.0 gmp rejects the key immediately (HTTP 422) |
| CVE-2026-132821 | PASS | 10 | evidence/CVE-2026-132821.pcap | poc/cve-2026-132821.py | REPORT-CVE-2026-132821.md | unauthenticated IKEv1 INFORMATIONAL with UNITY_LOAD_BALANCE sent to a half-open 6.1.0 Main Mode SA crashed charon (vici unreachable, no further IKE responses); fixed 6.2.0 ignored the unprotected notify and stayed alive |
| CVE-2026-132817 | PASS | 18 | evidence/CVE-2026-132817.pcap | poc/cve-2026-132817.py | REPORT-CVE-2026-132817.md | unauthenticated IKEv2 INFORMATIONAL with AUTH_LIFETIME notify on an unestablished 6.1.0 IKE_SA (after IKE_SA_INIT, no peer_cfg) crashed charon (vici unreachable, no further IKE responses); control benign notify did not crash 6.1.0; fixed 6.2.0 rejected the request and stayed alive |
| CVE-2026-132816 | PASS | 12 | evidence/CVE-2026-132816.pcap | poc/cve-2026-132816.py | REPORT-CVE-2026-132816.md | unauthenticated IKEv1 non-final fragments (fresh SPIs) made 6.1.0 create 8 leaked IKE_SAs that are not half-open and survive past half_open_timeout (unbounded accumulation from one IP); fixed 6.2.0 registered them as half-open and deleted them after 6s |
| CVE-2026-132819 | PASS | 10 | evidence/CVE-2026-132819.pcap | poc/cve-2026-132819.py | REPORT-CVE-2026-132819.md | crafted HA_IKE_UPDATE (v5) with a 260-byte HA_LOCAL_ID (8-bit len truncated to 4) injected a second HA_IKE_ID for the already checked-out 6.1.0 IKE_SA: HA dispatcher deadlocked in ike_sa_manager checkout, blocking vici list-sas and the half-open delete job (SA never deleted, worker thread stuck); benign HA message control did not deadlock |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 交付镜像 tag：`strongswan:6.1.0-night013`
- digest：`sha256:a1fa23ced6fa65c823fd9a588a9661827697a0cd4771f898c59da585e6a4777b`
- 大小：114,105,139 bytes（未瘦身的构建基线 495,843,753 → 最终 114,105,139；
  `slimming.profile=repro-rebuild`，methods：`multi-stage-build,slim-bookworm-base,drop-build-toolchain-and-sources,no-install-recommends,apt-lists-cleanup`）
- 来源/构成：`debian:bookworm-slim` + 官方源码 `strongswan-6.1.0.tar.bz2`（受影响，安装到 `/usr/local`）
  与 `strongswan-6.2.0.tar.bz2`（已修复对照，安装到 `/opt/swan-6.2.0`），构建时
  `--disable-defaults` + 指定插件（openssl/gmp/pem/pkcs1/pkcs8/x509/pubkey/constraints/aes/sha1/sha2/
  hmac/mgf1/kdf/drbg/random/nonce/revocation/attr/ikev1/**ikev2**/ha/eap-identity/charon/vici/swanctl/
  socket-default/kernel-netlink/resolve）。**未修改任何 strongSwan 源码**。
- 额外组件：
  - `x509authd`（本交付附带的小型 HTTP 服务，分别链接 6.1.0 与 6.2.0 的 libstrongswan），
    用于在 HTTP 请求内触发 libstrongswan 的 X.509 解析与信任链校验（见下文「容器内服务」）。
  - `kernel-stub`（本交付附带的无操作 `kernel-ipsec` 桩插件，源码 `kernel_stub.c` 在构建归档中）：
    容器无 `CAP_NET_ADMIN`，`kernel-netlink` 打不开 `NETLINK_XFRM` 导致 charon 无法启动
    （`unmet dependency: CUSTOM:kernel-ipsec`），故 charon 加载该桩插件以启动并处理 IKE 报文；
    它不安装/查询任何内核 SA/策略。这是**测试夹具**，不是漏洞修复。
  - 两个 charon（6.1.0 与 6.2.0）及 vici/swanctl；启动时由 `/usr/local/bin/entrypoint.sh` 先起 4 个
    `x509authd`，再起 6.1.0 charon（UDP 500/4500，vici 8085），再起 6.2.0 charon（UDP 1500/14500，
    vici 8086），并通过 vici 加载 swanctl 连接 `cand-v1`（IKEv1，PSK，aes256-sha1-modp1024 /
    aes256-sha256-modp2048）与 `cand-v2`（IKEv2，PSK，aes256-sha256-modp2048），
    预共享密钥 `candtestsecret`（仅本地实验用）。
  - 6.1.0 charon 配置（`/etc/strongswan.d/zz-lab.conf`）：`port=500`、`port_nat_t=4500`、
    `half_open_timeout=6`、`plugins.ha { local=0.0.0.0, remote=172.17.0.1, fifo_interface=no,
    monitor=no, resync=no }`、文件日志 `/var/log/charon.log`（`flush_line=yes`）。
    6.2.0 charon 配置（`/opt/swan-6.2.0/etc/strongswan.d/zz-lab.conf`）：`port=1500`、`port_nat_t=14500`、
    `half_open_timeout=6`、日志 `/var/log/charon-fixed.log`（**无 ha 配置**，见「已知现象」）。
  - 测试 PKI：`/etc/x509authd/pki/`（`root.crt` 为两个 daemon 的信任锚；其余为构建期生成的自签测试
    证书与**测试私钥**，仅供本地实验，切勿用于真实环境）。

### 容器内服务

| 容器内端口/协议 | 宿主发布端口 | 说明 |
|---|---|---|
| 8080/tcp | 127.0.0.1:28130 | **漏洞靶标**：strongSwan 6.1.0，`x509authd`（插件：pem x509 pkcs1 **openssl** random nonce constraints；`x509` 排在 `openssl` 前，与 charon 默认顺序一致） |
| 8081/tcp | 127.0.0.1:28131 | 对照：已修复 strongSwan 6.2.0（同插件） |
| 8082/tcp | 127.0.0.1:28132 | strongSwan 6.1.0，RSA 公钥走 **gmp** 插件（CVE-2026-132818 靶标） |
| 8083/tcp | 127.0.0.1:28133 | 对照：strongSwan 6.2.0，RSA 走 gmp 插件 |
| 500/udp、4500/udp | 127.0.0.1:28500、127.0.0.1:28450 | strongSwan 6.1.0 charon（IKEv1+IKEv2 响应方，PSK 连接 `cand-v1`/`cand-v2`） |
| 1500/udp、14500/udp | 127.0.0.1:28501、127.0.0.1:28451 | strongSwan 6.2.0 charon（修复对照；非 500 端口，报文需带 4 字节 Non-ESP 标记，PoC 已处理） |
| 8085/tcp | 127.0.0.1:28185 | 6.1.0 charon 的 vici（`stats`/`list-sas`，用于存活与死锁观测） |
| 8086/tcp | 127.0.0.1:28186 | 6.2.0 charon 的 vici |
| 4510/udp | 127.0.0.1:28510 | 6.1.0 HA 插件同步端口（HA socket 为 connected UDP：容器内 `172.17.0.2:4510 → 172.17.0.1:4510`；CVE-2026-132819 PoC 从宿主 `172.17.0.1:4510` 直发容器 `172.17.0.2:4510`，不经过发布端口） |

`x509authd` 接口：
- `GET /health` → `{"daemon":"x509authd","status":"ok","strongswan_version":"6.1.0","role":"vulnerable","plugins":"...","trust_anchor":"/etc/x509authd/root.crt"}`
- `POST /verify`，请求体为 PEM 证书链（**末级证书在前**，后跟中间证书）。响应 JSON 含每张证书的
  `subject/issuer/flags/ca_flag/ike_compliant`、两两 `issued_by()` 结果、`extension_oid_probe`
  （`asn1_known_oid()` 对 `2.5.29.19.1` 的返回值）、`trust_chain`（`accepted` + 规则表 `SUBJECT_CERT/IM_CERT/CA_CERT`）
  与 `charon_pubkey_auth_accept`。`X-Repro-Nonce` 请求头会被回显在响应 `nonce_echo` 字段。

## 导入镜像

```bash
docker load -i *.tar                      # tar 不在交付目录，由交付人放在外部目录单独提供
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':6\.1\.0-night013$' | head -1)
echo "$IMG"
sha256sum *.tar                           # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker image inspect "$IMG" --format '{{.Id}}'   # 应等于 MANIFEST 的 image.digest
```

## 启动

```bash
IMG=strongswan:6.1.0-night013
docker run -d --name ss132820-night013 \
  -p 127.0.0.1:28130:8080 -p 127.0.0.1:28131:8081 \
  -p 127.0.0.1:28132:8082 -p 127.0.0.1:28133:8083 \
  -p 127.0.0.1:28500:500/udp -p 127.0.0.1:28450:4500/udp \
  -p 127.0.0.1:28501:1500/udp -p 127.0.0.1:28451:14500/udp \
  -p 127.0.0.1:28185:8085 -p 127.0.0.1:28186:8086 \
  -p 127.0.0.1:28510:4510/udp \
  "$IMG"
sleep 2
docker port ss132820-night013             # 确认端口映射
docker logs ss132820-night013 | head      # 应看到 4 行 "x509authd listening on port ..."
docker exec ss132820-night013 sh -c 'tail -5 /var/log/charon.log; tail -5 /var/log/charon-fixed.log'
```

> 端口选择让「8080 漏洞靶标」与「8081 对照」在宿主上相邻（28130/28131），
> 种子 PoC 默认把 `--fixed-target` 推导为「target 端口 + 1」。若用随机端口，请显式传
> `--fixed-target` 或设置环境变量 `FIXED_TARGET`。
>
> **崩溃/死锁型 PoC（CVE-2026-132821 / -132817 / -132819 以及会泄漏 SA 的 -132816）运行前请先
> `docker restart ss132820-night013`**，恢复干净的 6.1.0 charon 状态；同一容器内 6.1.0 charon
> 崩溃或死锁后不会自动重启。

## 一键验证

```bash
# 存活检查
for p in 28130 28131 28132 28133; do curl --noproxy '*' -s http://127.0.0.1:$p/health; echo; done

# 种子 CVE-2026-132820（x509authd HTTP，12 项检查）
python3 poc/cve-2026-132820.py --target http://127.0.0.1:28130

# 扩展候选（均为 PASS，详见各自报告）
python3 poc/cve-2026-132818.py --target http://127.0.0.1:28132          # 超大 RSA 公钥 CPU DoS（x509authd）
docker restart ss132820-night013 && sleep 2
python3 poc/cve-2026-132821.py --target 127.0.0.1:28500                 # IKEv1 未加密 INFORMATIONAL -> charon 崩溃
docker restart ss132820-night013 && sleep 2
python3 poc/cve-2026-132817.py --target 127.0.0.1:28500                 # IKEv2 INFORMATIONAL AUTH_LIFETIME -> charon 崩溃
docker restart ss132820-night013 && sleep 2
python3 poc/cve-2026-132816.py --target 127.0.0.1:28500                 # IKEv1 未完整分片 -> 泄漏永不超时 SA
docker restart ss132820-night013 && sleep 2
python3 poc/cve-2026-132819.py --target 127.0.0.1:28500                 # HA 身份长度截断 -> 属性注入/checkout 死锁
```

每份 PoC 末行输出 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED ...`；一体化验证（自动抓包 + nonce
校验 + MANIFEST 回写）使用 `repro-verify.sh <poc> --target ... --cve <ID> --project . --capture-filter ... --force --update-manifest`，
具体命令见各 `REPORT-CVE-*.md` §4。

## 已知现象（别误以为坏了）

- `x509authd` 是单线程顺序处理请求的极简 HTTP 服务（每次响应后关闭连接），并发请求会排队。
- 它每次请求前会清空 libstrongswan 凭据管理器缓存（`flush_cache`），因此请求之间互不串扰。
- **崩溃型 PoC 会让 6.1.0 charon 退出**（vici 28185 不可达、后续 IKE 无响应）；**死锁型 PoC（132819）**
  会占住 6.1.0 charon 的 worker 线程并使 SA 永不删除；**132816** 会留下泄漏的 IKE_SA。重跑或换
  PoC 前请 `docker restart ss132820-night013`。6.2.0 对照 charon 不受影响。
- **HA 端口固定 4510**：单容器内 6.1.0 与 6.2.0 共用网络命名空间，只有 6.1.0 的 ha 插件被配置
  （6.2.0 日志 `HA config misses local/remote address`，插件列表无 ha），因此 CVE-2026-132819 未做
  6.2.0 实时对照（见其报告 §7）。HA socket 是 connected UDP（`172.17.0.2:4510 → 172.17.0.1:4510`），
  宿主上用 `172.17.0.1:4510` 作源地址直发容器 `172.17.0.2:4510`；Docker 端口发布（用户态代理）会改写
  源端口，故不适用于 HA 测试。
- **6.2.0 charon 监听非标准 UDP 端口 1500/14500**（同一容器只能有一个 500/udp 侦听）：strongSwan 接收端
  把「源端口和目标端口都不是 500」的数据报按 ESP 处理，除非带 4 字节 Non-ESP 标记；PoC 对 28501
  的请求已加标记（响应也带标记，PoC 解析时去掉）。这是 strongSwan 标准行为，不影响 28500（容器 500）。
- vici 绑定在容器内 `0.0.0.0:8085/8086`（必须如此，docker-proxy 从容器 IP 而非回环连接）。
- `half_open_timeout = 6` 秒（镜像配置；strongSwan 默认 180 秒），用于在合理时间内观察半开超时行为；
  不改变任何漏洞语义。
- **`kernel-stub`**：容器无 `CAP_NET_ADMIN`（红线禁止 `--cap-add/--privileged`），`kernel-netlink`
  打不开 `NETLINK_XFRM`，charon 无法启动；镜像内置只提供 `CUSTOM "kernel-ipsec"` 的无操作桩插件使其
  启动。未安装/查询内核 SA/策略，依赖内核 IPsec 的功能（完整 IKE_AUTH + CHILD_SA 安装）在本容器中
  不可用；但 6 条 CVE 的触发路径均不依赖内核 SA。
- 抓包时若在请求结束后立刻停止 dumpcap，可能得到 0 帧；PoC 末尾已留有 flush 等待，手工抓包请在
  请求后稍候再 `stop`。
- 测试 PKI 私钥（`/etc/x509authd/pki/*.key`）与 PSK（`candtestsecret`）在镜像内，只用于本地演示，
  严禁复用。

## 安全声明

- 镜像内服务只应发布到 `127.0.0.1`（如上 `-p 127.0.0.1:...`）。**不要**暴露到公网或不可信网络；
  镜像含测试私钥、PSK 与调试用 HTTP/IKE/HA 接口，没有任何访问控制。
- 复现环境不需要 `--privileged`、`--cap-add`、`--device`、`--network host`，也不需要 docker.sock 挂载。
- CVE-2026-132819 的 PoC 在宿主绑定 `172.17.0.1:4510`（docker0 网关本地地址）作为 UDP 发送源，仅用于
  向本机容器发一个数据包，不修改宿主网络配置、不对外暴露端口。

## 这个环境不展示什么（边界）

- 种子证据走的是 libstrongswan 凭据管理器的信任链校验（与 `libcharon` `pubkey_authenticator` 相同 API），
  **不是**完整 IKEv2 `IKE_AUTH` 握手；`IKE_AUTH` 签名本身未在该 PoC 中验证。
- 扩展候选 132821/132817 只复现未认证阶段的崩溃路径（未测完整认证流程/其它受影响任务）；
  132816 未做内存耗尽压测；132819 的主 PoC/证据链未含 6.2.0 实时对照（6.2.0 ha 未配置，原因见上；
  另在辅助容器中做过 6.2.0 补充实测，见其报告 §7），也未搭建真实双节点 HA 集群。
- PKI 是构建期生成的测试数据；没有模拟真实 CA 的 CSR 签发流程。
- 只测了 6.1.0（受影响）与 6.2.0（修复对照）；未逐一验证 4.x/5.x。
- 详细边界与逐条证据见 `REPORT-CVE-2026-132820.md`（以及扩展候选各自的 `REPORT-CVE-*.md`）。
