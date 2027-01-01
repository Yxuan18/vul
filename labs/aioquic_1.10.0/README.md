# aioquic 1.10.0 漏洞复现交付

## 概述

- 软件/版本：aioquic 1.10.0（PyPI 上游 `aioquic==1.10.0` 原版 wheel；公告影响范围 `< 1.11.0`）
- 镜像：`aioquic:1.10.0`（role=`repro`），digest
  `sha256:a11b2741fa8d4477891a58dc23c1955d6565ca18902e9b9cecedcdcd230b5885`
- 单容器实验环境：`python:3.12-slim` + aioquic 1.10.0 最小 HTTP/3 服务（UDP `4433/udp`，自签证书）
- 外部镜像 tar（**不在交付目录内**）：`<外部 tar 目录>/aioquic_1.10.0.tar`，
  143197696 字节，sha256 `1058c8c3d8e43cf438b880e43829b0e1db3023fb5cf6faf0fe780459c1aebaf1`
  （与 `MANIFEST.json` 的 `image.tar_sha256`/`image.tar_bytes` 一致；镜像体积 138796155 字节）
- 交付 CVE：
  - `CVE-2026-163658`（种子，PASS）—— `QuicStreamReceiver.handle_frame()` 对乱序
    STREAM/CRYPTO 帧偏移做无上限零填充：未认证远端每连接发 1 字节大偏移帧即可强制
    512 KiB–1 MiB 分配（CWE-770）
  - `CVE-2026-163683`（NVD/CVE.org 扩展候选，PASS，discovered_from `CVE-2026-163658`）——
    `QuicConnection._handle_crypto_frame()` 把 CRYPTO 帧数据交给 TLS 时不检查加密层级：
    路径攻击者可把伪造 Initial 包的 CRYPTO（`NewSessionTicket`）拼进服务端 handshake flight，
    让 aioquic 1.10.0 **客户端**存下攻击者选定的 session ticket（CWE-757/CWE-346）
- 详细报告：`REPORT-CVE-2026-163658.md`、`REPORT-CVE-2026-163683.md`
- 扩展检索：`docs/CVE-2026-163658-nvd-candidates.md`（关键词 `aioquic`，通道 `api+cveorg`，
  命中 3 / 候选 2 / 已选 1：`CVE-2026-163683` 本轮已复现 PASS；
  `CVE-2026-152633` 版本不匹配（要求 `< 1.8.0`）未选、未复现）

## 1. 镜像导入与启动

```bash
# 1) 导入镜像（tar 在外部 tar 目录，不在本交付目录内）
docker load -i <外部 tar 目录>/aioquic_1.10.0.tar
docker images | grep 'aioquic.*1.10.0'

# 2) 启动容器（-P 随机分配宿主机 UDP 端口，验证前用 docker port 现查）
docker run -dP --name aioquic-repro aioquic:1.10.0
PORT=$(docker port aioquic-repro 4433/udp | head -1 | sed 's/.*://')
echo "udp=$PORT"
docker logs aioquic-repro   # -> aioquic 1.10.0 HTTP/3 server listening on udp/4433
```

- 容器内 `/app/server.py`：aioquic 1.10.0 的 HTTP/3 服务端（`QuicConnectionProtocol` +
  `H3Connection` + `aioquic.asyncio.serve`，自签证书 `/app/cert.pem`、`/app/key.pem`）。
  - `GET /` → `200 aioquic HTTP/3 demo server`
  - `GET /stats` → JSON 遥测：`aioquic` 版本、`rss_kb`（`/proc/self/status` VmRSS）、
    `rss_peak_kb`、`connections_live`、`connections_total`、`requests`、
    `receiver_buffer_bytes`（活跃连接 QUIC 流接收缓冲区持有字节数）
  - 其它路径 → 404
- 只暴露 `4433/udp`。不需要特权、宿主网络、docker.sock 或额外挂载。
- 该服务是 QUIC（HTTP/3, UDP）协议，**没有 TCP 端口**，常规 HTTP 探针（curl）不适用；交互需用
  aioquic 客户端（PoC 自带）。

### 1.1 `CVE-2026-163683` 的验证环境（runtime launcher，同一镜像 digest）

该 CVE 的受害端是 aioquic **客户端**，用同一镜像起两台容器（默认 bridge 网络），不改镜像：

```bash
# 服务端容器（镜像默认入口，udp/4433）
docker run -d --name w102-aioquic-cand-srv aioquic:1.10.0
SIP=$(docker inspect -f '{{.NetworkSettings.IPAddress}}' w102-aioquic-cand-srv)

# 客户端 harness 容器（runtime launcher；脚本全文见 REPORT-CVE-2026-163683.md §3.1）
docker run -d --name w102-aioquic-cand-cli -p 127.0.0.1:18765:8080 \
  -e SERVER_ADDR=$SIP:4433 \
  -v "/path/to/cand_harness.py:/opt/harness.py:ro" \
  aioquic:1.10.0 python3 /opt/harness.py
```

- `cand_harness.py` 的脚本全文在 `REPORT-CVE-2026-163683.md` §3.1（交付目录只保留文档，脚本按需从
  报告里另存为文件）。
- harness 在容器内提供控制端点 `GET /run?nonce=<nonce>`（宿主 `127.0.0.1:18765`）与一个
  UDP relay（容器内 127.0.0.1:4434，扮演路径攻击者）；每个 `/run` 跑一次无注入对照连接 +
  一次注入伪造 Initial CRYPTO(NewSessionTicket) 的攻击连接，返回两者存下的 session ticket。
- 该 harness 是验证夹具（runtime launcher），不是镜像默认入口；镜像内 aioquic 1.10.0 未改动。
- 修复版对照用临时镜像 `aioquic:1.11.0-control`（**不在交付 MANIFEST 内**），同样起
  srv/cli 两台容器（cli 映射到宿主 `127.0.0.1:18766`），同一 PoC 判 FAIL。

## 2. 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163658 | PASS | 298 | evidence/CVE-2026-163658.pcap | poc/cve-2026-163658.py | REPORT-CVE-2026-163658.md | aioquic 1.10.0: 8 条未认证连接各发 1 个 offset=900KiB 的 1 字节 STREAM 帧 -> 服务端流接收缓冲区 +7372808 字节 (=8x921601)、VmRSS +7980 KiB；顺序 offset=0 对照 +0 字节/+0 KiB；关闭连接后释放 |
| CVE-2026-163683 | PASS | 78 | evidence/CVE-2026-163683.pcap | poc/cve-2026-163683.py | REPORT-CVE-2026-163683.md | aioquic 1.10.0: 路径攻击者把伪造 Initial CRYPTO(NewSessionTicket) 拼进服务端 handshake flight 后，客户端 session_ticket_handler 存下攻击者选定的票据 'FORGED-TICKET-RV-e5ce480636983aef7bdc45a3'；无注入对照 0 张票据；aioquic 1.11.0 对照以 PROTOCOL_VIOLATION 关闭且不存票据 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 3. 快速复现

```bash
# 客户端依赖：PoC 用 aioquic 做 QUIC 握手/发包（标准库没有 QUIC/TLS1.3 栈）
pip install aioquic==1.10.0

# 运行 PoC（REPRO_NONCE 会放进 Initial 包的明文 Token 字段，便于抓包绑定）
REPRO_NONCE=RV-manual-test-0001 python3 poc/cve-2026-163658.py --target 127.0.0.1:$PORT
#   -> [PASS] ... 触发：N 条连接的流接收缓冲区增长到 ~N*900KiB（零填充分配）
#        delta_receiver_buffer_bytes=7372808 (=8x921601)、VmRSS +7980 KiB
#   -> [PASS] 对照：同样 N 条连接的顺序 STREAM 帧（offset=0）不产生大分配: +0 字节/+0 KiB
#   -> REPRO_VERDICT: PASS ...
```

严格控制版本验证（本交付证据的来源）：

```bash
bash <vul-kit>/scripts/repro-verify.sh poc/cve-2026-163658.py \
     --target 127.0.0.1:$PORT --cve CVE-2026-163658 \
     --capture-filter "udp port $PORT" --iface any --update-manifest
```

PoC 做了什么：8 条连接各在本地 bidi 流上只发 1 字节、但 STREAM 帧 offset=900 KiB（921600）；
服务端 `handle_frame()` 执行 `self._buffer += bytearray(gap)` 把接收缓冲补零到该偏移，
每条连接持有 921601 字节直到连接结束。对照为相同 8 条连接但 offset=0。

### 3.1 `CVE-2026-163683` 快速复现

```bash
# 需先按 §1.1 起好 srv + cli 两台容器（cli 控制端点映射到 127.0.0.1:18765）
REPRO_NONCE=RV-manual-test-0002 python3 poc/cve-2026-163683.py --target 127.0.0.1:18765
#   -> [PASS] 对照（无注入）：客户端不存任何 session ticket: injected=False tickets=[]
#   -> [PASS] 触发：注入伪造 Initial CRYPTO NewSessionTicket 被接受: injected=True
#        tickets=['FORGED-TICKET-RV-manual-test-0002']
#   -> REPRO_VERDICT: PASS ...

# 带抓包的严格验证（本交付证据的来源）
bash <vul-kit>/scripts/repro-verify.sh poc/cve-2026-163683.py \
     --target 127.0.0.1:18765 --cve CVE-2026-163683 \
     --capture-filter "udp port 4433" --iface any --update-manifest
```

## 4. 证据

- `evidence/CVE-2026-163658.pcap` —— 298 帧（`udp port <宿主端口>`，iface `any`），sha256
  `133b292b3d1cd094dd5fad855803ba66a661785f17f2c0f2a6206f805ac3bc91`（见 `evidence/SHA256SUMS`）
- nonce `RV-75ddf2e18be0d77377d7e482` 在抓包中可见：QUIC Initial 包的明文 Token 字段
  （`tshark -r evidence/CVE-2026-163658.pcap -Y "quic.token" -T fields -e quic.token`）；
  1-RTT 载荷是加密的，故 nonce 放在包头明文里。
- `evidence/CVE-2026-163683.pcap` —— 78 帧（`udp port 4433`，iface `any`），sha256
  `6ae13e4bf54c775d78dfd196ce48ada9e206d8a29422c510b004845a28004dce`
- nonce `RV-e5ce480636983aef7bdc45a3` 在抓包中可见（客户端 Initial 包 Token 字段；
  `tshark -r evidence/CVE-2026-163683.pcap -Y "quic.token" -T fields -e quic.token`）
- `evidence/MAP.tsv` 记录抓包溯源（接口/过滤器/时间/帧数/sha256）与两次抓包的 nonce。

## 5. 边界说明

- 默认配置即成立：`max_data = max_stream_data = 1048576`（1 MiB），`MAX_PENDING_CRYPTO = 524288`
  （512 KiB）。所以单连接强制分配合计约 512 KiB（CRYPTO 路径）～1 MiB（STREAM 路径），需并发大量
  连接才能耗尽进程内存；本 PoC 只做 8 条连接（~7 MiB）的可重复定量测量。
- PoC 实测 STREAM 帧路径；CRYPTO 帧路径走同一个 `QuicStreamReceiver.handle_frame()`，仅代码级确认
  （1.10.0 有 `MAX_PENDING_CRYPTO` 512 KiB 限制），未单独动态测量。
- `/stats` 的 `receiver_buffer_bytes` 是本复现加的服务端探针（读 aioquic 内部缓冲区长度），
  攻击者不可见；结论同时由 VmRSS（真实进程内存）与修复版对照支撑。
- 对照（不属交付）：同一 PoC 打临时镜像 `aioquic:1.11.0-control`（上游 1.11.0）→
  `REPRO_VERDICT: FAIL`：8 条连接的 `receiver_buffer_bytes` 仅 +8 字节（只存实收字节）、
  VmRSS +540 KiB（仅连接开销）。1.11.0 用有序 `_chunks` 取代 `_buffer`/`_ranges`。
- 未测多 worker/多进程部署形态与大规模并发压测到 OOM 的演示。
- 镜像使用自签证书、`verify_mode=CERT_NONE`（PoC 侧），只用于隔离实验环境；**严禁暴露到公网或
  不可信网络**。
- 扩展检索（NVD/CVE.org）结果见 `docs/CVE-2026-163658-nvd-candidates.md`：已选 1 条
  `CVE-2026-163683` 本轮已复现 PASS；`CVE-2026-152633` 版本不匹配（`< 1.8.0`）未尝试、未建文件。
- `CVE-2026-163683` 的受害者是客户端、攻击者是路径中继，注入包在客户端容器内部发出，
  因此抓包里**看不到伪造的 Initial 包本身**（看到的是客户端↔服务端容器的 QUIC 握手与本次 nonce）；
  票据被存下的事实由 harness 的 JSON 响应（chosen 票据 == 存下的票据）证明。
- `CVE-2026-163683` 未做下游影响演示（会话恢复/0-RTT 被破坏的端到端观察），详见
  `REPORT-CVE-2026-163683.md` §7。
