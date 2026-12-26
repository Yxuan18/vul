# HAProxy 3.5.0 —— CVE-2026-159626 复现环境

最小复现镜像（`role=repro`）：官方 HAProxy 3.5.0 源码（未打补丁）+ 一个开启客户端证书校验与
`http-request do-ocsp-request` 的 TLS 前端。攻击者出示一张 **serialNumber 长达 60000 字节**的客户端证书，
`ssl_ocsp_create_request_details()` 把编码后的 OCSP 请求直接写进 `tune.bufsize`（16KB）的 trash buffer
越界写约 44KB → worker 进程 SIGSEGV（退出码 139）。

## 镜像与 tar

- 镜像：`haproxy:3.5.0`（digest `sha256:78ebd76561cbc29b6b7a826d82cb68412b9341295472d09951644b978a13bc1d`）
- 外部 tar：`/home/wsl/chat/docker_tar/haproxy_3.5.0.tar`（交付目录之外；`tar_sha256`/`tar_bytes` 以 `MANIFEST.json` 为准）
- 校验与导入：

```bash
sha256sum /home/wsl/chat/docker_tar/haproxy_3.5.0.tar   # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i /home/wsl/chat/docker_tar/haproxy_3.5.0.tar
docker images | grep haproxy                             # 应见 haproxy:3.5.0
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：554368037（单阶段构建：debian:bookworm-slim + build-essential/libssl-dev/libpcre2-dev 工具链 + 6MB 源码包 + 二进制）
- after_bytes：107957726（多阶段构建：运行阶段只留二进制 + `libssl3 zlib1g libpcre2-8-0` + 配置/证书）
- methods：`multi-stage-build`、`slim-base`、`drop-build-toolchain-and-source`、`apt-no-install-recommends`、
  `single-layer-apt-cleanup`、`drop-doc-man-info`、`drop-dpkg-md5sums`
- 瘦身后已在最终镜像（同一 digest）上重跑 `repro-verify.sh`，`slimming.verified_digest` = 镜像 digest

## 启动

```bash
# P 与 P+1 取两个相邻空闲宿主端口（只绑 127.0.0.1）
docker run -d --name haproxy-cve-159626 \
  -p 127.0.0.1:18420:8443 -p 127.0.0.1:18421:9999 haproxy:3.5.0
docker port haproxy-cve-159626
```

- 容器内 8443 = TLS 前端（`frontend fe_ocsp`）：`bind :8443 ssl crt /etc/haproxy/certs/server-full.pem
  ca-file /etc/haproxy/certs/ca.pem verify required` + `http-request do-ocsp-request status-var txn.ocsp_status reason-var txn.ocsp_reason`
  （`global issuers-chain-path /etc/haproxy/issuers` 提供客户端证书 issuer 链，`/etc/haproxy/issuers/ca.pem`）
- 容器内 9999 = HAProxy runtime API（`stats socket ipv4@0.0.0.0:9999 level admin`），只用于让宿主侧 PoC 读
  `show info` 的 worker `Pid`。
  **该端口是管理接口，必须只绑 127.0.0.1；严禁暴露公网或不可信网络。** 镜像内无任何口令/凭据，仅本地复现用。
- 镜像入口 `/usr/local/bin/entrypoint.sh` 循环拉起 `haproxy -W -db -f /etc/haproxy/haproxy.cfg`：
  worker 崩溃后 master 按 exit-on-failure 退出 139，入口 0.3s 后再拉起新实例（便于复跑和观察 Pid 变化）。
- 无 root/特权需求，无 `--privileged`/`--cap-add`/`--device`/`--network host`

## 一键验证

```bash
cd /home/wsl/chat/haproxy_3.5.0
KIT=/home/wsl/yixuan_skills/vul/kit
P=18420    # 与启动时一致（P+1 为 9999 的宿主端口；PoC 默认 stats_port = target_port + 1）

# 直接跑 PoC（不抓包）
REPRO_NONCE=RV-localcheck python3 poc/cve-2026-159626.py --target 127.0.0.1:$P
# 末行应为：REPRO_VERDICT: PASS ...

# 完整抓包验证（自动起停 dumpcap、校验 PCAP 含本次 nonce、回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159626.py \
  --target 127.0.0.1:$P --cve CVE-2026-159626 \
  --capture-port $P --project . --update-manifest --force
```

PoC 行为：先读 worker `Pid` → 对照 A（正常 serial 证书，应 HTTP 200 且 Pid 不变）→ 对照 B（无客户端证书
应被拒）→ 触发（60000 字节 serialNumber 证书）→ 轮询 runtime API：服务失联/重启后出现新 `Pid`（`Uptime_sec` 很小）
→ 崩溃后正常证书恢复可访问。nonce 写进 TLS ClientHello 的明文 SNI（`<nonce>.control/trigger/...example.test`），
PCAP 原始字节可检索。

## 已知现象（不是坏了）

- **PoC 默认 stats 端口 = target 端口 + 1**：`docker run -p 127.0.0.1:P:8443 -p 127.0.0.1:$((P+1)):9999` 时必须
  用相邻端口；不满足时加 `--stats-port <宿主9999端口>`（用 `docker port` 现查）
- **触发连接可能先收到 HTTP 200 再崩**：越界写先破坏堆，进程处理完请求后才 SIGSEGV。判定依据是 worker `Pid`
  变化 + `docker logs` 的 `Current worker (N) exited with code 139 (Segmentation fault)`，不是"连接失败"
- **20000 字节 serialNumber 的证书不会崩**（越界约 3.6KB，堆未立即损坏）；只有足够大的 serial（如 60000 字节，
  DER 证书 60863 字节，仍低于 OpenSSL 默认 `max_cert_list` 100KB）才稳定触发崩溃
- **`do-ocsp-request` 需要 `issuers-chain-path`**：只配 `ca-file` 不配 issuer 链时 `reason=8`
  （unable to get issuer certificate）提前结束，走不到编码阶段
- 对照流的 `ocsp_status=unknown reason=7`（responder 127.0.0.1:8000 不在线）是正常的：正常 serial 的 OCSP 请求
  只有 69 字节，GET base64 发出，连不上 responder 不影响对照判定

## 边界（这个环境不展示什么）

- 不覆盖 `update ssl ocsp-response` CLI 调用点（服务端证书，非远程输入）
- 未测官方 3.5.1 / 3.5.2 发布版（仓库尚无对应 tag）；改用 v3.5.0 源码 + 上游修复 commit 的补丁版镜像做了动态对照（不再崩溃，见报告 §5.3）
- 未测 QUIC / TCP mode 的 `tcp-request content do-ocsp-request` 变体
- 复现用客户端 CA 是镜像构建时生成的测试 CA，不是真实生产 CA
- 未验证其它方式撑大 OCSP 请求（如 issuerNameHash 等）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159626 | PASS | 68 | evidence/CVE-2026-159626.pcap | poc/cve-2026-159626.py | REPORT-CVE-2026-159626.md | HAProxy 3.5.0 do-ocsp-request: client cert with 60000-byte serialNumber -> i2d_OCSP_REQUEST overflows 16KB trash buffer -> worker pid 21 crashed (worker pid changed 21 -> 25) -> restart new pid 25; control normal-serial cert HTTP 200 pid unchanged; nonce=RV-dbee94537be4e5e3e43f5870 |
| CVE-2023-0056 | UNVERIFIED | - | - | poc/cve-2023-0056.py | REPORT-CVE-2023-0056.md | 未能在本环境复现候选 CVE-2023-0056（HAProxy 3.5.0, Version=3.5.0-cf7df90c5e5f）：NVD CPE haproxy:haproxy:- 无版本区间；公告为 2023 年 Red Hat OpenShift HAProxy router 资源耗尽（CWE-400，OpenShift 4.10-4.12），需'认证用户在集群里运行恶意 server'且 HAProxy 以 router 身份连后端；本镜像只有 fe_ocsp 静态 TLS 前端（show stat: frontends=1 backends=0），缺少漏洞前提，未检出崩溃/资源耗尽；nonce=RV-b831509ea7ed041d8b785f23 |
| CVE-2016-2102 | UNVERIFIED | - | - | poc/cve-2016-2102.py | REPORT-CVE-2016-2102.md | 未能在本环境复现候选 CVE-2016-2102（HAProxy 3.5.0, Version=3.5.0-cf7df90c5e5f）：该 CVE 是 openstack-tripleo-image-elements 的 HAProxy stats 无认证部署配置问题（CWE-287），本镜像为上游 HAProxy 3.5.0 无 OpenStack 组件；明文/无证书/带证书 GET /stats 均无 stats 页面（仅静态 client-cert-ok 前端）；宿主 127.0.0.1:18421 的 runtime API 是种子复现用本地观测口（只绑 127.0.0.1，README 已警告），不是 TripleO 的 HTTP stats 页面；nonce=RV-6d056c18693882f16393d83c |

总计 3 条：PASS=1 FAIL=0 UNVERIFIED=2
<!-- STATUS:END -->
