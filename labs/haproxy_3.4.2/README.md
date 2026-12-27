# HAProxy 3.4.2 —— CVE-2026-78120 复现环境

最小复现镜像（`role=repro`）：**上游 HAProxy 3.4.2 源码（未打补丁）** + 一个按受影响方式配置的 HTTP
前端（`stick-table type binary` + `http-request track-sc0 req.hdrs_bin,hex,bytes(262143)`）。
send 一条精确构造请求头的 HTTP GET → `req.hdrs_bin` 编码长度 131072 字节 → `hex` 输出 262144
字节灌满 `tune.bufsize=262144` 的 trash chunk → `bytes(262143)` 前移 area 而不递减 size →
`smp_to_stkey()` 以 binary key（262144）做 `memset` 零填充，越界写 262143 字节 → HAProxy 进程
SIGSEGV 退出（入口脚本拉起新进程）。

漏洞报告见 `REPORT-CVE-2026-78120.md`；扩展候选检索记录见 `docs/CVE-2026-78120-nvd-candidates.md`。

## 镜像与 tar

- 镜像：`haproxy:3.4.2-night019`（digest
  `sha256:e18f343eb11d9b2e78038f39a2300702ab2bb887359a9122bed791c030db5912`，体积 91035854 字节）
- 外部 tar（**不在交付目录内**，由交付人放在外部 tar 目录）：`/home/wsl/chat/docker_tar/haproxy_3.4.2_night019.tar`
  - sha256 `e9601f5d9a4b373b540d5a834009316db776676dddb86036a241bf1549e12b19`，94218752 字节
  - 以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准校验：
    ```bash
    sha256sum *.tar        # 与 MANIFEST 的 tar_sha256 比对
    docker load -i *.tar
    docker images | grep '3.4.2-night019'
    ```
- 镜像构建来源：上游 `haproxy-3.4.2.tar.gz`（sha256
  `b1330dbb0d6e6bc4a72c4708a6a9e585579cd1156dfe5763c26305105bc12907`），多阶段编译，
  运行阶段只留 `haproxy` 二进制 + `libssl3 zlib1g libpcre2-8-0` + 配置/入口脚本

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：542703518（单阶段构建：debian bookworm-slim + build-essential/libssl-dev/libpcre2-dev/
  zlib1g-dev/libcrypt-dev 工具链 + 源码树 + 二进制）
- after_bytes：91035854（多阶段：运行阶段只留二进制 + 运行库 + 配置）
- methods：`multi-stage-build`、`debian-bookworm-slim-runtime-base`、`drop-build-toolchain-and-source`、
  `apt-no-install-recommends`、`same-layer-apt-cleanup`、`drop-doc-man-info`、`drop-dpkg-md5sums`、
  `strip-binary`
- 瘦身后在最终镜像（同一 digest）上重跑过 `verify-image.sh` 与 `repro-verify.sh`，
  `slimming.verified_digest` = 镜像 digest

## 启动

```bash
# P 与 P+1 取两个相邻空闲宿主端口（只绑 127.0.0.1）
docker run -d --name haproxy342-night019-repro \
  -p 127.0.0.1:19620:8080 -p 127.0.0.1:19621:9999 haproxy:3.4.2-night019
docker port haproxy342-night019-repro    # 8080->19620, 9999->19621
```

- 容器内 8080 = HTTP 前端（`frontend fe`）：配置见镜像内 `/etc/haproxy/haproxy.cfg`：
  ```
  global
      tune.bufsize 262144
      nbthread 1
      log stdout format raw local0
      stats socket ipv4@0.0.0.0:9999 level admin
  defaults
      mode http
      timeout connect 5s
      timeout client 30s
      timeout server 30s
  frontend fe
      bind :8080
      stick-table type binary len 262144 size 100 expire 60s
      http-request track-sc0 req.hdrs_bin,hex,bytes(262143)
      http-request return status 200 content-type text/plain string "ok\n"
  ```
- 容器内 9999 = HAProxy runtime API（`stats socket ... level admin`，**无认证**）：只用于让宿主侧
  PoC 读 `show info` 的 worker `Pid` / `Uptime_sec` 以判定崩溃重启。
  **该端口是管理接口，必须只绑 `127.0.0.1`；严禁暴露公网或不可信网络。**
- 镜像入口 `/usr/local/bin/entrypoint.sh` 循环拉起 `haproxy -db -f /etc/haproxy/haproxy.cfg`：
  进程退出（如崩溃 139）后打印 `[entrypoint] haproxy exited with code <rc>`，1s 后重启新实例
  （便于观察 Pid 变化与复跑）；收到 SIGTERM/SIGINT 退出。
- 默认凭据：无（无用户名/口令，也无 TLS）；容器以 root 运行只为本地复现，无 `--privileged`/
  `--cap-add`/`--device`/`--network host` 需求。

## 一键验证

```bash
cd /home/wsl/chat/haproxy_3.4.2
KIT=/home/wsl/yixuan_skills/vul/kit
P=19620    # 与启动时一致；P+1 为 9999 的宿主端口（PoC 默认 stats_port = target_port + 1）

# 直接跑 PoC（不抓包）
REPRO_NONCE=RV-localcheck python3 poc/cve-2026-78120.py --target 127.0.0.1:$P
# 末行应为：REPRO_VERDICT: PASS ...

# 完整抓包验证（自动起停 dumpcap、校验 PCAP 含本次 nonce、回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-78120.py \
  --target 127.0.0.1:$P --cve CVE-2026-78120 \
  --capture-port $P --project . --update-manifest --force
# 末行应为：REPRO_VERIFY: PASS
```

PoC 行为：读 runtime API 记基线 worker `Pid` → 对照 A（普通小请求 `X-Fill: aaa` 应 HTTP 200 `ok` 且
Pid 不变）→ 触发（精确构造请求头，`X-Fill` 长度由 PoC 按 SPOE varint 规则求解，使 `req.hdrs_bin`
编码长度恰为 131072）→ 轮询 runtime API 直到读到新的 `Pid`（`Uptime_sec` 很小）→ 重启后普通请求
再次 200 `ok`。nonce 放在 `X-Repro-Nonce` 请求头（PCAP 里可检索）。

## 已知现象（不是坏了）

- **触发请求会先收到 `HTTP/1.1 200 OK` / `ok`**：越界写发生在 track-sc 求值过程中，响应是在之后
  写出的，进程随后（毫秒级）SIGSEGV。判定依据是 **worker `Pid` 变化 + 容器日志 `exit code 139`**，
  不是「请求失败」。
- **崩溃后短时间内连接被拒/无响应**：入口脚本约 1s 后拉起新 haproxy（新 `Pid`，`Uptime_sec` 从 0
  开始）。PoC 会轮询等待，通常 0.5–2s 恢复。
- **`req.hdrs_bin` 长度必须精确到 131072**：多一点会走 `hex` 失败（`data*2 > trash_size`），
  少一点越界写长度不够/不崩。PoC 里按 `smp_fetch_hdrs_bin()` 的 SPOE varint 编码公式求解填充长度；
  若自行改请求头（比如加别的 header）必须重新计算。
- **PoC 默认 stats 端口 = target 端口 + 1**：`docker run -p 127.0.0.1:P:8080 -p 127.0.0.1:$((P+1)):9999`
  时必须相邻；不满足时加 `--stats-port <宿主9999端口>`（用 `docker port` 现查）。
- 容器日志里 HAProxy 以 root 运行会有 `HAProxy was started as root without any 'chroot' directive`
  等警告，属正常现象（本地复现为简化未配置 chroot/user）。
- `evidence/MAP.tsv` 的 `nonce` 列是抓包工具（capture-pcap）自己的 tag nonce；**判定用的运行 nonce
  以 `MANIFEST.json` 的 `nonce` 字段为准**（它在 PCAP 原始字节中可检索到）。

## 安全声明

- runtime API（容器内 9999）**无认证**，仅因复现观测而开启，必须只发布到 `127.0.0.1`；
  **严禁暴露公网或不可信网络**。本镜像无默认口令，但管理口暴露即可被读取 worker 信息/执行管理命令。
- 本镜像故意包含有漏洞的 HAProxy 3.4.2 且配置了触发条件，仅用于离线复现与验证，不要在联网环境运行。

## 这个环境不展示什么（边界）

- 不验证默认 `tune.bufsize=16384` 的普通构建必然崩溃：16KB 配置下越界写仍存在（ASAN 构建已证实），
  但堆布局可能让它只破坏元数据而不立即崩溃；本镜像把 `tune.bufsize` 设为 262144 以换确定性崩溃。
- 不覆盖 CVE 描述里的其它 converter（`ltrim()`、`eth.data`、`eth.src`、`ip.data`、`protobuf`）的
  可触发配置（源码层缺陷同源、3.4.3 一起修复，见 `REPORT-CVE-2026-78120.md` §5.3）。
- 不验证 RCE / 信息泄露（CVE 本身只陈述 DoS）。
- 不包含 OpenShift / OpenStack 组件（依赖这些组件的候选不在本镜像的复现/交付范围内）。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-78120 | PASS | 27 | evidence/CVE-2026-78120.pcap | poc/cve-2026-78120.py | REPORT-CVE-2026-78120.md | HAProxy 3.4.2 OOB write: req.hdrs_bin=131072B -> hex=262144B(trash chunk 262144) -> bytes(262143) 使 area 前移但 size 仍为 262144 -> smp_to_stkey(binary key len 262144) memset 262143 字节零越界；worker pid 10 崩溃重启为 pid 13（uptime=0s）；对照小请求 pid 不变；nonce=RV-41f18ba915c881037282e7c8 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
