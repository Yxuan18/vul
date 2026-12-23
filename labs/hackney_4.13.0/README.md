# hackney 4.13.0 —— 复现镜像 + 3 条 CVE 复现交付

本目录是交付根目录。包含一个基于 Erlang HTTP 客户端 `hackney` **4.13.0**（漏洞版）与
`hackney` **4.14.0**（修复对照，同一镜像内另一份 rebar3 编译产物）的复现镜像（`role=repro`）与
三条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-150083`（CVSS 3.1 8.2，CWE-407）：`hackney_altsvc:parse_entries/2` 对畸形 Alt-Svc
  头（`!,!,!,...`）二次复杂度解析，每个响应都在 `hackney_conn` 头部处理阶段运行，单响应可阻塞
  连接进程数百毫秒到 1 秒（512 KiB 实测 989 ms vs 4.14.0 24.6 ms，40 倍）。
- `CVE-2026-147783`（CVSS 3.1 8.2，CWE-1325）：`hackney_ws:parse_payload/9` /
  `parse_active_payload/8` 把空 non-final fragment 逐个存入 `frag_buffer` 而不计入
  `max_message_size`，服务端连续发空 continuation 帧即可让 `hackney_ws` 进程内存无界增长
  （150 万帧实测 VM +54.99 MB / 进程 31.26 MB vs 4.14.0 +1.57 MB / 0.01 MB，35 倍）。
- `CVE-2026-141131`（CVSS 3.1 8.2，CWE-770）：`hackney_conn` 不声明/强制 HTTP/2
  `SETTINGS_MAX_HEADER_LIST_SIZE`，decoded response header list 无上限；`join_with_comma/1` 对
  `Alt-Svc` 字段每层复制一次尾部。1500 个相同 `Alt-Svc` 字段（线缆约 5 KiB，HPACK 动态表索引引用，
  解码 3.08 MB header list）实测 4.13.0 阻塞 1727.75 ms、VM +137.53 MB；4.14.0 以
  `{error,{stream_error,protocol_error}}` 拒绝（1 MiB 上限，278.86 ms，+15.71 MB）。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目（title/report/verified_on/nonce/pcap）
- `REPORT-CVE-2026-150083.md`、`REPORT-CVE-2026-147783.md`、`REPORT-CVE-2026-141131.md` —— 漏洞复现报告
- `poc/cve-2026-150083.py`、`poc/cve-2026-147783.py`、`poc/cve-2026-141131.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/*.pcap`（3 个）+ `SHA256SUMS` + `MAP.tsv`
- 顶层 `*.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-150083 | PASS | 30 | evidence/CVE-2026-150083.pcap | poc/cve-2026-150083.py | REPORT-CVE-2026-150083.md | hackney 4.13.0: HTTP/1.1 response with malformed `Alt-Svc: !,!,!,...` header blocked hackney:request by 932 ms at 512 KiB (64K=47.45 ms, 128K=62.51 ms, 256K=245.04 ms, 512K=931.66 ms; 512K/128K ratio 14.9x -> quadratic); same header on hackney 4.14.0 took 26.2 ms (512K/128K 13.36 ms at 256K); 4.13.0/4.14.0 ratio 36x; nonce RV-2031fd176319c16be1ee20b3 echoed by the hostile server |
| CVE-2026-147783 | PASS | 40 | evidence/CVE-2026-147783.pcap | poc/cve-2026-147783.py | REPORT-CVE-2026-147783.md | hackney 4.13.0: WS server sent 1500000 empty non-final fragments (2 B each, never FIN); hackney:ws_recv stayed parked (3000.47 ms, call_timeout) and the hackney_ws process grew to 31.26 MB (VM growth 32.46 MB, proc_heap_words 4096691); identical stream on hackney 4.14.0: VM growth 1.42 MB, process 0.01 MB (ratio 23x); nonce RV-66a478f5ead405a3cf64b828 counted server-side |
| CVE-2026-141131 | PASS | 50 | evidence/CVE-2026-141131.pcap | poc/cve-2026-141131.py | REPORT-CVE-2026-141131.md | hackney 4.13.0 over HTTPS/ALPN h2: response header block of 1500 identical 'Alt-Svc: x*2048' fields (~5 KiB wire via HPACK dynamic table, decoded 3082500 B) blocked hackney:request 1727.75 ms and grew the Erlang VM by 137.53 MB (small-list control 259.58 ms); hackney 4.14.0 rejected the same response in 278.86 ms with {error,{stream_error,protocol_error}} (1 MiB header list limit, growth 15.71 MB); time ratio 6.2x, memory growth ratio 8.8x; nonce RV-e34df4cfbe9f61678cf4b09a echoed |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'hackney:4.13.0' | head -1)
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

## 镜像构成（与上游的差异）

- 基础镜像 `erlang:27-slim`（Debian 12，Erlang/OTP 27，rebar3 3.27.0，经镜像加速器拉取）
  + `python3`、`python3-h2`（HTTP/2 服务端库，仅容器内恶意服务器使用）。
- 上游源码两份（GitHub tag `4.13.0` 与 `4.14.0`），各自 `rebar3 compile`：
  - `/opt/hackney-4.13.0`（漏洞版，`_build/default/lib` 含 hackney 及 quic/h2/webtransport/idna/
    mimerl/certifi/parse_trans/ssl_verify_fun 依赖）
  - `/opt/hackney-4.14.0`（修复对照）
- 构建材料归档在兄弟目录 `_build/docker/`（`Dockerfile`、`app.py`、`alt_probe.escript`、
  `ws_probe.escript`、`h2_probe.escript`、`cert.pem`/`key.pem`、`start.sh`、`src-4.13.0/`、`src-4.14.0/`）。
- `/app/start.sh` 启动 `/app/app.py`（Python 3）：
  - `:9100` 恶意 HTTP/1.1 服务器：`200` + `Alt-Svc: !,!,!,...`（长度由 `?size=` 决定，最大
    512 KiB，低于 hackney 默认 1 MiB 头上限）+ `X-Repro-Nonce-Echo` + body 含 nonce
  - `:9101` 恶意 WebSocket 服务器：标准握手（`Sec-WebSocket-Accept`），然后发 `0x01 0x00`
    + N-1 个 `0x00 0x00` 空 non-final 帧，永不发 FIN
  - `:9102` 恶意 HTTP/2 服务器（TLS + ALPN h2，自签证书，`python3-h2`）：响应带 N 个相同
    `Alt-Svc: x*V` 字段（HPACK 动态表一条 + 索引引用），body 含 nonce
  - `:8080`（宿主 `127.0.0.1:18020`）控制 API：
    - `GET /health` → `{ok, versions, stats}`（含按 nonce 统计的 `alt_requests` / `ws_frames`）
    - `GET /run/altsvc?version=4.13.0&sizes=65536,131072,262144,524288&nonce=...`
      → 以 `ERL_LIBS` 指向该版本编译产物运行 `escript`，对恶意服务器按大小逐个 `hackney:request/5`，
      返回 `RESULT size=.. req_ms=.. status=.. body_len=.. echo=..` 行
    - `GET /run/ws?version=4.13.0&frames=1500000&nonce=...`
      → `hackney:ws_connect/2` + `hackney:ws_recv/2`，采样 `erlang:memory(total)` 与
      `process_info(WsPid, memory)`，返回 `RESULT ... vm_growth_mb=.. proc_mem_mb=.. recv_res=..`
    - `GET /run/h2?version=4.13.0&fields=1500&vlen=2048&nonce=...`
      → 一次 HTTPS/ALPN h2 的 `hackney:request/5` + 内存采样，返回
      `RESULT fields=.. req_ms=.. status=.. echo=.. vm_growth_mb=.. err=..`

## 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'hackney:4.13.0' | head -1)
docker run -d --name hackney_repro -p 127.0.0.1:18020:8080 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18020/health
```

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST，两条 CVE 串行）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-150083.py --project "$PWD" \
    --target http://127.0.0.1:18020 --cve CVE-2026-150083 \
    --capture-port 18020 --iface lo --update-manifest
bash <kit>/scripts/repro-verify.sh poc/cve-2026-147783.py --project "$PWD" \
    --target http://127.0.0.1:18020 --cve CVE-2026-147783 \
    --capture-port 18020 --iface lo --update-manifest
bash <kit>/scripts/repro-verify.sh poc/cve-2026-141131.py --project "$PWD" \
    --target http://127.0.0.1:18020 --cve CVE-2026-141131 \
    --capture-port 18020 --iface lo --update-manifest
```

访问宿主机映射端口务必带 `--noproxy '*'`（PoC 已显式禁用代理）。

## 默认凭据

**无凭据体系** —— 镜像里没有真实用户、口令或密钥，控制 API 与恶意服务器均不需要认证；这也是漏洞
适用面（任何用 hackney 请求不可信服务器 / 连接不可信 WebSocket 的客户端都受影响）。

## 已知现象（非缺陷）

1. **`/run/altsvc` 在 4.13.0 上 512 KiB 耗时约 1 秒、4.14.0 约 25 ms**：这是漏洞本身（CPU 二次复杂度）；
   同机不同 CPU 会有波动，PoC 阈值设为 ≥ 300 ms（漏洞版）/ ≤ 100 ms（修复版）/ 比值 ≥ 5。
2. **`/run/ws` 两边 `recv_res` 都是 `call_timeout`**：服务端永不发 FIN，`ws_recv` 本来就该等不到
   完整消息（"应用收不到消息"），差异在内存：4.13.0 VM 涨 ~32 MB、进程 31 MB；4.14.0 仅 1.4 MB/0.01 MB。
   **`/run/h2` 在 4.14.0 返回 `{error,{stream_error,protocol_error}}`**：1 MiB header list 上限
   生效，是修复后的预期行为；4.13.0 则完成请求（200）但阻塞 1.7 s、内存 +138 MB。
3. **1 MiB 的 Alt-Svc 头两边都返回 `headers_too_large`**：hackney 默认 `max_header_size` 约 1 MiB，
   所以 PoC 取 512 KiB 为上限内的最大可控点。
4. **抓包只覆盖宿主 ↔ 控制 API（端口 18020）**：容器内 escript ↔ 恶意服务器的流量在容器 loopback，
   宿主抓不到；nonce 由 API 请求携带并可回显/服务端计数交叉验证。
5. **容器以 root 运行**（erlang 官方镜像默认）。

## 安全声明（必读）

该镜像演示三个针对 hackney 客户端的 DoS 缺陷：恶意 HTTP 服务器可拖慢客户端，恶意 WebSocket
服务器可让客户端内存无界增长。`-P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验网络使用，
严禁暴露公网、办公网或任何不可信网络。** 本 README 的启动命令已把端口绑定在 `127.0.0.1`。用完及时
`docker rm -f hackney_repro`。

## 这个交付不展示什么（边界）

- 不展示 h2c（明文 HTTP/2）/HTTP/3 路径，也不做多响应累积 OOM（CVE-2026-141131 只测单响应 1500 字段）。
- 不展示 `active=true` WebSocket 路径、`wss://` TLS 路径，也不做真实 OOM 触发。
- 不展示历史中间版本（只实测 4.13.0 与 4.14.0），也不覆盖 OTP 27 之外版本。
- 不展示多连接/并发放大的持续 DoS（均单请求/单连接 + 有限规模）。
- 不展示容器逃逸或宿主影响。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-150083.md`、`REPORT-CVE-2026-147783.md`、`REPORT-CVE-2026-141131.md` —— 漏洞复现报告
- `poc/cve-2026-150083.py`、`poc/cve-2026-147783.py`、`poc/cve-2026-141131.py` —— 可独立运行的 PoC
- `evidence/*.pcap` + `SHA256SUMS` + `MAP.tsv`
- 顶层 `*.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
- 构建材料在兄弟目录 `hackney_4.13.0_build/`
