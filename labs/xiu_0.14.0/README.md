# Xiu 0.14.0 —— 复现镜像 + CVE-2026-160120 复现交付

本目录是交付根目录：一个 Xiu **0.14.0** 漏洞复现镜像（`role=repro`，单容器内并排运行受影响的 0.14.0
实例、上游修复版 0.15.0 对照实例，以及容器内 lab sink），以及 CVE-2026-160120（CWE-306：HTTP 管理 API
默认监听 `0.0.0.0:8000` 且无认证 → 未认证读取流统计/在线客户端 uuid、`/api/kick_off_client` 断开客户端、
`/api/start_relay_stream` 在 RTSP relay 启用时强制外连）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160120.md`
- PoC：`poc/cve-2026-160120.py`；证据：`evidence/CVE-2026-160120.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160120-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`xiu:0.14.0-day030`
- digest：`sha256:295ebd26440266d0a7d0f2c93f98e719f67066f10f0fef595223ebb4447b23e6`
- 大小：22,226,906 字节（瘦身前原型镜像 71,648,786 字节；`profile=repro-rebuild`）
- 瘦身方法：把原型镜像的 Python 3 alpine 基础 + Python lab sink，改为 `busybox:latest` 基础 +
  busybox `nc`/`httpd` sink（去掉 Python 运行时）；两个 Xiu 静态 musl 二进制通过 `COPY --chmod=755`
  单层拷贝（避免 `RUN chmod` 复制出重复二进制层）；无包管理器、无 apt/pip 缓存。
- 构成：`busybox:latest` + 上游 GitHub Release 的 Xiu 0.14.0 与 0.15.0 静态 musl 二进制
  （`xiu-0.14.0-x86_64-unknown-linux-musl` sha256 `ca2dbb46b96ccd903b080bcd6883d2fbf2a66eb00f096845b742c92f537d966d`；
  `xiu-0.15.0-x86_64-unknown-linux-musl` sha256 `58ce9f88e80ec785dda3f07d51bd3f00caefc5167deaf612bede076eb4732fa7`，
  与 GitHub API 资产 `digest` 一致）+ 配置文件 + entrypoint。构建材料归档在兄弟目录 `xiu_0.14.0_build/`。

### 容器内服务

| 容器内端口 | 进程/配置 | 说明 |
|---|---|---|
| 8000 | Xiu 0.14.0 A（`config-0.14.0-a.toml`，**不写 `[httpapi]`**） | 默认监听 `0.0.0.0:8000`、无认证 —— **受影响靶标**（PoC 的 `--target`） |
| 8002 | Xiu 0.14.0 B（`config-0.14.0-b.toml`） | 管理 API `0.0.0.0:8002` 无认证；`[rtsp] relay_enabled = true`（5545） |
| 8001 | Xiu 0.15.0 C（`config-0.15.0-c.toml`） | 对照：`[api] bind="0.0.0.0"` + `token`，无 token 401 / Bearer 200 |
| 8003 | Xiu 0.15.0 D（`config-0.15.0-d.toml`） | 对照：`[api]` 默认 `bind=127.0.0.1`（无 token），经发布端口不可达 |
| 1935 / 5544 | Xiu 0.14.0 A RTMP / RTSP | PoC 发布 RTSP 流、播放 remux 出的 RTMP 流 |
| 5545 | Xiu 0.14.0 B RTSP | relay 启用实例的 RTSP 端口（PoC 未直接使用） |
| 18554（仅容器内 127.0.0.1） | lab sink TCP（busybox `nc`） | 记录型假 RTSP 对端：保存被强制外连时收到的请求，**不对外发布** |
| 8099 | lab sink HTTP（busybox `httpd`） | `GET /events` 返回 sink 记录；`GET /status` 返回本表摘要 |

## 导入镜像

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^xiu:0\.14\.0-day030$' | head -1)
echo "$IMG"                                    # xiu:0.14.0-day030
sha256sum *.tar                                # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker image inspect xiu:0.14.0-day030 --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照
```

外部 tar 由交付人放在交付目录之外（例如 `docker_tar/` 或默认 sibling 目录），按 `MANIFEST.json` 的
`tar_sha256` / `tar_bytes` 校验；tar 文件名不写进交付文档，用上面的 `*.tar` 自发现即可。

## 启动

```bash
docker run -d --name xiu_0.14.0_day030 \
  -p 127.0.0.1:28000:8000 -p 127.0.0.1:28001:8001 \
  -p 127.0.0.1:28002:8002 -p 127.0.0.1:28003:8003 \
  -p 127.0.0.1:28553:1935 -p 127.0.0.1:28554:5544 \
  -p 127.0.0.1:28099:8099 \
  "$IMG"
# 轮询就绪（约 1–3 秒）
for i in $(seq 1 30); do curl --noproxy '*' -s -m 2 -o /dev/null http://127.0.0.1:28000/api/query_whole_streams && break; sleep 0.3; done
docker port xiu_0.14.0_day030     # 确认端口映射；用 -P 时每次端口都不同，必须现查
```

> **安全警告**：本镜像故意暴露无认证的管理 API，0.15.0 对照的 bearer token 也是实验用弱口令
> （`xiu-fixed-control-token-day030`）。**严禁把本镜像发布到公网或不可信网络**；上面的示例全部只绑定
> 宿主 `127.0.0.1`。使用 `docker run -P` 会把所有 `EXPOSE` 端口发布到宿主所有接口，仅限隔离实验机。

## 一键验证

```bash
# 受影响实例：未认证返回流统计（首次为 data:{}）
curl --noproxy '*' -sS http://127.0.0.1:28000/api/query_whole_streams ; echo

# 修复版对照：无 token -> 401；Bearer -> 200
curl --noproxy '*' -sS -o /dev/null -w 'unauth /api/streams -> %{http_code}\n' http://127.0.0.1:28001/api/streams
curl --noproxy '*' -sS -H 'Authorization: Bearer xiu-fixed-control-token-day030' http://127.0.0.1:28001/api/streams ; echo

# 默认回环对照：经发布端口连接会被重置（0.15.0 默认只绑 127.0.0.1:8003）
curl --noproxy '*' -sS -m 3 http://127.0.0.1:28003/healthz ; echo "rc=$?"

# lab sink 事件日志（初始为空；跑完 PoC 后应出现 OPTIONS rtsp://...）
curl --noproxy '*' -sS http://127.0.0.1:28099/events
```

复现 CVE-2026-160120（PoC 自带全部对照，可重复运行；约 6 秒）：

```bash
python3 poc/cve-2026-160120.py --target http://127.0.0.1:28000
# 末行应为：REPRO_VERDICT: PASS ...
```

一体化抓包 + nonce 绑定 + 校验：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160120.py \
  --project "$PWD" --target http://127.0.0.1:28000 --cve CVE-2026-160120 \
  --capture-filter "tcp portrange 28000-28600" --iface any \
  --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

PoC 的关键步骤（全部是真实协议状态，不是伪造统计）：

1. 对照：0.15.0 C 无 token 401 / Bearer 200 / 无 token kick 401；0.15.0 D 默认回环经发布端口被 RST。
2. 未认证 `GET /` 与 `GET /api/query_whole_streams`（0.14.0 A 默认 `0.0.0.0:8000`）→ 200。
3. RTSP `OPTIONS/ANNOUNCE/SETUP/RECORD` 发布 `<流名含 nonce>`；Xiu 内置 RTMP remuxer 生成
   `rtmp://rtsp/<流名>`，再以最小 RTMP 客户端 `play` 该流。
4. 未认证统计中读到该 RTMP 订阅者 uuid（`subscriber_count:1`）。
5. 未认证 `POST /api/kick_off_client {"uuid": <该 uuid>}` → `ok`；Xiu 立即 `FIN` 关闭该 RTMP TCP 连接，
   统计中订阅者被移除（pcap 帧 133 / 141）。
6. 对照：0.14.0 A（`relay_enabled=false`）发 `start_relay_stream` 后 sink 无记录；
   0.14.0 B（`relay_enabled=true`）未认证发 `start_relay_stream` → sink `/events` 出现
   `OPTIONS rtsp://127.0.0.1:18554/sink_<nonce> RTSP/1.0`（pcap 帧 186）。

## 已知现象 / 非直觉的坑

- **未认证踢客户端后统计计数下溢**：踢掉 RTMP 订阅者后，`query_whole_streams` 里该流
  `subscriber_count` 变成 `18446744073709551615`（`usize` 下溢），但 `subscribers` 已为空。
  原因是踢人触发一次 `UnSubscribe`，被踢会话的播放循环退出时又发了一次。判定请以
  “`subscribers` 不含该 uuid + TCP 连接收到 FIN”为准，不要断言 `subscriber_count == 0`。
- **relay 未启用时 API 也返回成功**：0.14.0 在 `rtsp.relay_enabled=false` 时 `start_relay_stream`
  仍返回 `{"error_code":0,"desp":"succ"}`（事件被 RTMP remuxer 丢弃后按成功返回），但不会发起外连。
  验证外连一定要看 sink 的 `GET /events`（本 PoC 正是这样做的）。
- **RTSP 订阅者与 RTMP 订阅者被踢的表现不同**：RTSP 订阅者被踢后会从流 hub 移除且停止收流，
  但其 RTSP TCP 会话空转不退出；RTMP 订阅者被踢后 TCP 连接立即被服务端关闭。PoC 使用 RTMP 订阅者。
- **RTSP 发布者的 uuid 不在 API 统计里**：0.14.0 的 RTSP 服务器不为发布者上报统计 id（统计里显示
  空/NUL id），所以攻击者不能仅靠 API 读到 RTSP 发布者 uuid；RTMP 订阅者 uuid 则由统计直接给出。
- **RTMP remuxer 自动重发布**：任何 RTSP 发布流都会在内置 RTMP remuxer 下生成 `rtmp://rtsp/<流名>`
  的 RTMP 流（因为本镜像的 A 实例启用了 rtmp），这是 PoC 第 3–5 步的基础；流关闭后会自动清理。
- **sink 只记录第一条 RTSP 请求**：lab sink 的 `nc` 收到请求即关闭连接，不实现 RTSP 应答，
  所以 Xiu 拉流会话在 `OPTIONS` 后报 `net io error: none return` 并结束；它证明“外连已发起”，
  不证明后续媒体拉流。
- **0.15.0 的路径变了**：修复版管理 API 为 `/api/streams`、`/api/streams/{app}/{stream}`（DELETE）、
  `/api/relays/rtsp-pull` 等；旧的 `/api/query_whole_streams` 在带 token 时返回 404，无 token 时先被
  鉴权中间件拦成 401。
- **0.15.0 修复的配置边界**：`bearer_auth` 在 `token` 未配置时直接放行；若显式把 `[api] bind` 改成
  非回环且不设 token，仍会无认证暴露（仅日志告警）。默认配置是 `127.0.0.1`，所以默认安全。
- 容器日志中 Xiu 的 `User-Agent: xiu 0.12.8` 是上游源码里的硬编码常量，与二进制 0.14.0 不一致。

## 这个环境不展示什么（边界）

- 不展示真实远端 RTSP 源的媒体中继；sink 只验收外连发起（`OPTIONS`）。
- 不展示高并发/多流；PoC 单流串行执行。
- 不展示 0.15.0 非默认配置（非回环 + 无 token）的再暴露问题；对照 C 用了显式 token。
- 不展示 RTMP 发布者被踢、Windows/其他架构二进制。
- 详细边界见 `REPORT-CVE-2026-160120.md` §7。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160120 | PASS | 207 | evidence/CVE-2026-160120.pcap | poc/cve-2026-160120.py | REPORT-CVE-2026-160120.md | xiu 0.14.0 default mgmt API (0.0.0.0:8000) unauth GET / 200 and GET /api/query_whole_streams 200 (error_code 0, live client uuid 17983381101900); unauth POST /api/kick_off_client returned 'ok' and closed the playing RTMP client TCP connection (subscriber removed); unauth POST /api/start_relay_stream on rtsp-relay-enabled :8002 made xiu send outbound OPTIONS rtsp://127.0.0.1:18554/sink_RV-420ec1bbbdbc6db829c99707; controls: 0.15.0 fixed 401 without token / 200 with bearer, default-loopback API unreachable via published port, relay-disabled instance made no outbound connection |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
