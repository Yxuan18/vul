# Node-Media-Server 4.4.7 —— 复现镜像 + CVE-2026-160094 / CVE-2026-160095 复现交付

本目录是交付根目录：一个 Node-Media-Server **4.4.7**（npm 包 `node-media-server@4.4.7`）的单容器漏洞复现镜像
（`role=repro`），以及种子 CVE-2026-160094 与扩展候选 CVE-2026-160095 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、瘦身审计、CVE 条目、nonce、PCAP 绑定）
- 复现报告：`REPORT-CVE-2026-160094.md`、`REPORT-CVE-2026-160095.md`
- PoC：`poc/cve-2026-160094.py`、`poc/cve-2026-160095.py`
- 证据：`evidence/CVE-2026-160094.pcap`、`evidence/CVE-2026-160095.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160094-nvd-candidates.md`

## 漏洞一句话

1. **CVE-2026-160094**（CWE-476，CVSS 7.5 HIGH，种子）：Node-Media-Server < 4.4.8 的 WebSocket-FLV
   处理在非法 stream path 下 `FlvSession` 构造函数提前 `close()+return` 而未设置 `this.broadcast`，
   `http_server.js` `handleFlv()` 仍调用 `session.run()` → `onPlay()` 解引用 `this.broadcast.postPlay`
   抛未捕获 `TypeError`，进程退出。单条未认证 WebSocket 升级请求（路径 `/`）即可触发。
2. **CVE-2026-160095**（CWE-248，CVSS 7.5 HIGH，扩展候选，`discovered_from=CVE-2026-160094`）：
   < 4.4.8 的 RTMP 命令解析中，完成握手后发送一条以单个 AMF0 string 类型字节 `0x02` 结尾的命令消息，
   `amf0decString()` 对 1 字节 buffer 执行 `readUInt16BE(1)` 抛未捕获 `RangeError [ERR_BUFFER_OUT_OF_BOUNDS]`，
   进程退出。4.4.8 通过 `setupCrashGuards()`（`uncaughtException` 兜底）而不是解析器边界检查修复。

## 镜像

- 交付镜像 tag：`node-media-server:4.4.7-day041`
- digest：`sha256:b2b2930d5cc6785558ea7b10bee45f7c5b416ae05bbb39b3ea12e57ed765ba01`
- 大小：207,929,905 字节（瘦身前 baseline 258,557,513 → 最终 207,929,905；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`debian-bookworm-slim-runtime-base`、
  `node-runtime-binary-only-copy`、`drop-npm-cli-and-npm-cache`、`apt-no-install-recommends`、
  `same-layer-cleanup`）
- 来源/构成：npm 包 `node-media-server@4.4.7` 原样（未改应用代码）。多阶段构建——builder 用
  `node:22-bookworm-slim` 执行 `npm install --omit=dev`；runtime 用 `debian:bookworm-slim` +
  `libstdc++6` + 从 builder 拷贝的 `/usr/local/bin/node` 与 `/opt/nms/node_modules`（不含 npm CLI/缓存）。
  构建材料与源码比对归档在兄弟目录 `../node-media-server_4.4.7_day041_build/`。
- 运行时：Node.js v22.24.0，非 root 用户 `nms`（uid 1001）。

### 容器内服务与配置

| 项 | 值 |
|---|---|
| 端口 | `8000/tcp` HTTP + WebSocket-FLV + webadmin；`1935/tcp` RTMP |
| 启动命令 | `node /opt/nms/node_modules/node-media-server/bin/app.js -c /etc/nms/config.json` |
| 配置文件 | `/etc/nms/config.json`（合成 lab 配置） |
| 认证 | 默认 `auth.play=false`、`auth.publish=false`（两个漏洞均**不需要认证**）；webadmin/API 管理员 `admin` / `ReproPass2026`（scrypt 哈希存储；JWT 与签名 secret 为固定 lab 占位值） |
| 数据目录 | `/opt/nms/data`（store）、`/opt/nms/record`（录制），归 `nms` 所有 |

默认未启用 HTTPS/RTMPS 监听（未写 `https`/`rtmps` 段），只监听 8000 与 1935。

## 导入镜像

```bash
# tar 位于交付目录之外的外部目录（本机为 /home/wsl/chat/docker_tar/；文件名 node-media-server_4.4.7_day041.tar），
# 不在交付目录内；校验和以 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 为准（无伴生 .sha256 文件）：
cd /home/wsl/chat/docker_tar
sha256sum *.tar   # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i node-media-server_4.4.7_day041.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':4\.4\.7-day041$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name nms-day041 -p 127.0.0.1::8000 -p 127.0.0.1::1935 node-media-server:4.4.7-day041
# -P 亦可（每次重新分配端口，必须 docker port 现查）
HTTP_PORT=$(docker port nms-day041 8000/tcp | head -1 | sed 's/.*://')
RTMP_PORT=$(docker port nms-day041 1935/tcp | head -1 | sed 's/.*://')
```

就绪约 1–2 秒：

```bash
# HTTP 存活探测：200，HTML 标题 "NMS Console"
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$HTTP_PORT/admin/"
# API 需要 JWT 登录（admin / ReproPass2026），本漏洞复现不需要
```

### 复现验证（会崩溃容器，需重新 docker rm -f + 起容器 才能再测）

```bash
# CVE-2026-160094：非法 WebSocket stream path "/" 触发崩溃
REPRO_NONCE=RV-demo-160094 python3 poc/cve-2026-160094.py --target "127.0.0.1:$HTTP_PORT"
docker rm -f nms-day041 && docker run -d --name nms-day041 -p 127.0.0.1::8000 -p 127.0.0.1::1935 node-media-server:4.4.7-day041

# CVE-2026-160095：RTMP 命令 AMF0 尾随 0x02 触发崩溃
HTTP_PORT=$(docker port nms-day041 8000/tcp | head -1 | sed 's/.*://')
RTMP_PORT=$(docker port nms-day041 1935/tcp | head -1 | sed 's/.*://')
REPRO_NONCE=RV-demo-160095 REPRO_HTTP_PORT=$HTTP_PORT python3 poc/cve-2026-160095.py --target "127.0.0.1:$RTMP_PORT"
docker logs nms-day041   # 可看到 TypeError / RangeError 堆栈，容器 Exited (1)
```

完整门禁验证（自动生成 nonce、抓包、归档、校验 PCAP 含 nonce、回写 MANIFEST）：

```bash
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-160094.py \
    --target "127.0.0.1:$HTTP_PORT" --cve CVE-2026-160094 --capture-port "$HTTP_PORT" --update-manifest --project .
```

## 已知现象（预期行为，不是镜像坏了）

- **容器会因一条请求退出**：这是漏洞复现的预期结果。4.4.7 没有 `uncaughtException` 兜底，触发后
  Node 进程以 exit code 1 退出（`docker ps` 显示 Exited (1)），需重新 `docker rm -f` 并启动新容器再测。
- `GET /` 返回 404（仅 `/admin/` 与 `/:app/:name.flv`、`/api/v1` 有路由）；`/api/v1/*` 无 JWT 返回 401。
- 未配置 HTTPS/RTMPS；`bin/config.json` 的默认 HTTPS 证书不参与（镜像使用 `/etc/nms/config.json`）。
- 日志较详细（`logger.level=debug`）。

## 边界（这个环境不展示什么）

- 镜像只包含受影响版本 **4.4.7**，**不包含 4.4.8 修复版本**，因此无法在同一镜像内演示修复前后对比
  （修复差异见各报告的源码分析：4.4.8 增加 `isValid` 检查与 `setupCrashGuards()` 兜底）。
- 仅验证未认证默认配置（`auth.play=false`/`auth.publish=false`）；未测试开启 JWT/签名鉴权后的行为。
- 仅测试 HTTP/WS-FLV（8000）与 RTMP（1935）入口；HTTPS/WSS/RTMPS 入口未在镜像中启用与实测。
- 未枚举其他非法路径/畸形 AMF0 变体；每条 CVE 各自验证了一个确定性单请求触发。
- 已在同一镜像 digest 上动态验证：`repro-verify.sh` 对 CVE-2026-160094（PASS，69 帧 PCAP）与
  CVE-2026-160095（PASS，39 帧 PCAP）均返回 `REPRO_VERIFY: PASS`；PCAP 均含本次 nonce，均有对照组。

## 安全声明

- 镜像内 `admin / ReproPass2026` 与固定 JWT/签名 secret 是**复现用弱凭据**，仅用于隔离实验环境。
- 运行示例只把端口发布到 `127.0.0.1`；`-P` 会发布到宿主所有接口——**严禁暴露公网或不可信网络**。
- 不要给容器 `--privileged`、`--cap-add`、`--device`，不要挂载 `docker.sock` 或宿主敏感路径。
- 两个漏洞均可被单条未认证网络请求触发进程崩溃，请在可控网络中实验，结束后 `docker rm -f nms-day041`。

## 交付文件清单

- `MANIFEST.json` —— 交付契约（镜像 digest/tar 绑定/瘦身审计/两条 CVE 的 nonce、PCAP 绑定）
- `REPORT-CVE-2026-160094.md`、`REPORT-CVE-2026-160095.md` —— 复现报告（含源码定位、PCAP 逐帧摘要、崩溃日志、边界）
- `poc/cve-2026-160094.py`、`poc/cve-2026-160095.py` —— 独立 PoC（末行 `REPRO_VERDICT: ...`）
- `evidence/CVE-2026-160094.pcap`、`evidence/CVE-2026-160095.pcap` —— 抓包证据
- `evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 证据校验与抓包溯源
- `docs/CVE-2026-160094-nvd-candidates.md` —— 扩展检索候选文档与复现结果

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160094 | PASS | 69 | evidence/CVE-2026-160094.pcap | poc/cve-2026-160094.py | REPORT-CVE-2026-160094.md | Node-Media-Server 4.4.7 crash via single unauthenticated WS-FLV upgrade on invalid path '/': pre HTTP /admin/=200 'NMS Console', valid-path WS /live/test.flv upgrade=101 server alive (control), invalid-path WS '/?nonce=RV-ea3a65bd5cc31061f2ff5e18' (X-Repro-Nonce) -> process died, TCP connection refused after 0.20s and HTTP /admin/ request failed; nonce=RV-ea3a65bd5cc31061f2ff5e18 |
| CVE-2026-160095 | PASS | 39 | evidence/CVE-2026-160095.pcap | poc/cve-2026-160095.py | REPORT-CVE-2026-160095.md | Node-Media-Server 4.4.7 RTMP crash via malformed AMF0 invoke (unauthenticated): handshake S0S1S2=3073 bytes; control well-formed AMF0 'ping' + second handshake alive; trigger AMF0 'connect'+string(nonce)+trailing 0x02 -> amf0decString RangeError, process died, RTMP TCP refused after 0.00s and HTTP /admin/ failed; nonce=RV-da419789ef58ac353caddf80 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
