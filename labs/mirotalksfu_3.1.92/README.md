# MiroTalk SFU 3.1.92 漏洞复现环境（CVE-2026-162528）

MiroTalk SFU v3.1.92（上游提交 `6196d1311afb8b23a308050d8272eef96a6b537a`）漏洞复现镜像，
对应 CVE-2026-162528：`HOST_USER_AUTH=true` + `HOST_USERS_FROM_DB=true` 时 Socket.IO `join`
缺少认证，知道房间名的匿名用户可无 `peer_token` 加入房间（读成员/发聊天/取得媒体能力）。
详见 `REPORT-CVE-2026-162528.md`。

## 交付物与外部 tar

- **镜像 tar 不放在交付目录内**；随交付放在外部 tar 目录，文件名 `mirotalksfu_3.1.92.tar`
  （交付目录外；若与其他 tar 混放，用 `ls *.tar` + 大小匹配自发现）。
- 校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准
  （本包：sha256 `bd1de50a1e75927b665ad1a3b85045cd7cbf8e7cdd041f3f2c0205ac244eebf0`，
  526,706,688 字节）。交付目录内没有 `.tar.sha256` 伴生文件。
- 导入与自发现镜像：

```bash
docker load -i mirotalksfu_3.1.92.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.1.92$' | head -1)
# 校验：sha256sum mirotalksfu_3.1.92.tar 应与 MANIFEST image.tar_sha256 一致
```

- 镜像摘要：digest `sha256:571a51d9720c7450f63c94c90ebb9a30f7a34464de3425e40d66c016e75f1d32`，
  大小 499,929,004 字节（`docker image inspect --format '{{.Id}} {{.Size}}' "$IMG"` 可核对）。
- 瘦身审计（`repro-rebuild`）：before 958,408,439 → after 499,929,004 字节；
  手段 `multi-stage-build, node24-slim-runtime-stage, drop-build-toolchain, drop-virtual-background-static-media`。

## 启动

```bash
# 端口只绑定宿主 127.0.0.1（推荐）
docker run -d --name mirotalksfu-repro -p 127.0.0.1:3110:3010 "$IMG"
# 等就绪（约 5–10 秒）：curl /config 返回 200
for i in $(seq 1 40); do [ "$(curl --noproxy '*' -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:3110/config)" = 200 ] && break; sleep 0.5; done
```

- 镜像 `EXPOSE 3010`。也可用 `docker run -itdP "$IMG"` 由 Docker 随机分配宿主端口（**`-P` 每次重建端口都不同**，
  用 `docker port <容器名> 3010/tcp` 现查；注意 `-P` 会把端口发布到宿主机所有接口，仅限隔离环境）。
- 服务为 HTTP（容器 3010）；上游支持 HTTPS 证书挂载，本镜像未启用。

## 默认配置 / 凭据（复现专用）

镜像默认 ENV（可用 `docker run -e KEY=VALUE` 覆盖）：

| ENV | 值 | 说明 |
|---|---|---|
| `HOST_PROTECTED` | `true` | 开启 host 保护 |
| `HOST_USER_AUTH` | `true` | 要求加入者登录 |
| `HOST_USERS_FROM_DB` | `true` | 账号由 users API 校验 |
| `JWT_SECRET` | `w050-repro-jwt-secret-4f2c9a7d1b6e8f30c5a2d9e7b1f4c8a6` | 复现用 JWT 密钥（≥32 字符） |
| `NODE_ENV` | `production` | — |

`HOST_USERS_FROM_DB=true` 需要 users API（默认端点 `http://localhost:9000/api/v1/...`）。
镜像内置最小 stub `/opt/repro/users-api-stub.js`，由 `/opt/repro/entrypoint.sh` 在后台启动（容器内
localhost:9000），仅用于让合法账号登录；**不是漏洞的一部分**。内置账号：

| 账号 | 口令 | users API 允许的房间 |
|---|---|---|
| `w050host` | `W050-Host-Pass-9f3c` | `*`（可创建房间的已认证 host） |
| `w050guest` | `W050-Guest-Pass-7b21` | `w050only`（仅此房间；用于演示"已认证用户加入未分配房间"） |

> **安全声明**：以上口令与 `JWT_SECRET` 是复现专用弱凭据，镜像仅供隔离实验环境使用，
> **严禁暴露公网或不可信网络**；请只绑定 `127.0.0.1` 并在用完后 `docker rm -f mirotalksfu-repro`。

## 一键验证

```bash
curl --noproxy '*' -sS -o /dev/null -w 'config=%{http_code}\n' http://127.0.0.1:3110/config   # 200
curl --noproxy '*' -sS -o /dev/null -w 'login=%{http_code}\n'  http://127.0.0.1:3110/login    # 200（标题含 "Host Protected login required"）
# 跑 PoC（不需要任何账号；约 1 秒）
python3 poc/cve-2026-162528.py --target http://127.0.0.1:3110
# 末行应为：REPRO_VERDICT: PASS ...
```

带抓包复核（可选）：

```bash
bash kit/scripts/capture-pcap.sh start w050diag --port 3110
REPRO_NONCE=<start 输出的 nonce> python3 poc/cve-2026-162528.py --target http://127.0.0.1:3110
bash kit/scripts/capture-pcap.sh stop w050diag --summary
bash kit/scripts/capture-pcap.sh discard w050diag
```

## 已知现象（不是坏了）

- **限流**：`POST /login` 按用户名限 5 次/15 分钟（超限 HTTP 429 "Too many login attempts"）；
  Socket.IO `createRoom` 与 `GET /createRoomToken` 按 IP 限 10 次/分钟。
  连续多次重跑 PoC 会撞限流，请间隔 ≥ 1 分钟，或 `docker rm -f mirotalksfu-repro` 后重建容器（内存态限流器清零）。
- **只支持 WebSocket 传输**：上游 `app/src/Server.js` 配了 `transports: ['websocket']`，
  对 `/socket.io/?EIO=4&transport=polling` 会回 `{"code":0,"message":"Transport unknown"}`；PoC 已用
  WebSocket 客户端实现。
- **没有 ffmpeg**：上游 Dockerfile 的静态 ffmpeg 阶段在本构建环境被阻断已省略，录制/RTMP/媒体后处理相关功能
  不可用；不影响 Socket.IO join 漏洞复现。
- **根项目 postinstall 被跳过**：上游用 `npx esbuild` 生成的浏览器 bundle 已由仓库内 `public/sfu/` 预构建文件
  提供（也被 `COPY public` 覆盖）；mediasoup worker 仍从源码编译。
- 启动日志里若看到 Node/mediasoup 的普通 info/warn 属正常；启动前 5–10 秒 `/config` 尚未监听属正常。
- 镜像 `docker images` 的体积为 499,929,004 B；因为 node_modules 含 mediasoup 等原生依赖，这是已瘦身后的体积。

## 这个环境不展示什么（边界）

- 不做真实 WebRTC 音视频端到端验证（未跑 ICE/DTLS/SRTP 与浏览器端）；PoC 只验证匿名成员能通过
  `getRouterRtpCapabilities` 进入媒体平面（11 个 codec）。
- 不含真实 MiroTalk users API 服务（用 stub 替代，响应字段与 `response.data.message` 读取一致）。
- 未验证 OIDC 登录、RTMP、录制、`HOST_PROTECTED=false` 组合与 3.1.93 修复版对照。
- 详细边界见 `REPORT-CVE-2026-162528.md` §7。

## 漏洞复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162528 | PASS | 120 | evidence/CVE-2026-162528.pcap | poc/cve-2026-162528.py | REPORT-CVE-2026-162528.md | MiroTalk SFU 3.1.92 (HOST_USER_AUTH=true,HOST_USERS_FROM_DB=true) 匿名 Socket.IO 无 peer_token 加入房间 w050room-RV-99bc9805e8074cfe91b69d85 成功：join 返回房间 JSON（peers=['W050Host', 'W050Attacker'], peersCount=2），可发聊天消息被 host 收到（w050-anon-chat-RV-99bc9805e8074cfe91b69d85），并取得 rtpCapabilities codecs=11；已认证用户 w050guest 也被允许加入未分配房间；对照：伪造 peer_token 的 join 返回 unauthorized |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
