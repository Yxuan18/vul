# upload-server-1 3.0.0 —— CVE-2026-162000 复现环境

本目录是 `upload-server-1` 3.0.0（npm 包）的最小复现环境与交付物，用于验证
**CVE-2026-162000**（`/api/command-executor` 与 `/api/log-watcher` 的 REST/WebSocket 端点缺少
`express-basic-auth` 认证，`--admin` 模式下未认证可注册并执行任意 shell 命令）。

## 交付物与镜像

- 镜像 tag：`upload-server:3.0.0`；digest：`sha256:39a663abd7b0e78a148e4dc579ef6ebe66223f98da926599f9baae52df48739b`
  （与 `MANIFEST.json` 的 `image.digest` 与 `cves[].verified_on` 一致）
- 镜像 tar 不在本目录内，位于交付说明指定的**外部 tar 目录**（默认 sibling `<项目目录>_artifacts`）；
  校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，可在外部目录用
  `sha256sum *.tar` 与 MANIFEST 对比（不要依赖 `.tar.sha256` 伴生文件）：

```bash
# 自行定位外部 tar（不要把 tar 放进本交付目录）
sha256sum <外部tar目录>/*.tar
docker load -i <外部tar目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.0.0$' | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
```

### 瘦身审计摘要（详见 MANIFEST `image.slimming`）

- profile：`repro-rebuild`（多阶段重建，非固件，无 rootfs 约束）
- before_bytes：648252390（单阶段 builder 镜像：含 Python/g++/make 编译工具链与 node_modules）
- after_bytes：296030310（最终镜像：仅保留 `/app` 运行时，去掉编译工具链、`.js.map`、`tail.exe`）
- methods：`multi-stage-build,drop-build-toolchain-from-final,delete-sourcemaps,omit-windows-tail-exe`

## 启动与访问

```bash
# 镜像默认命令：node dist/backend/index.js --admin --port 8090
CID=$(docker run -itdP --name upload-server-repro "$IMG")
PORT=$(docker port upload-server-repro 8090/tcp | head -1 | awk -F: '{print $NF}')
echo "host port: $PORT"     # -P 每次重新分配端口，必须现查；建议映射为 127.0.0.1:PORT:8090
# 访问本机映射端口请加 --noproxy '*'（本机全局代理会劫持 127.0.0.1）
curl --noproxy '*' -sS "http://127.0.0.1:$PORT/api/config"
# 期望返回：{"isInAdminMode":true,"logFile":"upload-server.log"}
```

- 容器内端口：`8090/tcp`；容器内运行用户 `node`（uid 1000），工作目录 `/app`。
- 默认启动参数含 `--admin`（等同上游 `package.json` 的 `start` 脚本 `node dist/backend/index.js -a`）。
- 默认凭据：**无固定口令**。服务每次启动随机生成 Basic 认证凭据并打印到容器标准输出（不写入日志文件），
  用于 `/files/*` 与 `/api/uploader/*` 端点，可用 `docker logs upload-server-repro` 查看：

```
Use following secret as a basic auth credentials to upload files:
<user>:<password>
```

## 一键验证（漏洞复现）

```bash
python3 poc/cve-2026-162000.py --target "http://127.0.0.1:$PORT"
# 末行应为：REPRO_VERDICT: PASS ...
```

PoC 会：对照验证 `/api/uploader/file`、`/files/` 无凭据/错凭据返回 401；然后无凭据访问
`/api/command-executor`（列表/注册/执行/读输出，执行 `id` 并回显 `REPRO_NONCE`）、
`/api/log-watcher`（列表/读 `upload-server.log`、`--admin` 下注册并读 `/etc/passwd`），并完成一次
未认证 WebSocket 握手（101）。抓包证据见 `evidence/CVE-2026-162000.pcap`（272 帧，nonce 绑定见 MANIFEST）。

## 已知现象

- 构建期用 npm override 把 `sqlite@3.0.x` 的子依赖 `sqlite3` 解析为 `5.1.7`（Node 20 下源码编译）；
  上游 2020 年发布用 Node 10 + `sqlite3@4.x`。这不影响认证缺失漏洞与上述取证。
- 镜像中的 `dist/backend/*.js` 与 npm 包 `upload-server-1@3.0.0` 完全一致，仅删除了 `.js.map` 并省略
  Windows 专用 `tail.exe`。
- 启动后 `/api/command-executor` 的命令列表默认为空；PoC 每次以 nonce 派生命令名注册（重跑幂等，
  409 时会回查已有命令）。
- 容器日志里会出现每次 PoC 运行的命令注册/执行记录（预期现象）。
- `upload-server.log` 是相对路径（工作目录 `/app`），日志读取接口的 `absolutePath` 参数用
  `upload-server.log` 即可。

## 安全声明

- 本环境为**漏洞复现专用**，服务以 `--admin` 启动且 command-executor/log-watcher 无认证，
  任何能访问该端口的人都可以执行 shell 命令。**严禁暴露到公网或不可信网络**；`docker run -P`
  会把端口发布到宿主所有接口，请在隔离实验网络中使用，用完 `docker rm -f upload-server-repro`。
- 镜像中的 Basic 凭据每次启动随机生成（弱口令风险低，但仍不得暴露）。

## 本环境不展示什么（边界）

- 只在 **3.0.0** 上验证；公告声称 1 至 3.0.0 均受影响，但 1.x/2.x 未复现。
- 默认运行参数为 `--admin`；`--admin` 关闭（只读）时注册端点不注册，本环境没有展示该模式下的行为。
- WebSocket 只验证未认证握手成功（101），未解析日志推送帧。
- 未验证 TLS 模式、`--insecure` 模式；扩展检索（NVD/CVE.org）`selected=0`，无其他版本/候选复现。

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162000 | PASS | 272 | evidence/CVE-2026-162000.pcap | poc/cve-2026-162000.py | REPORT-CVE-2026-162000.md | unauthenticated /api/command-executor registered+executed arbitrary shell command (output contains uid= and PWNED-RV-4aa85627a98b5183509daf09), read upload-server.log and /etc/passwd, and opened unauthenticated WS; protected /api/uploader still returned 401 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
