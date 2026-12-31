# websync 1.0.4 漏洞复现交付

furier/websync ≤ 1.0.4（本交付为上游 git tag `v1.0.4`，commit `be2c8d99880d707a16c458eda2e0ab8c44c98f07`）的漏洞复现镜像与证据。
未改动的上游源码位于构建上下文（交付前已归档到兄弟目录 `<项目>_build/`）；镜像内源码树 `/src` 与 v1.0.4 一致。

## 1. 交付物

| 项 | 值 |
|---|---|
| 镜像（本地名） | `websync:1.0.4`（同镜像亦打配置前缀标签；本文件不写该前缀字面量） |
| 镜像 digest | `sha256:b18e4bb31fde08c27de926727e42b2c949a53777afba478c7f9599293a4eb791` |
| 镜像角色 / 体积 | `repro` / 193,233,121 字节（约 184 MiB） |
| 外部 tar | 位于交付目录**之外**的外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar`），文件名含配置前缀，按 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 校验 |
| tar sha256 | `d62d2f4baba7a65f63d95c380091aa5f6d3c155ee3723ce216aea192c4817b22` |
| tar 字节数 | `198394368` |

外部 tar 的获取：向交付人索取交付目录之外 tar 目录中的 `*-websync-1.0.4.tar`（tar 按约定不放进本交付目录）。
校验（在 tar 目录内执行；文件名以自发现方式给出，避免写入内部前缀字面量）：

```bash
sha256sum *websync-1.0.4.tar   # 应为上面的 tar_sha256
docker load -i *websync-1.0.4.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep 'websync:1.0.4'
```

（`docker load` 后镜像存为 `websync:1.0.4`。）

## 2. 镜像瘦身审计

| 字段 | 值 |
|---|---|
| profile | `repro-rebuild` |
| before_bytes | `321686365`（基准单阶段镜像：`node:22-bookworm-slim` + 运行期依赖，体积 322 MB） |
| after_bytes | `193233121`（最终镜像实测 `docker image inspect --format '{{.Size}}'`） |
| methods | `switch-base-node22-bookworm-slim-to-node22-alpine`, `multi-stage-build`, `omit-dev-dependencies`, `ignore-install-scripts`, `drop-npm-cache-in-build-stage`, `remove-npm-npx-corepack-from-runtime` |
| verified_digest | `sha256:b18e4bb31fde08c27de926727e42b2c949a53777afba478c7f9599293a4eb791` |

瘦身后已重新跑 `verify-image.sh`（VERIFY_IMAGE: PASS）与 `repro-verify.sh`（REPRO_VERIFY: PASS），
`MANIFEST.json` 中 CVE 的 `verified_on` 与 `slimming.verified_digest` 均等于最终镜像 digest。

## 3. 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'websync:1.0.4' | head -1)
docker run -d --name websync-test -p 127.0.0.1:0:3000 "$IMG"   # 宿主随机端口，仅绑定回环
PORT=$(docker port websync-test 3000/tcp | cut -d: -f2)
echo "http://127.0.0.1:$PORT/"
```

- 容器内服务端口：`3000`（`PORT` 环境变量可覆盖）。
- 若改用 `docker run -itdP`：`-P` **每次重建都会重新分配宿主端口**，必须用 `docker port <容器> 3000/tcp` 现查；且 `-P` 会把端口发布到宿主所有接口（见 §7 安全声明）。
- 无数据库、无外部依赖；`wsdata.json` 位于 `/src/wsdata.json`（由 `default.wsdata.json` 初始化，已有 hosts/tasks 为空）。

## 4. 默认凭据

- websync v1.0.4 **无任何认证/口令**：HTTP API 与 Socket.IO 事件对任意连接者开放。无默认账号密码。
- 无需覆盖任何凭据环境变量。

## 5. 一键验证

```bash
curl -s "http://127.0.0.1:$PORT/" | grep -o '<title>[^<]*</title>'   # -> <title>websync</title>
curl -s "http://127.0.0.1:$PORT/api/hosts"                            # -> []  (HTTP 200)
```

服务启动日志（`docker logs websync-test`）应出现 `Express server listening on port 3000 in development mode`。

## 6. 已知现象（不是坏了）

- `docker logs` 里有 Node 弃用告警 `DEP0066 OutgoingMessage.prototype._headers is deprecated`：老版本 express 3.4.3 在 Node 22 上的无害告警，不影响功能。
- Angular SPA 有兜底路由 `app.get('/*')`：**任意不存在的路径都会返回 HTTP 200 的首页 HTML**，而不是 404。验证/探测时请按响应体内容判定，不要只看状态码。
- 镜像内**未安装** `sshpass` 与 `ssh-copy-id`：正常 `sshcopyid` 流程会因此报 `/bin/sh: 1: sshpass: not found`（经 Socket.IO `host.error.<id>` 回传）。这不影响 CVE-2026-162194 的命令注入复现：`child_process.exec` 由 `/bin/sh -c` 解析，分号后的注入命令照常执行（实测写入标记文件）。
- 运行模式为默认 `NODE_ENV=development`（express 静态目录为 `/src/app`，`wsdata.json` 可写）；这是上游 `server.js` 的默认行为。
- 依赖解析：`package.json` 声明 `socket.io: ^1.0.6`，离线安装时 npm 解析为 `1.7.4`（仍为 1.x 兼容版本）；`connect-livereload@0.4.0`（上游 devDependency）因 development 模式运行需要被额外装入。
- 容器以 root 运行（未做降权）；仅用于本地复现。

## 7. 安全声明

- websync 1.0.4 无认证且本镜像复现的是**远程 OS 命令注入**（CVE-2026-162194）。**严禁暴露到公网或不可信网络**，仅限本机/隔离实验网使用。
- 建议按 §3 用 `-p 127.0.0.1:0:3000` 只绑定回环；不要用 `-P` 或 `--network host`（`-P` 会发布到宿主所有接口）。
- 复现实验结束后请 `docker rm -f websync-test`。

## 8. 本环境不展示什么（边界）

- 仅用于证明 CVE-2026-162194 的命令注入（`host` 与 `port` 参数两条路径）。未单独验证 `username` / `password` 参数注入，未使用 WebSocket transport（仅 Engine.IO v3 HTTP long-polling），未评估真实 `ssh-copy-id` 与远端 SSH 的交互。
- 镜像内源码为上游 v1.0.4 原样（未打补丁）；没有修复版本可对比（上游 npm 1.0.x 已 unpublished、GitHub 仓库已 archived）。
- 这是 `repro` 最小复现镜像，不是完整固件/整机仿真，不含原厂部署的 rsync 定时任务等业务数据。

## 9. 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162194 | PASS | 98 | evidence/CVE-2026-162194.pcap | poc/cve-2026-162194.py | REPORT-CVE-2026-162194.md | websync 1.0.4 Socket.IO sshcopyid 事件 host/port 参数注入 shell 命令: host=`127.0.0.1; echo RV-362c5ca3fb6207da902e259d > /src/app/RV-362c5ca3fb6207da902e259d.txt; #` 与 port=`22; echo RV-362c5ca3fb6207da902e259d-port > ...; #` 后 GET /RV-362c5ca3fb6207da902e259d.txt 与 /RV-362c5ca3fb6207da902e259d-port.txt 均返回标记内容(含 nonce)；对照良性 host 时响应不含 nonce |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
