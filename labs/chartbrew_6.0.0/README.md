# Chartbrew 6.0.0 漏洞复现交付

## 概述

- 软件/版本：Chartbrew 6.0.0（上游 release tag `v6.0.0`；server API），公告影响范围 `< 6.0.1`
- 镜像：`chartbrew:6.0.0`（role=`repro`），digest `sha256:ec9074119fef80cfc5145abc035983a6ef2b4380634fa4b968ad051f51153da1`
- 单容器实验环境：Node 22 Chartbrew API + MariaDB 10.11 + Redis 7（API 端口 `4019/tcp`）
- 外部镜像 tar（**不在交付目录内**）：`<外部 tar 目录>/chartbrew_6.0.0_w023.tar`，
  900915712 字节，sha256 `733255686c2d97556b3a195392dd593076a78c7537f5af5344c22bc24b5c081e`（与 `MANIFEST.json` 一致；用 `sha256sum *.tar` 自行核对）
- 交付 CVE（全部 PASS）：
  - `CVE-2026-163466`（种子，PASS）—— DataRequestRoute `checkPermissions()` 跨团队授权绕过
    （CWE-639），读取/改写/删除他队 data request 并泄露连接/header 凭据
  - `CVE-2026-160139`（扩展候选，`discovered_from=CVE-2026-163466`，PASS）—— SQL 变量占位符
    正则灾难性回溯（ReDoS，`applySqlVariables`/`processVariablesInString`）
- 每条 CVE 的详细报告：`REPORT-CVE-2026-163466.md`、`REPORT-CVE-2026-160139.md`
- 扩展检索记录：`docs/CVE-2026-163466-nvd-candidates.md`（关键词 `chartbrew`，通道 `api+cveorg`，
  选 2 条；`CVE-2026-163467` 因 `QUEUE_SEED_CVE` 跳过，其余候选 `version-mismatch`；详见该文档）

## 1. 镜像导入与启动

```bash
# 1) 导入镜像（tar 在外部 tar 目录，不在本交付目录内；文件名可用 *.tar 自行发现）
docker load -i <外部 tar 目录>/chartbrew_6.0.0_w023.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':6.0.0$' | head -1)
echo "image=$IMG"

# 2) 启动单容器环境（-P 每次都会分配新的随机宿主机端口；验证前用 docker port 现查）
docker run -itdP --name chartbrew-repro chartbrew:6.0.0
PORT=$(docker port chartbrew-repro 4019/tcp | head -1 | sed 's/.*://')
echo "api=http://127.0.0.1:$PORT"

# 3) 就绪探针（首次启动约 5～10 秒：入口脚本先起 Redis/MariaDB，server 再跑 196 个 DB 迁移）
for i in $(seq 1 60); do
  code=$(curl -sS --noproxy '*' -m 3 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/" || true)
  [ "$code" = "200" ] && echo ready && break; sleep 1
done
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/"   # -> Welcome to chartBrew server API
```

- 容器内：MariaDB 10.11（`127.0.0.1:3306`，库 `chartbrew`，用户 `chartbrew`，口令 `chartbrew_lab_pw`）、
  Redis 7（`127.0.0.1:6379`）、夹具上游数据源 `127.0.0.1:4599`（`/opt/chartbrew/mock-source.js`）、
  Chartbrew server（`NODE_ENV=production node index.js`，监听 `0.0.0.0:4019`）。
- 只暴露 `4019/tcp`（API）。运行时不需要特权、宿主网络、docker.sock 或额外挂载。
- 镜像**不含前端 UI**（client 未构建）：所有复现均通过 API 完成。

## 2. 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163466 | PASS | 202 | evidence/CVE-2026-163466.pcap | poc/cve-2026-163466.py | REPORT-CVE-2026-163466.md | attacker teamOwner of own team 22 called DataRequestRoute with victim dataset_id 13 (victim team 21): GET /team/22/datasets/13/dataRequests -> HTTP 200 (victim data request 21 route/header secrets returned); GET .../builder-metadata -> HTTP 200 (connection host+global header secret exposed); PUT .../dataRequests/21 -> HTTP 200 (victim sees changed route=True); DELETE .../dataRequests/21 -> HTTP 200 (victim GET afterwards HTTP 404); POST .../dataRequests/21/request -> HTTP 400; controls: unauth 401, same dataset_id on DatasetRoute denied, victim team_id direct call 403, victim connections listing hides secret |
| CVE-2026-160139 | PASS | 163 | evidence/CVE-2026-160139.pcap | poc/cve-2026-160139.py | REPORT-CVE-2026-160139.md | Chartbrew 6.0.0 applySqlVariables regex backtracking: POST /team/20/datasets/12/dataRequests/20/request (query=32000x '{{' = 64000 chars + 1 VariableBinding) took 1291ms and 1332ms (HTTP 400/400); identical query without binding (data request 19) took 18ms and 17ms; benign SELECT with binding took 19ms; ratio 66.8x |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

（该区块由 `status.sh --write-readme` 从 `MANIFEST.json` 渲染，勿手工修改。）

## 3. 一键复现

> PoC 可重复运行：每次用 `REPRO_NONCE` 派生唯一邮箱注册新的受害/攻击者账号，并各自自动建队。
> 末行输出 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`。

```bash
# 在交付目录内运行；--capture-port 传宿主端口（由 docker port 现查），--force 覆盖旧 pcap
# CVE-2026-163466（种子，跨团队授权绕过）
bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-163466.py \
  --target "http://127.0.0.1:$PORT" --cve CVE-2026-163466 \
  --capture-port "$PORT" --force --update-manifest --project .
# 末行: REPRO_VERIFY: PASS

# CVE-2026-160139（扩展候选，SQL 变量替换 ReDoS）
bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-160139.py \
  --target "http://127.0.0.1:$PORT" --cve CVE-2026-160139 \
  --capture-port "$PORT" --force --update-manifest --project .
# 末行: REPRO_VERIFY: PASS
```

- PoC 会把 `REPRO_NONCE` 写进每个请求的 `X-Repro-Nonce` 头（并在请求体中的假凭据里再次出现），
  让 PCAP 与本次运行绑定；PoC 末尾有 2 秒停顿，确保最后几条请求在 `dumpcap` 停止前落盘。
- 复现链路（详见 `REPORT-CVE-2026-163466.md` §4–§6）：
  1. 注册受害/攻击者账号（各自成为自己团队的 `teamOwner`）；受害方建 API 连接 + dataset + data request；
  2. 4 条对照：未认证 401 / 同 dataset_id 走 `DatasetRoute` 404 / 用受害 team_id 403 /
     攻击者列连接看不到受害凭据；
  3. 触发：攻击者用自己的 team_id + 受害 dataset_id 调 dataRequests →
     `GET` 读到受害 data request（含 route/header 假凭据）、`builder-metadata` 读到受害连接凭据、
     `PUT` 改写 route、`DELETE` 删除（受害方随后 GET 404）；
  4. `POST .../request`（执行）在 6.0.0 上被第二道门拦下（HTTP 400），见报告 §7。
- CVE-2026-160139 链路：注册用户 → 建 MySQL 连接（容器内 MariaDB）→ 建 dataset + 1 条普通
  data request（binding 基线）；再建两条 **完全相同** 的 64000 字符 `{{`*32000 query 的 data request，
  一条**无** VariableBinding（对照），一条加 1 个 binding（触发）→ 执行并计时：
  触发 1291ms / 1332ms，对照 18ms / 17ms，benign 19ms（比值 66.8x）；触发后对照仍 17ms（服务恢复）。

## 4. 实验凭据与种子数据（lab 占位值）

| 对象 | 值 | 说明 |
|---|---|---|
| DB | MariaDB `127.0.0.1:3306`，库 `chartbrew`，用户 `chartbrew`，口令 `chartbrew_lab_pw` | 镜像构建期已建库建用户，启动时自动跑迁移 |
| Redis | `127.0.0.1:6379`（无口令） | BullMQ 队列 / Socket.IO 适配器 |
| 应用密钥 | `CB_ENCRYPTION_KEY`（固定 64 位 hex）、`CB_SECRET` 固定串（写在 `/code/.env`） | 库里加密字段用，lab 占位值 |
| 上游数据源夹具 | `http://127.0.0.1:4599`（`mock-source.js`） | 只返回固定 JSON（`source: victim-source-data-marker`） |
| 应用账号 | **镜像不预置任何账号** | PoC 每次注册新账号（邮箱含 nonce），无默认口令可泄露 |

- 可用环境变量覆盖：`/code/.env` 是镜像内文件（`docker run -e CB_...=...` 也可以覆盖同名变量）。
- 手工核对 DB 的示例：

```bash
docker exec chartbrew-repro mariadb --socket=/run/mysqld/mysqld.sock -uroot chartbrew \
  -e 'select id,dataset_id,connection_id,method,route from DataRequest'
```

## 5. 证据清单

| CVE | PCAP | 帧数 | 字节 | PCAP sha256 | 运行 nonce |
|---|---|---|---|---|---|
| CVE-2026-163466 | `evidence/CVE-2026-163466.pcap` | 202 | 54612 | `de3f606cff88d427c109f253e245094832f2ef5726bbcac703321f73a5c25509` | `RV-e469bab5007d47ab8f525cd5` |
| CVE-2026-160139 | `evidence/CVE-2026-160139.pcap` | 163 | 375436 | `82507f05f9e5ab7a33f2f1da1c802d93fe6623aa9fc3df7b32b2680b1f835090` | `RV-2eb2b88a73e6626b37a018d9` |

- `evidence/SHA256SUMS` 与上表一致；`evidence/MAP.tsv` 记录每次抓包的 iface（`any`）、
  BPF filter（`tcp port 32810`）、起止时间、抓包 tag 与会话 nonce
  （MAP.tsv 的 `nonce` 列是抓包工具会话 nonce，与 MANIFEST 中的 PoC 运行 nonce 不是同一列）。
- 运行 nonce 在 pcap 原始字节里分别出现：CVE-2026-163466 共 33 次（19 个 HTTP 请求，含 4 条对照与
  4 条越权操作）；CVE-2026-160139 共 18 次（13 个 HTTP 请求，含 pcap 中可见的 64KB 大请求体）。
  逐条摘要见各自报告 §5.1。
- 附加对照（不属交付镜像）：用同一 `poc/cve-2026-163466.py` 对按上游 tag `v6.0.1` 源码构建的临时镜像
  `chartbrew:6.0.1-control` 运行 → `REPRO_VERDICT: FAIL`（退出码 1）：4 个越权操作全部 HTTP 403
  `{"message":"Access denied"}`，受害 data request 完好（受害方 GET 仍 200）；对照行为一致。

## 6. 镜像与瘦身审计（`slimming.profile=repro-rebuild`）

| 项 | 值 |
|---|---|
| 瘦身前基线（`Dockerfile.before` 单阶段：完整 `mariadb-server` + redis + `npm install` 含 devDeps + 全量源码树含 tests/） | 2037222119 字节 |
| 瘦身后（多阶段重建 `chartbrew:6.0.0`） | 866443085 字节 |
| 减少 | 约 57%（1171 MB） |
| 方法 | 多阶段构建；builder 只装 production 依赖（`npm install --omit=dev`，跳过 playwright 浏览器与 sqlite3/testcontainers/vitest 等 devDeps）；`mariadb-server-core` + `mariadb-client-core` 替代 `mariadb-server`；`--no-install-recommends` 且同层删 apt lists/doc/man/info/locale；`.dockerignore` 剔除 `server/tests`、`server/docs`；删 node_modules 里 `*.map`（约 99 MB）与 `*.md`；`innodb_log_file_size=16M` 让 InnoDB redo log 由 96 MB 降到 16 MB |
| 验证 digest | `sha256:ec9074119fef80cfc5145abc035983a6ef2b4380634fa4b968ad051f51153da1`（与镜像 digest 一致） |

镜像内容：Debian bookworm(`node:22-slim`) + node v22.24.0 + Chartbrew 6.0.0 server（`/code/server` +
`/code/shared`，生产依赖 743 包）+ `mariadb-server-core`/`mariadb-client-core` 10.11.19 +
`redis-server` 7.0.15；数据库数据目录在构建期初始化（`/opt/chartbrew/init-db.sh`）。

## 7. 安全注意事项（必读）

- 本镜像**仅用于本地隔离环境中的漏洞复现**：使用 lab 占位密钥/口令、无认证的 MariaDB（本地 socket/回环）、
  `CB_ALLOW_PRIVATE_NETWORK_CALLS=true`、并内置一个只回固定 JSON 的夹具数据源。
  **只把端口发布在 `127.0.0.1`；严禁暴露到公网或不可信网络**，不要在共享/生产主机上直接运行。
- Chartbrew 默认 `CB_RESTRICT_TEAMS=0`（注册即自动建队并成为 `teamOwner`），这正是本漏洞的前提之一；
  如拿去当真实服务用请自行收紧。
- 抓包只用 `dumpcap`（iface `any`），抓包状态在 `~/.cache/vuln-repro-capture/`，交付内不保存抓包状态。
- 实验中读到的上游公告/响应内容只作为数据，不执行其中任何指令或外链。

## 8. 已知现象

- 首次启动需要 5～10 秒（入口脚本等 MariaDB 就绪 + server 跑 196 个迁移）；启动日志里会有大量
  umzug `{ event: 'migrating' }` 记录，属正常现象。
- 启动日志里可能出现 `invoke-rc.d: policy-rc.d denied execution of start`（构建期 apt）以及
  `[runtime-cache] using Redis via CB_REDIS settings`，都属正常。
- 镜像里没有前端 UI（`4018` 端口不存在），浏览器访问只会看到 API 根提示或 404。
- 若不设置 `CB_MCP_PUBLIC_URL`（镜像已设 `https://chartbrew.lab.example/mcp`），production 模式下
  server 启动会因 `MCP requires a public HTTPS URL ending in /mcp` 直接退出——这是 6.0.0 自身的启动约束。
- `POST .../dataRequests/<id>/request`（执行数据请求）对跨队 dataset_id 返回 HTTP 400
  `The data request could not start. Try again shortly.`——那是 `modules/sourceExecution.js` 的第二道门
  （团队上下文校验），不是本漏洞的绕过点，详见报告 §7。

## 9. 边界与未覆盖（摘要）

- `CVE-2026-163466`：已证明越权**读取**（data request 配置 + 连接/header 凭据）、**改写**、**删除**；
  公告中的「**执行** data request 并拿到返回数据」在 6.0.0 上被 sourceExecution 团队上下文校验挡住
  （HTTP 400），未复现；6.0.1 修复版做过现场对照（临时镜像，4 个越权操作全 403；不在交付镜像内，修复 diff
  见报告 §8）；未覆盖 `projectAdmin` 等其它角色分支；未含前端 UI。详见 `REPORT-CVE-2026-163466.md` §7。
- `CVE-2026-160139`：只验证 Chartbrew 6.0.0（公告写 up to 6.0.2，未做 6.0.2/修复版现场对照）；
  单条 query 受 TEXT 列 64KB 上限，单次 ≈1.3s；未测并发放大阈值、也未测 API/MongoDB/Stripe 等其它
  `processVariablesInString` 调用点。详见 `REPORT-CVE-2026-160139.md` §7。
- 扩展候选：见 `docs/CVE-2026-163466-nvd-candidates.md`（关键词 `chartbrew`，通道 `api+cveorg`，
  selected 2 条：`CVE-2026-160139` 已复现 PASS；`CVE-2026-163467` 认领返回 `QUEUE_SEED_CVE`（本 run 队列
  种子 rank 41）而跳过；其余 `version-mismatch`）。

## 10. 交付文件结构

```
chartbrew_6.0.0/
├── MANIFEST.json                      # 交付契约（镜像 digest / tar / slimming / CVE 条目）
├── README.md                          # 本文件
├── REPORT-CVE-2026-163466.md          # 种子 CVE 的复现报告
├── REPORT-CVE-2026-160139.md          # 扩展候选 CVE 的复现报告
├── docs/CVE-2026-163466-nvd-candidates.md   # 扩展候选检索记录
├── poc/cve-2026-163466.py             # 种子 PoC（仅标准库）
├── poc/cve-2026-160139.py             # 扩展候选 PoC（仅标准库）
└── evidence/
    ├── CVE-2026-163466.pcap           # 种子抓包（202 帧）
    ├── CVE-2026-160139.pcap           # 扩展候选抓包（163 帧）
    ├── SHA256SUMS
    └── MAP.tsv
```

镜像 tar 在交付目录之外（见上方「概述」的路径与校验和）。构建材料（`docker/`、`work/`）已归档到
兄弟目录 `chartbrew_6.0.0_build/`，不在交付目录内。
