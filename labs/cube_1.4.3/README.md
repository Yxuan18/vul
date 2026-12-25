# Cube 1.4.3 漏洞复现交付（CVE-2026-158315 / CVE-2026-158314）

Cube Core **1.4.3** 的真实复现环境：官方 `cubejs/cube:v1.4.3` 二进制 + 镜像内嵌 PostgreSQL 15 与示例模型。
单镜像（role=repro），交付 tar 在项目根。

## 1. 交付物

| 文件 | 说明 |
|---|---|
| `cube_1.4.3.tar` | 镜像 tar（`1,416,874,496` 字节，sha256 `c6fb779d39179f43cd065b8941e51019080fdf4355f9aa7d561563c20b07969d`，见 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes`） |
| `MANIFEST.json` | 交付契约（镜像 digest、每条 CVE 的 verdict/poc/pcap/nonce/verified_on） |
| `REPORT-CVE-2026-158315.md` / `REPORT-CVE-2026-158314.md` | 每条漏洞的复现报告与边界 |
| `poc/cve-2026-158315.py` / `poc/cve-2026-158314.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT: ...`） |
| `evidence/CVE-2026-158315.pcap` / `evidence/CVE-2026-158314.pcap` | 真实抓包，内含本次运行 nonce |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | PCAP 校验和与抓包溯源 |

## 2. 导入与启动

```bash
# 校验并导入（不要依赖 .tar.sha256 伴生文件，校验和以 MANIFEST.json 为准）
sha256sum cube_1.4.3.tar          # 应为 c6fb779d39179f43cd065b8941e51019080fdf4355f9aa7d561563c20b07969d
docker load -i cube_1.4.3.tar
docker images                     # 查看导入的镜像名（tag: cube:1.4.3）

# 启动（端口固定映射：14000→Cube HTTP API，15432→PG 兼容 SQL API）
docker run -d --name cube-repro-143 --memory=512m --memory-swap=512m \
    -p 14000:4000 -p 15432:15432 cube:1.4.3

# 就绪探测（约 6-10 秒）
curl -s --noproxy '*' http://127.0.0.1:14000/livez      # {"health":"HEALTH"}
```

- 若改用 `-P` 随机发布端口，每次端口都会变化，请用 `docker port cube-repro-143` 现查；本交付的 PoC
  默认使用 14000/15432，换端口时用 `--target`/`--port`/`--http-port` 指定。
- 容器内进程：PostgreSQL 15（127.0.0.1:5432）+ Cube（4000 HTTP API、15432 PG SQL API）。
- 容器以 root 运行入口脚本，首次启动会初始化并灌入示例数据（`orders`、`hidden_secrets`）。

## 3. 默认凭据与配置（镜像内固定，可用 `-e` 覆盖）

| 用途 | 值 |
|---|---|
| Cube API JWT 签名密钥 `CUBEJS_API_SECRET` | `cube-repro-jwt-secret-2026`（HS256，请求头 `Authorization: Bearer <JWT>`） |
| PG 兼容 SQL API（15432） | 用户 `cube` / 口令 `cube-sql-pass-2026`（注意：超过 1.4.4 的 SQL API 也要求认证；1.4.3 的超长报文在认证前触发） |
| 内部 PostgreSQL | 库 `cube`，用户 `cube` / 口令 `cube`（仅容器内 127.0.0.1:5432） |
| Cube 模式 | `CUBEJS_DEV_MODE=false`（生产模式，JWT 认证）、`CUBEJS_CACHE_AND_QUEUE_DRIVER=memory`（不依赖 Cube Store） |
| 内存/地址空间限制 | 入口脚本 `ulimit -d 2097152`（2 GiB，`CUBE_REPRO_RLIMIT_DATA_KB` 可覆盖，0 关闭）——见 §6 已知现象 |

示例模型：`/cube/conf/model/cubes/Orders.js`（cube `Orders`，源表 `public.orders`）。数据库里另有
`hidden_secrets` 表（**未建模**，不在语义层暴露），用于 CVE-2026-158315 的未授权数据读取证据。

## 4. 一键验证（两条 CVE）

工具包脚本路径用 `$KIT` 表示（本仓库不包含它，按执行环境设置）：

```bash
# CVE-2026-158315：认证用户在 timezone 里注入 SQL（依赖容器存活）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158315.py \
    --target http://127.0.0.1:14000 --cve CVE-2026-158315 \
    --capture-port 14000 --force --update-manifest

# CVE-2026-158314：未认证超长 PG Startup 报文 → 过量分配 → 服务不可用（运行后容器会退出！）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158314.py \
    --target 127.0.0.1 --cve CVE-2026-158314 \
    --capture-port 15432 --update-manifest
```

也可以不带抓包直接跑 PoC：

```bash
python3 poc/cve-2026-158315.py --target http://127.0.0.1:14000
python3 poc/cve-2026-158314.py --target 127.0.0.1 --port 15432 --http-port 14000
```

预期输出：两条均以 `REPRO_VERDICT: PASS ...` 结束。

- 158315：无认证 → 403；认证 + `timezone=UTC` → 200（4 行）；认证 + 注入 timezone → HTTP 400
  `Error: time zone "CUBE-DB-SECRET-9d41f2c7" not recognized`（`hidden_secrets` 的值被回显）；`/cubejs-api/v1/sql`
  dry-run 可见被篡改的生成 SQL。
- 158314：触发前 `/livez` 200、15432 回 `R` 认证请求；发送 64 字节、声明长度 `0xFFFFFFFF` 的 Startup 报文后，
  `docker logs cube-repro-143` 出现 `memory allocation of 4294967291 bytes failed`，容器 `Exited (139)`，
  `/livez` 与 15432 均不再响应。

## 5. 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158315 | PASS | 60 | evidence/CVE-2026-158315.pcap | poc/cve-2026-158315.py | REPORT-CVE-2026-158315.md | authenticated timezone injection altered the generated SQL (AT TIME ZONE '<injected>'), PostgreSQL error echoed hidden_secrets row CUBE-DB-SECRET-9d41f2c7; controls: no-auth 403, hidden cube 400 not found, UTC query 200/4 rows |
| CVE-2026-158314 | PASS | 60 | evidence/CVE-2026-158314.pcap | poc/cve-2026-158314.py | REPORT-CVE-2026-158314.md | single unauthenticated 8-byte-prefixed startup message (declared length 4294967295) killed the Cube process: HTTP /livez and PG SQL API both stopped answering (Cube log: 'memory allocation of 4294967291 bytes failed') |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 6. 已知现象（不是镜像坏了）

- **CVE-2026-158314 的 PoC 会把 Cube 进程打死**（这正是漏洞效果）：容器变成 `Exited (139)`，需要
  `docker run` 重新起容器再测；两条 CVE 请先测 158315 再测 158314（158315 不会杀容器）。
- 入口脚本把 `RLIMIT_DATA` 设为 2 GiB，用来模拟内存受限部署。**原因**：在内存 7 GiB 且
  `vm.overcommit_memory=0` 的宿主机上，4 GiB 的 `vec![0; len]` 分配会被内核惰性放行（实测 Cube 进程
  VmSize 由 2.14 GB 涨到 6.34 GB，但 VmRSS 几乎不变），单条报文不会立刻让服务不可用，只会占住 4 GiB
  虚拟地址空间；设置 2 GiB 上限后，超限分配必然失败，Rust 直接中止进程，效果与公告"可用性影响、程度取决
  于部署资源限制"一致。如需观察"仅过量分配、不崩溃"的原始行为，用
  `docker run -e CUBE_REPRO_RLIMIT_DATA_KB=0 ...` 关闭该上限。
- **CVE-2026-158315 的注入需用不带 `dateRange` 的查询**：1.4.3 里带 `dateRange` 的 REST 查询会在 JS
  侧先触发 `Unknown timezone` 校验（`shared/time.js`），到不了 SQL 生成；不带 `dateRange` 的查询
  （PoC 采用）或 SQL API 等旁路不受该 JS 校验约束。修复版 1.4.5 在查询 schema 与 `BaseQuery` 层统一
  校验，所有路径均返回 `Invalid query format: "timezone" must be a valid IANA time zone`。
- 启动日志会出现 `Warning. Cube Store is not found ...`，这是内存 cache/queue 驱动的正常提示，不影响功能。
- 抓包时 dumpcap 在 `any` 设备上需要约 1–2 秒才真正开始收包；两个 PoC 开头都 sleep 3 秒等待抓包就绪。
- 容器首次启动约 6–10 秒就绪（Postgres 初始化 + Cube 启动）。

## 7. 安全声明

- 镜像内为**固定弱口令/固定 JWT 密钥**（见 §3），仅供离线复现与验证使用；**严禁把端口暴露到公网或
  不可信网络**，也不要在有真实数据的宿主机上长期运行。
- 默认口令与密钥不超过本交付范围；CVE-2026-158314 的 PoC 会主动让服务崩溃，请勿对非授权目标使用。

## 8. 边界（这个环境不展示什么）

- 只验证了 **1.4.3** 这一受影响版本；未在 1.6.x / 1.7.x 分支验证。修复版对照（1.4.5）只在编写报告时
  本地构建/运行过，**未包含在交付 tar 内**。
- 未测试 Tesseract SQL 规划器、MySQL 兼容 SQL API、WebSocket 订阅等其它接口。
- 单容器（Postgres 与 Cube 同容器）是方便的复现封装，与"Cube 多副本 + 外部 Postgres"的生产拓扑不同；
  漏洞代码路径未做模拟或改写（`index.node` 是官方 1.4.3 构建）。
- 未做 NVD/CVE.org 扩展复现（本轮为多 CVE 种子，按规则不扩展：`expand 0 selected (multi-CVE seed)`）。
- 两条 CVE 的详细边界与"没测的部分"见各自 `REPORT-CVE-*.md` §7。

## 9. 交付物自检

```bash
"$KIT/scripts/clean-delivery.sh" .     # 归档非交付物并跑结构门禁；末行应为 CLEAN_DELIVERY: PASS
```
