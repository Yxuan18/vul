# Tianji 2.1.0 —— 复现镜像 + 漏洞复现交付（种子 CVE-2026-159418 + 扩展候选）

本目录是交付根目录。包含一个自包含的 **Tianji 2.1.0（漏洞版）+ 2.1.1（修复对照）** 复现镜像
（role = `repro`，从上游源码 `msgbyte/tianji` v2.1.0 / v2.1.1 构建）和三条漏洞的复现三件套：

| CVE | 结论 | 来源 | 一句话 |
|---|---|---|---|
| CVE-2026-159418 | PASS | 种子（用户指定） | 2.1.0 监控自定义脚本 `request()` 无 URL 校验 → SSRF 读回容器回环里的「元数据」服务 |
| CVE-2026-159638 | PASS | NVD/CVE.org 扩展（`docs/CVE-2026-159418-nvd-candidates.md`） | 2.1.0 `worker.execute` 用 `workspaceProcedure` → 只读成员可执行他人保存的函数 Worker |
| CVE-2026-142323 | PASS | NVD/CVE.org 扩展（同上） | 2.1.0 LemonSqueezy webhook 的 HMAC 密钥默认空串 → 未认证伪造事件篡改工作区档位 |

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、瘦身审计、三条 CVE 条目（nonce / pcap sha256 / 帧数 / verified_on）
- `REPORT-CVE-2026-159418.md`、`REPORT-CVE-2026-159638.md`、`REPORT-CVE-2026-142323.md` —— 逐条复现报告
- `poc/cve-2026-159418.py`、`poc/cve-2026-159638.py`、`poc/cve-2026-142323.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-*.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv`
- `docs/CVE-2026-159418-nvd-candidates.md` —— NVD / CVE.org 关键词扩展检索候选与结果

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159418 | PASS | 104 | evidence/CVE-2026-159418.pcap | poc/cve-2026-159418.py | REPORT-CVE-2026-159418.md | Tianji 2.1.0 http://127.0.0.1:33012: workspace writer script via monitor.testCustomScript called request() on http://127.0.0.1:8888/latest/meta-data/iam/security-credentials/tianji-lab-role (loopback-only fixture, unreachable from host), response JSON (marker=TIANJI-LAB-INTERNAL-METADATA, secret=MOCK-IMDS-SECRET-9c1f7a44-do-not-use, nonce=RV-7ab71385a61aa7992740b7e3) returned in logger; controls: no-token 401, non-member 403, fixed 2.1.1 blocked with 'Outbound URL must resolve to a public IP address.' |
| CVE-2026-159638 | PASS | 165 | evidence/CVE-2026-159638.pcap | poc/cve-2026-159638.py | REPORT-CVE-2026-159638.md | Tianji 2.1.0 http://127.0.0.1:33014: readOnly workspace member B executed owner A's saved function worker via worker.execute (HTTP 200 status=Success), responsePayload={"marker": "TIANJI-WORKER-EXEC-159638", "env_seen": "TEXT-ENV-RV-4dbe8890b9d42042fb00eb08", "kv_read": "written-by-execute:RV-4dbe8890b9d42042fb00eb08", "who": "readOnly-user-B"}; controls: B worker.upsert 403, fixed 2.1.1 rejects B2 worker.execute 403 but allows owner A2; nonce in worker env=RV-4dbe8890b9d42042fb00eb08 |
| CVE-2026-142323 | PASS | 142 | evidence/CVE-2026-142323.pcap | poc/cve-2026-142323.py | REPORT-CVE-2026-142323.md | Tianji 2.1.0 http://127.0.0.1:33014: unauthenticated POST /api/billing/lemonsqueezy/webhook with body signed by HMAC-SHA256(empty key) returned HTTP 200 OK; workspace cmy48ox4t00332x2nb7ag082n tier escalated FREE->PRO and forged subscription sub_poc_1798278673541 stored (controls: wrong-key signature rejected; fixed 2.1.1 rejects the empty-key signature, tier FREE); nonce=RV-f6b748829ec668a5335c03b8 |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像内容

单容器自包含（`EXPOSE 12345 12346`），启动入口 `/usr/local/bin/tianji-entrypoint.sh`：

| 进程 | 监听 | 说明 |
|---|---|---|
| PostgreSQL 15（Debian 默认 cluster） | 127.0.0.1:5432 | 库 `tianji210`（2.1.0）/ `tianji211`（2.1.1），角色 `tianji` / 口令 `tianji` |
| 实验诱饵「内部元数据」服务（`/opt/tianji-lab/mock-metadata.js`） | **127.0.0.1:8888**（容器回环，未发布） | 冒充云元数据/IAM 端点，响应回显请求 path |
| **Tianji 2.1.0**（漏洞版，`/app/tianji-210`） | 0.0.0.0:**12345** | 启动前 `prisma migrate deploy` |
| **Tianji 2.1.1**（修复对照，`/app/tianji-211`） | 0.0.0.0:**12346** | 同一启动脚本；CVE 的修复对照监听器 |

- 镜像构建方式：`node:22-slim` 基础镜像 + 上游源码构建（`pnpm install` → `build:tracker` → `build:client`
  → `build:server` → 只保留 server 生产依赖）；未下载 GeoLite2、未安装 chromium/apprise。
- 瘦身审计：`slimming.profile=repro-rebuild`，before 3,697,092,169 → after 1,857,157,446 字节
  （多阶段构建、只留 server 生产依赖、去掉构建工具链/源码树/npm/pnpm/文档；细节见 MANIFEST `image.slimming`）。

## 导入镜像

```bash
# 1) 交付的 tar 在交付目录之外（本批次放在 /home/wsl/chat/docker_tar/ ，文件名 tianji_2.1.0.tar）
#    校验和以 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 为准（无 .tar.sha256 伴生文件）
sha256sum /home/wsl/chat/docker_tar/tianji_2.1.0.tar
python3 -c "import json;i=json.load(open('MANIFEST.json'))['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i /home/wsl/chat/docker_tar/tianji_2.1.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'tianji:2.1.0$' | head -1)
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST.json 的 image.digest
```

说明：镜像在本地带内部命名空间前缀构建，MANIFEST 的 `image.tag` 只记 `tianji:2.1.0`；导入后用上面
的 `grep` 取实际镜像名即可。

## 启动

```bash
# 种子 CVE-2026-159418 用默认环境即可：
docker run -itdP --name tianji-159418 "$IMG"
docker port tianji-159418          # 12345/tcp -> 宿主 A（2.1.0）；12346/tcp -> 宿主 B（2.1.1 对照）
#    -P 每次都会重新分配宿主端口（重启容器也可能变），务必用 docker port 现查，不要写死端口。

# 扩展候选 CVE-2026-159638 / CVE-2026-142323 需要打开对应功能并配置 billing 产品（密钥仍故意不设）：
docker run -itdP --name tianji-159418-cand \
  -e ENABLE_FUNCTION_WORKER=true \
  -e ENABLE_BILLING=true \
  -e LEMON_SQUEEZY_STORE_ID=12345 \
  -e LEMON_SQUEEZY_SUBSCRIPTION_PRO_ID=999001 \
  "$IMG"
```

默认环境变量（entrypoint 内置）：`ALLOW_REGISTER=true`、`JWT_SECRET=tianji-lab-jwt-secret-2026`、
`DISABLE_ANONYMOUS_TELEMETRY=true`、`NODE_ENV=production`；不设 `CLICKHOUSE_URL`。

可以覆盖的环境变量：`JWT_SECRET`、`ALLOW_REGISTER`，以及上面候选需要的
`ENABLE_FUNCTION_WORKER`、`ENABLE_BILLING`、`LEMON_SQUEEZY_STORE_ID`、`LEMON_SQUEEZY_SUBSCRIPTION_PRO_ID`
（`LEMON_SQUEEZY_SIGNATURE_SECRET` 请**保持不设**，那是 CVE-2026-142323 的复现条件）。

## 默认凭据

- Tianji 没有预置账号：`ALLOW_REGISTER=true`，直接 `POST /trpc/user.register`（或网页注册）创建
  用户，会自动得到一个个人工作区并成为其 `owner`。
- 数据库：`postgresql://tianji:tianji@127.0.0.1:5432/tianji210`（2.1.0）与 `.../tianji211`（2.1.1）。
- 这些都是**实验室弱口令/弱密钥**，仅用于本地复现，详见下方安全声明。

## 一键验证

```bash
A=$(docker port tianji-159418 12345/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' "http://127.0.0.1:$A/health"     # {"status":"healthy","version":"2.1.0",...}
curl --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$A/"   # 200，页面标题 Tianji - Insight into everything

# 跑单条复现（自动抓包 + 校验 nonce + 回写 MANIFEST；抓包端口 = 上面查到的宿主端口）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159418.py --target "http://127.0.0.1:$A" \
    --cve CVE-2026-159418 --capture-port "$A" --project . --update-manifest --force
```

PoC 需要宿主机上有 `docker` CLI：它用 `docker ps` 从目标宿主端口反查同一容器发布的 12346 端口
（修复版 2.1.1 对照），也支持显式 `--control-target`。

## 已知现象 / 非直觉的坑

- **启动需要约 30–60 秒**：先 `prisma migrate deploy`（两套库各几十个迁移）再监听；在此之前
  `/health` 连不上是正常的，请轮询。
- **`-P` 随机端口**：每次 `docker run`（甚至 `docker restart`）宿主端口都可能变，端口必须 `docker port` 现查。
- **抓包丢包**：本机 dumpcap 在几十毫秒内连续十几次回环交互时会漏抓后续包，PoC 因此在请求间加了
  0.3s 间隔并在启动等 0.8s 预热（环境变量 `POC_REQUEST_GAP_SECS` / `POC_WARMUP_SECS` 可调）。
  每条 pcap 都覆盖了对应 PoC 的全部 HTTP 交互。
- **诱饵服务未发布**：`127.0.0.1:8888` 只在容器内，宿主访问容器 IP:8888 会 connection refused——这是
  CVE-2026-159418 的对照点，不是故障。
- 2.1.1 实例首次绑 zeromq 端口时偶发 `Unhandled Rejection ... Address already in use`（日志噪声），
  HTTP 服务不受影响。
- `ALLOW_REGISTER=true` 是为了让 PoC 自举工作区写入者账号；真实部署常见为 `false`。

## 这个环境不展示什么（边界）

- 没有真实云元数据端点（`169.254.169.254` 等）：CVE-2026-159418 用容器回环上的 HTTP 诱饵代替。
- 没有构建 `geo/`（GeoLite2，需要访问 raw.githubusercontent.com），IP 地理位置解析不可用。
- 没有 chromium / apprise：lighthouse 截图与 apprise 通知不可用（与这三条 CVE 无关）。
- 只验证了 isolated-vm 路径（默认），未开 `USE_VM2=true`；只验证了 `monitor.testCustomScript`
  触发面（未跑周期 monitor）；CVE-2026-159638 只测 `worker.execute`（未测 cron/HTTP 触发与
  `worker.testCode`）；CVE-2026-142323 只测 `subscription_updated`（未测 `order_created` credits）。
- 2.1.0 与 2.1.1 都来自同一份上游源码构建，2.1.1 是修复对照监听器；镜像里不包含更多中间版本。

## 安全声明

- 镜像内含**弱默认口令/密钥**（数据库 `tianji/tianji`、固定 `JWT_SECRET`、`ALLOW_REGISTER=true`、
  诱饵服务等），且 `-P` 会把服务发布到宿主机所有网卡接口。
- **严禁把该镜像暴露到公网或不可信网络**；只在本地隔离实验环境使用。复现完毕请 `docker rm -f`
  清理容器。
