# OpenStatus 8fdaa8d —— 复现镜像 + CVE-2026-160106 复现交付

本目录是交付根目录：一个 OpenStatus（commit `8fdaa8dd23e1641c6fe6c35ad211bf0396581ff3`，
修复提交 `d847ea642cd8098850a304727668213c4791d3ee` 的父提交）单容器漏洞复现镜像
（`role=repro`），以及种子 CVE-2026-160106 的 PoC、抓包证据、复现报告与扩展检索文档。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160106.md`
- PoC：`poc/cve-2026-160106.py`；证据：`evidence/CVE-2026-160106.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160106-nvd-candidates.md`（`selected=0`，见下）

## 漏洞一句话

OpenStatus 的 URL 守卫 `assertSafeUrl()` / `assertSafeUrlSync()`（`packages/utils/src/ssrf.ts`）
只检查 URL 字面量主机名/原始 IP，**从不解析 DNS**；Go checker（`apps/checker/checker/http.go`）
在拨号时也不校验解析后的地址，并跟随重定向而不校验目标。具备工作区写权限的已认证用户
（`x-openstatus-key`）可创建 HTTP monitor，把 URL 设为「解析到内网地址的主机名」或
「指向内网的重定向」，再调用 `POST /v1/monitor/{id}/run` 触发 on-demand 检查；checker 以
`data=true` 返回探测响应（含 `body`），从而读取内网 HTTP 服务内容（CWE-918，CVSS 3.1 7.7 HIGH）。
修复提交 `d847ea6` 在 checker 中新增拨号地址校验（DNS 解析后与每个重定向 hop，默认启用）。

## 镜像

- 交付镜像 tag：`openstatus:8fdaa8d-day053`
  （docker 中同一 digest 可能另有别名；按 `docker images` 实际列出的名字使用即可）
- digest：`sha256:e7595be96ce2a8f0d744bda120ccf74f4052361f789bba0364b9edd4136cf396`
- 大小：428,262,774 字节（瘦身前 baseline 1,648,763,895 → 最终 428,262,774；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`dist-only-runtime`、
  `drop-source-tree-and-node_modules`、`static-go-binaries`、`sqld-single-binary-copy`、
  `migrations-sql-only`、`same-layer-cleanup`）
- 来源/构成：上游 OpenStatus 源码 commit `8fdaa8d`（**未修改应用源码**）。多阶段构建：
  - `golang:1.27-alpine` 编译漏洞版 `apps/checker`（`./cmd/server`）与 lab fixtures（`labsvc`）
  - `node:26.8.1-slim` + `pnpm install --filter=@openstatus/server...` + `tsdown` 产出官方
    `apps/server/dist`（`serve.mjs`）
  - runtime：`node:26.8.1-slim` + `/app/dist` + 静态 Go 二进制 + 仅 `sqld` 单二进制与 CA bundle
    + 官方 `packages/db/drizzle` 101 个迁移 SQL（不带源码树/node_modules）
- 构建材料归档在兄弟目录 `../openstatus_8fdaa8d_build/`。

### 环境适配（重要，非直觉）

官方 server 的 `getCheckerUrl()` 把 checker 地址**硬编码**为
`https://openstatus-checker.fly.dev/...`。为在自包含容器内运行官方 server 代码，镜像内的
entrypoint 会把容器 `/etc/hosts` 中的 `openstatus-checker.fly.dev` 指向本容器，并由 lab fixture
在 `127.0.0.1:443` 起一个使用自签 CA 的 TLS 终止代理，把请求转发给本地漏洞版 checker
（`127.0.0.1:8090`）；server 以 `NODE_EXTRA_CA_CERTS` 信任该 lab CA。该适配只影响解析/传输层，
不改变漏洞逻辑。

### 容器内服务与 lab 数据

| 项 | 值 |
|---|---|
| 端口 | 3000/tcp（OpenStatus server v1 REST API） |
| 启动命令 | `/opt/openstatus/entrypoint.sh`（依次起 sqld → 迁移/seed → labsvc → checker → server） |
| 运行用户 | root（容器内需要绑定 127.0.0.1:443 做 TLS 终止；无特权/无额外 capability） |
| OpenStatus server | `node /app/dist/serve.mjs`，`NODE_ENV=production`，监听 `0.0.0.0:3000` |
| 漏洞版 checker | `/opt/openstatus/checker`，`FLY_REGION=ams`，监听 `127.0.0.1:8090` |
| libsql-server | `/opt/openstatus/sqld` 0.24.33，`127.0.0.1:8080`；启动时应用 101 个迁移并 seed |
| 内网 HTTP 靶标 | `<容器内网 IP>:7001`，`/secret` → `INTERNAL-SERVICE-SECRET-...` |
| 重定向靶标 | `<容器内网 IP>:7000`，`/go` → 302 `http://127.0.0.1:7002/latest/meta-data/iam/security-credentials/day053-role` |
| 回环 metadata 靶标 | `127.0.0.1:7002`（模拟 cloud IMDS），返回含 `INTERNAL-METADATA-SECRET-...` 的 JSON |
| Tinybird mock | `127.0.0.1:7181`，`/v0/events` POST → 202 |
| 攻击者可控测试主机名 | `internal.day053.test`、`redirect.day053.test` → 容器内网 IP（entrypoint 写入 `/etc/hosts`） |
| lab API key | `os_a1b2c3d4e5f60718293a4b5c6d7e8f90`（`x-openstatus-key`；合成夹具，工作区 `day053-lab`，scopes=`["write"]`） |
| CRON_SECRET | `day053-cron-secret`（server → checker 的 `Authorization: Basic ...`） |

## 导入镜像

```bash
# tar 在交付目录之外（外部目录 docker_tar/；由 MANIFEST 的 tar_sha256 / tar_bytes 绑定，无伴生 .sha256）
cd /home/wsl/chat/docker_tar
sha256sum *.tar    # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':8fdaa8d-day053$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name openstatus-day053 -p 127.0.0.1::3000 openstatus:8fdaa8d-day053
PORT=$(docker port openstatus-day053 3000/tcp | head -1 | sed 's/.*://')
docker logs -f openstatus-day053   # 约 15-30 秒后出现 "[entrypoint] READY ..."（迁移 101 个 SQL + 启动）
curl -sS --noproxy '*' -H 'x-openstatus-key: os_a1b2c3d4e5f60718293a4b5c6d7e8f90' "http://127.0.0.1:$PORT/v1/whoami"
# 无 key -> 401
```

> `-P` 也会每次重新分配端口，且默认发布到宿主所有接口；**请显式用 `-p 127.0.0.1::3000`**。

## 一键验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/openstatus_8fdaa8d
PORT=$(docker port openstatus-day053 3000/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-160106.py --target "http://127.0.0.1:$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
# 或带抓包与 MANIFEST 回写：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160106.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-160106 \
    --capture-port "$PORT" --update-manifest
```

预期：8 条断言全部 `[PASS]`，末行为
`REPRO_VERDICT: PASS OpenStatus HTTP monitor SSRF: hostname internal.day053.test->内网 与 302->127.0.0.1 metadata ...`。
验证完 `docker rm -f openstatus-day053`。

## 已知现象 / 非直觉的坑

- **启动需要 15-30 秒**：容器内要先起 sqld、通过 HTTP 逐条应用 101 个 drizzle 迁移、seed 工作区/API key，
  再起 labsvc/checker/server；`[entrypoint] READY` 打印后才可用。直接请求会连接失败/404。
- **checker 域名被硬编码**：见上文「环境适配」。若你把 server 走到其他网络而 `/etc/hosts` 未生效，server
  会尝试访问真实 `openstatus-checker.fly.dev`（本 lab 环境不应如此）。
- **monitor 会保留但被软删除**：PoC 每次创建 3 个 monitor，结束时 `DELETE`（软删除），`GET /v1/monitor`
  列表保持为空，可重复运行。
- **Tinybird 是 mock**：checker 探针完成后会向 `TINYBIRD_URL=http://127.0.0.1:7181` 发送事件（mock 返回
  202），没有真实分析数据；查询分析/图表不可用。
- **followRedirects 默认 true**：不显式设置时 HTTP monitor 会跟随最多 10 跳重定向（漏洞触发条件之一）。
- **Axiom/OTLP 日志导出**：checker/server 会异步尝试连接真实 axiom 端点（无 token 时失败不阻塞业务），
  容器日志里可能看到相关连接错误，属预期噪声。
- **`/ping` 健康检查**：server 的 `/ping` 会探测 Turso/Tinybird/Unkey/Upstash，本 lab 未配置 Unkey/Upstash，
  可能返回非 200；判断就绪请以端口可连或 `/v1/whoami` 为准。

## 安全声明

**本镜像的 API key、CRON_SECRET、内网密文与 metadata 响应都是合成测试夹具，且凭据弱。不要把镜像发布到
公网或不可信网络，只在本机 `127.0.0.1` 验证；验证完 `docker rm -f openstatus-day053`。**

## 这个环境不展示什么（边界）

- 只运行官方 server v1 REST API + 漏洞版 checker + libsql；未启动 Next.js dashboard / status-page /
  workflows / private-location / tinybird-local 容器。dashboard 的 tRPC `checker.testHttp` 同样调用该
  checker（代码核对），但本环境未起 dashboard。
- 只验证 HTTP monitor 的 DNS 解析到内网与 302 重定向到回环两条路径；未测 TCP/DNS/ICMP/gRPC 检查器。
- 未构建修复版 commit `d847ea6` 镜像做动态对照（修复逻辑：`apps/checker/checker/guard.go` 在每次实际
  拨号地址上校验公网，含 DNS 解析后与每个重定向 hop，`cmd/server` 默认启用）。
- `openstatus-checker.fly.dev` 被指向本地 checker（自签 CA），不是 hosted Fly.io 部署的等价验证。
- 仅验证 commit `8fdaa8d` 一个版本；受影响范围为 < `d847ea6`。

### 扩展检索（nvd-search）

- `NVD_SEARCH: OK found=3 selected=0 channel=api+cveorg keyword=openstatus`
- 关键词 `openstatus`（来源 cpe）；数据源 nvd-api + cveorg；warnings：
  `使用 CVE.org 种子详情补全 CPE`（NVD 种子记录无 CPE，由 CVE.org 补全）、
  `网页搜索不可用/无结果，降级 NVD API keywordSearch`（`source_errors.nvd-web: 网页未解析出 CVE 链接`）。
- 2 条候选均因 `version-mismatch` 被跳过（候选 ID 只保留在候选文档正文，详见
  `docs/CVE-2026-160106-nvd-candidates.md`），`selected=0`，因此**没有扩展候选复现**。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160106 | PASS | 150 | evidence/CVE-2026-160106.pcap | poc/cve-2026-160106.py | REPORT-CVE-2026-160106.md | OpenStatus HTTP monitor SSRF: hostname internal.day053.test->内网 与 302->127.0.0.1 metadata 两条路径均经 /v1/monitor/{id}/run 回传出 INTERNAL-SERVICE-SECRET/METADATA-SECRET; 对照: 无 key 401、字面量 127.0.0.1 URL 400 被拒、followRedirects=false 仅 302 无密文、公开端口 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
