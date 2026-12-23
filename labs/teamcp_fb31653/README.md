# TeamCP（commit fb31653）漏洞复现交付 —— CVE-2026-156571

本目录是 **TeamCP**（自托管 MCP 网关，`ksaitor/teamcp`，TypeScript/Bun）在受影响 commit
`fb31653049e8653eca3e77d5152a7d10c177e710` 上的 MCP Streamable HTTP 会话劫持漏洞的可复现环境 + 证据：

| CVE | CVSS | CWE | 一句话 | 结论 |
|---|---|---|---|---|
| CVE-2026-156571 | 7.1 HIGH | CWE-639 | `handleStreamableHttp()` 命中已有 `Mcp-Session-Id` 时直接把请求交给该会话的 transport，未校验会话归属；任意已认证成员（即使跨组织）提供另一成员的活跃会话 ID 即可用其身份 `tools/list` / `tools/call`（审计记在所有者名下）并 `DELETE` 终止其会话 | PASS |

每条结论详见对应报告：`REPORT-CVE-2026-156571.md`；本文件只做导航与重跑说明。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156571 | PASS | 174 | evidence/CVE-2026-156571.pcap | poc/cve-2026-156571.py | REPORT-CVE-2026-156571.md | attacker (org globex-attacker) reused victim (org acme-victim) Mcp-Session-Id: tools/list returned victim-echo-api__echo_probe, tools/call ran with victim connector secret header and echoed nonce, DELETE killed victim session (next victim request 404); attacker's own session saw no tools and forged ids 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、tar sha256/字节数、CVE 结论、nonce、pcap） |
| `teamcp_fb31653.tar` | 镜像 tar（`docker load -i` 导入；约 1.74 GB） |
| `REPORT-CVE-2026-156571.md` | CVE-2026-156571 复现报告（PASS，含 PCAP 逐流摘要、对照、修复版对照、边界） |
| `poc/cve-2026-156571.py` | 可独立运行的 PoC，末行 `REPRO_VERDICT: PASS ...` |
| `evidence/CVE-2026-156571.pcap` | 174 帧抓包（含本次 nonce 与全部对照/触发请求） |
| `evidence/CVE-2026-156571-fixed-control.pcap` | 172 帧修复版对照抓包（修复 commit 下三个 exploit 全部 403） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-156571-nvd-candidates.md` | 自动扩展检索（NVD/CVE.org）记录（本次无额外候选） |

## 镜像

- 导入（tar 校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，没有伴生 `.tar.sha256`）：
  ```bash
  sha256sum teamcp_fb31653.tar      # 58c4796a831c8ec48316cd644abfda624ce61ce74d8d6091c895cd485a9c3b5f
  stat -c%s teamcp_fb31653.tar      # 1741619712
  docker load -i teamcp_fb31653.tar
  docker images                     # 导入后镜像：teamcp:fb31653
  ```
  镜像 tag：`teamcp:fb31653`（构建时另按内部约定打了 `<image_prefix>/teamcp:fb31653` 的本地
  tag，两者 digest 相同；`<image_prefix>` 见插件 `config.json` 的 `image_prefix`）。镜像 digest：
  `sha256:6daedfa3e09c6fa7a846b2232880193b7f7191036b1993281afacdbb07125ca7`（以 MANIFEST 为准）。
- 内容（单容器，约 1.6 GB）：
  - `postgres:16` 基础镜像 + 从 `oven/bun:1` 拷入的 `bun 1.5.0`（另装 `openssl`/`ca-certificates`/`python3`）；
  - `/app`：上游 `ksaitor/teamcp` commit **fb31653（未改动）** 的 `package.json`/`bun.lock`/`prisma/`/
    `tsconfig.json`/`src/`，依赖按 `bun.lock` 用 `bun install --frozen-lockfile` 安装并
    `bunx prisma generate`；**未构建 Next.js 前端**，只运行上游 `mcp:dev` 的 MCP 网关进程
    `bun run /app/src/server/index.ts`（漏洞函数 `handleStreamableHttp` 所在文件）；
  - `/app/seed.ts`（实验数据，幂等）、`/usr/local/bin/echo_server.py`（127.0.0.1:8099 echo 辅助服务，
    作为 victim 连接器的下游 HTTP API）、`/usr/local/bin/entrypoint.sh`。
  - 入口脚本：初始化/启动容器内 PostgreSQL（127.0.0.1:5432）→ `bunx prisma db push` 同步 schema →
    `bun run /app/seed.ts` → 启动 echo 辅助服务 → `exec bun run /app/src/server/index.ts`
    （MCP 网关，0.0.0.0:3001）。数据库在容器层，`docker rm` 重建即清空（seed 重新初始化）。
- 启动（**只绑 127.0.0.1**，容器不需要任何特权，不需要 `--privileged`/`--cap-add`/`--device`/`--network host`）：
  ```bash
  docker run -d --name teamcp_lab -p 127.0.0.1:18301:3001 \
    -e APP_URL=http://127.0.0.1:18301 -e MCP_BASE_URL=http://127.0.0.1:18301 teamcp:fb31653
  # 等日志出现：[entrypoint] starting MCP gateway on 0.0.0.0:3001 / MCP server listening on port 3001（约 10-20 秒）
  docker logs -f teamcp_lab
  ```
- 默认凭据 / 实验数据（**弱口令/明文 token，仅实验用，切勿用于任何对外环境**）：
  - 组织 A `acme-victim`（slug 即 URL 路径）：成员 `victim@teamcp-lab.local`（ADMIN，ACTIVE），
    MCP token `tc-lab-victim-mcp-token-3f6a9c2e7b1d4f80a5c3`；连接器 “Victim Echo API”
    （`WEB_REQUEST`，工具 `victim-echo-api__echo_probe`，私有头 `X-Victim-Connector-Secret:
    victim-connector-secret-4f9a2c7e-ACME-INTERNAL-ONLY`、`X-Connector-Tag: acme-victim-internal`）。
  - 组织 B `globex-attacker`：成员 `attacker@teamcp-lab.local`（MEMBER，ACTIVE），
    MCP token `tc-lab-attacker-mcp-token-8d2b5e1a9c4f7b30d6e2`；**无连接器、无工具权限**。
  - 环境变量（镜像 `ENV` 默认值，实验用弱值）：`DATABASE_URL=postgresql://teamcp:teamcp@127.0.0.1:5432/teamcp`、
    `ENCRYPTION_KEY`（64 hex）、`AUTH_SECRET`、`MCP_PORT=3001`。
  - MCP 端点：容器内 `http://127.0.0.1:3001/mcp/<orgSlug>`；宿主映射 `http://127.0.0.1:18301/mcp/<orgSlug>`；
    健康检查 `GET /health`。
- 已知现象：容器首启会 initdb 并 `prisma db push`（日志里 `Your database is now in sync`）；未构建
  Next.js 前端，访问 `/`（非 `/health`、`/mcp/*`）返回 404 —— 本实验只需要 MCP 网关。

## 一键验证

```bash
docker rm -f teamcp_lab 2>/dev/null
docker run -d --name teamcp_lab -p 127.0.0.1:18301:3001 \
  -e APP_URL=http://127.0.0.1:18301 -e MCP_BASE_URL=http://127.0.0.1:18301 teamcp:fb31653
# 等服务就绪
python3 - <<'PY'
import urllib.request, json
print(urllib.request.build_opener(urllib.request.ProxyHandler({})).open("http://127.0.0.1:18301/health").read())
PY
# -> {"status":"ok"}

# 单独跑 PoC（不带 REPRO_NONCE 时 exploit B 的 nonce 回显断言会 FAIL，其余步骤可看逐条输出）
python3 poc/cve-2026-156571.py --target http://127.0.0.1:18301
```

带 nonce 绑定与抓包的严格执行（在交付目录运行；需要本机 `dumpcap`，`KIT` 为插件 kit 目录）：

```bash
# 先确保容器是干净重建的（PoC 最后一页会 DELETE 掉自己建的会话，重跑前重新 docker rm/run 更稳）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156571.py --cve CVE-2026-156571 \
    --target http://127.0.0.1:18301 \
    --capture-port 18301 --iface lo --timeout 120 --project . --update-manifest
# 已存在 evidence/CVE-2026-156571.pcap 时加 --force 覆盖
# 期望末行：REPRO_VERIFY: PASS
```

手工复现关键步骤（curl/python 均可；每次请求带 Bearer token + `Accept: application/json, text/event-stream`）：

1. victim 以 `Authorization: Bearer tc-lab-victim-mcp-token-3f6a9c2e7b1d4f80a5c3` 向
   `POST /mcp/acme-victim` 发 `initialize`（JSON-RPC 2.0，`protocolVersion: 2025-11-25`），
   从响应头拿 `mcp-session-id: <SID>`。
2. attacker 以自己的 token `tc-lab-attacker-mcp-token-8d2b5e1a9c4f7b30d6e2` 向
   `POST /mcp/globex-attacker` 发 `tools/list`，请求头加 `Mcp-Session-Id: <SID>` →
   HTTP 200，返回 victim 组织工具 `victim-echo-api__echo_probe`（漏洞）。
3. 同样请求发 `tools/call` `{"name":"victim-echo-api__echo_probe","arguments":{"nonce":"x"}}` →
   HTTP 200，返回 echo JSON（含 `X-Victim-Connector-Secret: victim-connector-secret-...` 与
   `query.nonce`）；数据库 `AuditLog` 里该次调用记在 `victim@teamcp-lab.local` / `acme-victim` 名下。
4. attacker 用自己的 token + `Mcp-Session-Id: <SID>` 发 `DELETE /mcp/globex-attacker` → 200；
   随后 victim 用自己的 token + `<SID>` 再请求 → 404 `Session not found`。

## 修复版对照（可选）

镜像 `teamcp:fixed-aeb3df9`（本地构建，未导出 tar）：在 `teamcp:fb31653` 基础上把
`/app/src/server/index.ts` 替换为修复 commit `aeb3df95f7b321209308532b1505ebcc634a2637` 的版本
（新增 `session.membershipId !== member.id` → 403 `Session does not belong to this member`）。
同一 PoC 在修复版上三个 exploit 检查全部 FAIL（403），对照与基线仍 PASS；抓包
`evidence/CVE-2026-156571-fixed-control.pcap`（172 帧）。详见报告 §6。

## 安全声明

- 本镜像/环境仅用于本地漏洞复现实验：所有 token、连接器 secret、数据库口令都是**实验用弱凭据**，
  且只应绑定 `127.0.0.1`。**严禁暴露到公网或不可信网络**；不要用于任何生产或对外环境。
- 容器不需要 `--privileged`/`--cap-add`/`--device`/`--network host`，不需要宿主 binfmt；
  启动时只把 3001 端口发布到宿主回环地址。实验结束后 `docker rm -f teamcp_lab`（及
  `docker rm -f teamcp_fixed`）清理。

## 已知边界

- 未构建 Next.js 管理前端：只运行上游 `mcp:dev` 的 MCP 网关进程（`src/server/index.ts`），
  漏洞代码路径一致；管理 UI / OAuth 授权码流程不在本次范围。
- 实验库设置 `aiFilterEnabled=false`、`toolGatewayMode=off`，避免外部 LLM 依赖。
- victim 会话 ID 在 PoC 内由 victim token 建立获得；真实世界的会话 ID 泄露途径未验证
  （见报告 §7）。
- 自动扩展检索（NVD + CVE.org，关键词 `teamcp`，通道 `api+cveorg`）命中 1 条（即种子自身），
  无其他候选，记录见 `docs/CVE-2026-156571-nvd-candidates.md`。
