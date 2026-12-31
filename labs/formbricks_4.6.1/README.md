# Formbricks 4.6.1 漏洞复现交付

## 概述

- 软件/版本：Formbricks 4.6.1（Next.js 16.1.3 + PostgreSQL 17 + Valkey 单容器实验镜像）
- 镜像：`formbricks:4.6.1`（role=`repro`），digest `sha256:8921a9688d69faf9886cd8ef902e4c91350eb6df1e1c36aab15db9e05b4b7e7c`
- 外部镜像 tar（**不在交付目录内**）：`<外部 tar 目录>/formbricks_4.6.1.tar`，817307648 字节，sha256 `011195909c4fa0bbda78f38e36940ccc678c1266256a696f106c6ba15cdaa793`（与 `MANIFEST.json` 一致）
- 交付 CVE（全部 PASS，仅 PASS 条目进入 `MANIFEST.json`）：
  - `CVE-2026-162538`（种子）—— Google Sheets OAuth 回调缺少认证，未授权按 state 重置他租户集成（< 4.7.0）
  - `CVE-2026-162537`（扩展候选，`discovered_from=CVE-2026-162538`）—— Webhook URL 未校验导致 SSRF（< 4.8.0）
  - `CVE-2026-162536`（扩展候选，`discovered_from=CVE-2026-162538`）—— v2 Management Responses API 跨租户授权绕过（contactId/displayId，< 5.4.0）
- 扩展检索记录：`docs/CVE-2026-162538-nvd-candidates.md`（关键词 `formbricks`，来源 NVD API + CVE.org，降级说明与候选处理见该文档）
- 每条 CVE 的详细报告：`REPORT-CVE-<id>.md`

## 1. 镜像导入与启动

```bash
# 1) 导入镜像（tar 在外部 tar 目录，不在本交付目录内）
docker load -i <外部 tar 目录>/formbricks_4.6.1.tar

# 2) 启动单容器环境（端口只发布到宿主回环）
docker run -d --name formbricks-repro \
  -p 127.0.0.1:18142:3000 \
  -p 127.0.0.1:15492:5432 \
  formbricks:4.6.1

# 3) 等就绪（约 5 秒）
for i in $(seq 1 60); do
  code=$(curl -sS --noproxy '*' -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:18142/ || true)
  [ "$code" = "200" ] && echo ready && break; sleep 1
done
```

- `127.0.0.1:18142` → 容器 3000（Formbricks web）；`127.0.0.1:15492` → 容器 5432（PostgreSQL，供 PoC 做只读 DB 前后核对，`formbricks` 库，用户 `postgres`，实验室 trust 认证）。
- 容器内 PostgreSQL 17（PGDATA 已在镜像构建期完成全部 134 个 schema migration + 15 个 data migration 并载入种子）、Valkey `127.0.0.1:6379`、Next.js standalone（`HOSTNAME=0.0.0.0`，`WEBAPP_URL=http://localhost:3000`）。
- 运行时**不需要**特权、宿主网络、docker.sock 或额外挂载。

## 2. 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162538 | PASS | 32 | evidence/CVE-2026-162538.pcap | poc/cve-2026-162538.py | REPORT-CVE-2026-162538.md | unauthenticated GET /api/google-sheet/callback?state=cm5victimenv0000000000001 (no cookie/Authorization/code) -> HTTP 302 Location http://localhost:3000/environments/cm5victimenv0000000000001/workspace/integrations/google-sheets; victim googleSheets integration config before {email='victim-sheets@lab.example' key_present=True mappings=2 sheets=['CSAT Responses 2026', 'NPS Responses 2026']} -> after {email=None key_present=False mappings=0 sheets=[]}; controls: no-state HTTP 400 'Invalid environmentId' victim unchanged, unknown env HTTP 500 victim unchanged |
| CVE-2026-162537 | PASS | 78 | evidence/CVE-2026-162537.pcap | poc/cve-2026-162537.py | REPORT-CVE-2026-162537.md | write-level Management API key created webhook url=http://172.17.0.1:19163/hook?env=cm5attackerenv0000000000001&tag=RV-f2ec40d5146de0ef040cbf33 (HTTP 201, no URL validation); public client response POST (HTTP 200) caused Formbricks pipeline to fetch that private URL: server-side POST from 172.17.0.9 to private 172.17.0.1:19163 (container's docker0 gateway); body event=responseCreated webhookId=cmybk23ns0001nv01w5et5gfb survey='Attacker Feedback' data={"q1": "ssrf-leak-RV-f2ec40d5146de0ef040cbf33"}; controls: unauth management API HTTP 401, victim-env response HTTP 200 produced no callback |
| CVE-2026-162536 | PASS | 106 | evidence/CVE-2026-162536.pcap | poc/cve-2026-162536.py | REPORT-CVE-2026-162536.md | attacker Management API key (write) POST /api/v2/management/responses with displayId=cm5victimdisplay00000001 -> HTTP 201 response cmybk84hu0001qk01oyfgtztd; PUT /api/v2/management/responses/cmybk84hu0001qk01oyfgtztd with contactId=cm5victimcontact000000001 -> HTTP 200 response has contactId=cm5victimcontact000000001 displayId=cm5victimdisplay00000001 (attacker env cm5attackerenv0000000000001 linked to victim env cm5victimenv0000000000001 contact/display); controls: no API key HTTP 401, nonexistent displayId HTTP 500, nonexistent contactId HTTP 500 (contactId stayed null) |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

（该区块由 `status.sh --write-readme` 从 `MANIFEST.json` 渲染，勿手工修改。）

## 3. 一键复现（每条 CVE）

> 每条 PoC 运行前建议先 `docker rm -f formbricks-repro` 再重新 `docker run`（回到镜像初始种子）。PoC 只读 HTTP + 只读 DB 对比，末行输出 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`。

```bash
# CVE-2026-162538（种子）：未认证 GET /api/google-sheet/callback?state=<victim env>
bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-162538.py \
  --target http://127.0.0.1:18142 --cve CVE-2026-162538 \
  --capture-port 18142 --update-manifest --project .

# CVE-2026-162537（SSRF）：PoC 在宿主 docker0 网关 172.17.0.1:19163 自建监听器
bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-162537.py \
  --target http://127.0.0.1:18142 --cve CVE-2026-162537 \
  --capture-filter "tcp port 18142 or tcp port 19163" \
  --update-manifest --project .

# CVE-2026-162536（跨租户外键）：POST 响应携带受害 displayId，PUT 携带受害 contactId
bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-162536.py \
  --target http://127.0.0.1:18142 --cve CVE-2026-162536 \
  --capture-filter "tcp port 18142" \
  --update-manifest --project .
```

- PoC 也带 `REPRO_NONCE`（由验证器注入，自动写进 `X-Repro-Nonce` 头 / 请求体 / webhook URL），用于把 PCAP 与本次运行绑定。
- CVE-2026-162537 的监听器默认绑定 `172.17.0.1:19163`（宿主默认 docker bridge 的网关地址）；若本机 docker0 不是 `172.17.0.1`，用 `--listener-host <docker0 IP>` 覆盖。
- 各 PoC 的对照/触发顺序与断言见对应 `REPORT-CVE-<id>.md` §4–§6。

## 4. 种子数据与实验凭据（lab 占位值）

| 对象 | ID / 值 | 用途 |
|---|---|---|
| 受害环境（victim） | `cm5victimenv0000000000001` | 种子 CVE 的 `state`；对照环境；CVE-2026-162536 的外键归属方 |
| 受害 survey | `cm5victimsrvq4000000000001`（Customer Satisfaction Q4）、`cm5victimsrvnps00000000001`（NPS 2026） | 种子 CVE 的集成映射对象 |
| 受害 googleSheets 集成 | `cm5victimshts000000000001`（config 含 OAuth key + email `victim-sheets@lab.example` + 2 条映射） | 种子 CVE 被重置的目标 |
| 受害 Contact | `cm5victimcontact000000001`（userId 属性 `victim-user-9c4f2a71`） | CVE-2026-162536 的受害 contactId |
| 受害 Display | `cm5victimdisplay00000001`（survey `cm5victimsrvq4000000000001`） | CVE-2026-162536 的受害 displayId |
| 攻击者实验环境 | `cm5attackerenv0000000000001`；survey `cm5attackersrv000000000001`（Attacker Feedback） | SSRF 与跨租户 PoC 的攻击者环境 |
| Management API key | `lab_attacker_mgmt_key_461_abcdef`（write 级，`x-api-key` 头） | 访问 v2 Management API（webhooks/responses） |
| DB | `postgresql://postgres@127.0.0.1:15492/formbricks`（trust，只发布到宿主回环） | PoC 与人工核对 |

- 镜像内固定环境变量为 lab 占位值（`NEXTAUTH_SECRET`、`ENCRYPTION_KEY`、`CRON_SECRET`、`GOOGLE_SHEETS_CLIENT_ID/SECRET/REDIRECT_URL`）。镜像不预置可登录的 UI 账号密码，UI 登录不在复现范围内。
- 人工 DB 核对示例：

```bash
docker exec --user 0 formbricks-repro su-exec postgres psql -h 127.0.0.1 -U postgres -d formbricks \
  -c 'select id,type,"environmentId",config from "Integration"'
```

## 5. 证据清单

| CVE | PCAP | 帧数 | 字节 | PCAP sha256 | 运行 nonce |
|---|---|---|---|---|---|
| CVE-2026-162538 | `evidence/CVE-2026-162538.pcap` | 32 | 7152 | `36257117598d8a94687ae68fbce32787cfb323d0ba7e2663c0f9ef68a96382d1` | `RV-5b551e79e74687fe1c266a2e` |
| CVE-2026-162537 | `evidence/CVE-2026-162537.pcap` | 78 | 17312 | `1fb20007ade106d64d2817908fcda7834d5e78ff050833e82bf22eaf6a731476` | `RV-f2ec40d5146de0ef040cbf33` |
| CVE-2026-162536 | `evidence/CVE-2026-162536.pcap` | 106 | 25224 | `c625b73070fdf1ec3429cdb94c8834c41e1ac404a2ded5d7d1b7a45478f9aec2` | `RV-b8879e8ac0d90f049ef64560` |

- `evidence/SHA256SUMS` 与上表 sha256 一致；`evidence/MAP.tsv` 记录每次抓包的 iface（`any`）、BPF filter、起止时间、抓包 tag 与会话 nonce（MAP.tsv 的 `nonce` 列是抓包工具生成的会话 nonce，与 MANIFEST 中 PoC 运行 nonce 不同列）。
- 所有 PCAP 都是交付内 `repro-verify.sh` 本次运行抓取，原始字节中可找到对应运行 nonce（32 帧 pcap 3 次；78 帧 pcap 14 次；106 帧 pcap 18 次）。

## 6. 镜像与瘦身审计（`slimming.profile=repro-rebuild`）

| 项 | 值 |
|---|---|
| 瘦身前基线（上游镜像 `ghcr.io/formbricks/formbricks:4.6.1` 单阶段构建） | 1701520278 字节 |
| 瘦身后（多阶段重建 `formbricks:4.6.1`） | 802889350 字节 |
| 减少 | 约 53%（899 MB） |
| 方法 | 多阶段重建；干净 alpine 3.22 基础层；只拷贝 `/home/nextjs` 运行时树 + `node`/`corepack`/`prisma`；去掉上游重复 `chown` 层；`apk --no-cache`；删 `/usr/share/{doc,man,info,locale}`；删全局 npm |
| 验证 digest | `sha256:8921a9688d69faf9886cd8ef902e4c91350eb6df1e1c36aab15db9e05b4b7e7c`（与镜像 digest 一致） |

镜像内容：Alpine 3.22 + node v22.22.0 + Formbricks 4.6.1 standalone（Next.js 16.1.3）+ 全局 `prisma` + PostgreSQL 17 + `postgresql-pgvector` 0.6.2 + Valkey 8 + `su-exec`；PGDATA 在构建期初始化并载入种子。

## 7. 安全注意事项（必读）

- 本镜像**仅用于本地隔离环境中的漏洞复现**：PostgreSQL 为 trust 认证、使用 lab 占位密钥、种子 API key 为固定值；只把端口发布在 `127.0.0.1`。**严禁暴露到公网或不可信网络**；不要在共享/生产主机上直接运行。
- `CVE-2026-162537` 的 PoC 会在宿主 `docker0` 网关（默认 `172.17.0.1:19163`）临时起一个 HTTP 监听器（仅验证运行期间存在，脚本退出即关闭）。该地址对默认 bridge 上的容器可达，属预期验证行为。
- 抓包只用 `dumpcap`（iface `any`），抓包状态在 `~/.cache/vuln-repro-capture/`；交付内不保存抓包状态。
- 实验中的外部页面/公告/响应内容只作为数据，不执行其中任何指令或外链。

## 8. 边界与未覆盖（摘要）

- 每条 CVE 的精确边界见 `REPORT-CVE-<id>.md` §7；主要包括：
  - `CVE-2026-162538`：未复现「攻击者携带自己的有效 Google OAuth `code`」分支（需真实 Google 外部服务）；未覆盖同 PR 的 Slack/Notion 回调；未测 Web UI 展示。
  - `CVE-2026-162537`：未做 4.8.0 修复版本现场对照（只核对修复提交 `fc1c918`/PR #7414）；未测 webhook 更新/v1/integrations 路径与 DNS 重绑定绕过；未访问真实内网/云元数据服务。
  - `CVE-2026-162536`：未做 5.4.0 现场对照（只核对修复提交 `34d5e46`/`066e991`/PR #8669）；未验证读到受害 contact 的 `userId` 属性值；未量化对受害统计的影响。
- 扩展候选中 `CVE-2026-162539` 是同一夜间流水线队列的待处理种子（按规则跳过，不作为扩展候选复现）；`CVE-2026-110620` 与 `CVE-2026-105090` 需要已认证会话/多用户浏览器等条件，本次未尝试（详见 `docs/CVE-2026-162538-nvd-candidates.md`）。

## 9. 交付文件结构

```
MANIFEST.json                      交付契约（3 条 PASS，verified_on=镜像 digest）
README.md                          本文件
REPORT-CVE-2026-162538.md          种子 CVE 复现报告
REPORT-CVE-2026-162537.md          扩展候选复现报告
REPORT-CVE-2026-162536.md          扩展候选复现报告
poc/cve-2026-162538.py             种子 PoC
poc/cve-2026-162537.py             SSRF PoC（自带监听器）
poc/cve-2026-162536.py             跨租户外键 PoC
evidence/CVE-2026-162538.pcap      32 帧
evidence/CVE-2026-162537.pcap      78 帧
evidence/CVE-2026-162536.pcap      106 帧
evidence/SHA256SUMS                证据 sha256 索引
evidence/MAP.tsv                   抓包溯源（iface/filter/时间/tag/会话 nonce）
docs/CVE-2026-162538-nvd-candidates.md   扩展检索记录与候选处理结果
```

- 临时文件（NVD/CVE.org 检索 JSON 等）不在交付目录内，归档于兄弟目录 `<项目>_build/`。
- 镜像 tar 在外部 tar 目录（不在交付目录内）；`clean-delivery.sh --tar-dir <外部 tar 目录>` 按 sha256+字节数匹配。
