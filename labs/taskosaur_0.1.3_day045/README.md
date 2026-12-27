# Taskosaur 0.1.3 漏洞复现交付

本目录是交付根目录：一个 Taskosaur **0.1.3**（NestJS 后端 + PostgreSQL 15 + Redis 7）的单容器
漏洞复现镜像（`role=repro`），以及种子 `CVE-2026-160022` 与 1 条同产品关键词扩展候选
`CVE-2026-160021`（`discovered_from: CVE-2026-160022`）的 PoC、抓包证据与复现报告（两条均 PASS）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、瘦身审计、2 条 CVE 条目、nonce、PCAP 绑定）
- 复现报告：`REPORT-CVE-2026-160022.md`（种子）、`REPORT-CVE-2026-160021.md`（扩展候选）
- PoC：`poc/cve-2026-160022.py`、`poc/cve-2026-160021.py`
- 证据：`evidence/CVE-2026-160022.pcap`、`evidence/CVE-2026-160021.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160022-nvd-candidates.md`（关键词 `taskosaur`，通道 `api+cveorg`，
  命中 11 / 候选 10 / 选中 1）；检索原始 JSON 归档在兄弟目录
  `../taskosaur_0.1.3_day045_build/work/nvd-search-CVE-2026-160022.json`（非交付物，原 `work/` 由
  `clean-delivery.sh` 归档）

## 漏洞一句话

- **CVE-2026-160022**（种子，CVSS 7.6 HIGH）：`backend/src/modules/auth/guards/roles.guard.ts` 的
  `RolesGuard` 把 body/query/params 合并为 `scopeSource` 后由 `inferScopeFromParams()` **先看
  `organizationId` 再看 `workspaceId`/`projectId`**；四个 Jira/Trello 同步控制器没有 `@Scope()`
  元数据。已认证攻击者向受害者项目/工作区的 Jira/Trello 路由追加 `?organizationId=<自己组织的 UUID>`
  即可让守卫只校验自己的组织成员身份，而处理器仍作用于路径中的受害者 UUID：跨租户读取受害者 Jira/Trello
  配置、用受害者已存凭据访问其看板/项目、改配置、导入项目、替换 Trello 凭据、删除项目级 Jira 集成。
  修复提交 `cf365335812e8622bb5694674127093a49a8b3a2` 为控制器补 `@Scope()` 并拒绝冲突作用域 id。
- **CVE-2026-160021**（扩展候选，CVSS 8.3，2026-12-25）：`backend/src/modules/jira-sync/jira-sync.service.ts`
  的 `runSync()` 按 `jiraIssueId` **全局** `findMany({ where: { jiraIssueId: { in: issueIds } } })`
  （未按 `projectId`/`organizationId` 限定），命中别的项目的任务时原地迁移到攻击者项目并覆盖
  title/description/status/priority/updatedBy；任务 id 不变，评论随任务留在攻击者可见的项目里，受害者
  反而失去访问。攻击者连接自己控制的 Jira 站点并 `POST /api/jira-sync/:projectId/sync` 即可触发。
  v0.1.4 将查询限定为 `{ projectId: sync.projectId, jiraIssueId: ... }` 并删除迁移块。

## 镜像

- 交付镜像 tag：`taskosaur:0.1.3-day045`（镜像名未加配置的 `image_prefix` 前缀，以免交付文本出现该
  敏感字面量；镜像/tar 以此 tag/名称引用）
- digest：`sha256:c0fef0a9df2928b211c87a90efe85f5b5587d23ac49e2767a1660c6e94604f9a`
- 大小：761,348,843 字节（瘦身前 baseline `taskosaur:0.1.3-day045-before` 为 1,487,941,887 字节，
  保留在本机仅用于审计；`profile=repro-rebuild`，methods：`multi-stage-build`、
  `slim-node-modules-build-dep-prune`、`drop-build-only-nest-cli-tree`、`strip-sourcemaps-and-dts`、
  `dedupe-prisma-query-engine`、`no-install-recommends-apt`、`lockfile-exact-npm-ci`）
- 来源/构成：上游 `Taskosaur/Taskosaur` tag `v0.1.3` 源码（codeload tarball sha256
  `ce28e7997efd884c7c7d8e53da4ab330ba711b68047b5f6f5ca6c6fda7d29008`），**未修改应用源码**。
  多阶段构建：builder（`npm ci --workspace=backend` 锁定依赖、`prisma generate`、`nest build`）→
  proddeps（`--omit=dev` 生产依赖树 + 构建期包/重复 Prisma 引擎/`*.map`/`*.d.ts` 剔除）→
  runtime（node:22-bookworm-slim + `postgresql-15` + `redis-server`，拷贝精简 node_modules、webpack
  产物 `dist/main.js`、prisma schema/migrations、本地 lab mock 与证书脚本）。
- 构建材料与日志归档在兄弟目录 `/home/wsl/chat/taskosaur_0.1.3_day045_build/`（含 Dockerfile、
  v0.1.3/v0.1.4 源码与 codeload tarball、lab mock/entrypoint 脚本、构建日志；不在交付目录内）。

### 容器内服务与配置

| 项 | 值 |
|---|---|
| 端口 | 容器内 `3000/tcp`（`PORT=3000`，`HOST=0.0.0.0`）；宿主映射示例 `-p 127.0.0.1:18046:3000` |
| 启动命令 | `/usr/local/bin/lab-entrypoint.sh`（镜像 ENTRYPOINT，无需参数） |
| 运行用户 | 应用以 `node` 用户运行；entrypoint 以 root 初始化 PostgreSQL/Redis/mock 后降权 |
| 内置服务 | PostgreSQL 15（127.0.0.1:5432，DB `taskosaur`，用户/口令 `taskosaur`/`taskosaur`，容器内数据目录，每次新建容器自动 initdb）、Redis 7（127.0.0.1:6379）、mock Trello（HTTPS 127.0.0.1:443）、mock Jira（HTTPS 127.0.0.1:8443）、Jira 转发代理（HTTP 127.0.0.1:8899） |
| 应用账号 | 镜像**不预置**应用用户；`POST /api/auth/register` 开放自助注册（PoC 自行注册 victim/attacker，口令 `Taskosaur-Lab-2026!`） |
| lab mock 凭据 | mock Jira：`victim@taskosaur.lab` / `jira-victim-token-day045`（项目 `VICTIM`，issue id `9001`/`9002`）、`attacker@taskosaur.lab` / `jira-attacker-token-day045`（项目 `ATTACK`，issue id `9001`/`9003`）；mock Trello：`victimkeyday045`/`victimtokenday045`（`Victim Secret Board day045`）、`attackerkeyday045`/`attackertokenday045`（`Attacker Board day045`）；Jira 站点 URL 必须为 `https://jira.lab.test:8443`（容器 hosts 钉到 `203.0.114.10`，经本地代理转发） |
| 可覆盖环境变量 | `JWT_SECRET`、`JWT_REFRESH_SECRET`、`ENCRYPTION_KEY`、`JWT_EXPIRES_IN`、`JWT_REFRESH_EXPIRES_IN`、`DATABASE_URL`、`REDIS_HOST`、`REDIS_PORT`、`PORT`、`FRONTEND_URL`、`CORS_ORIGIN`、`UPLOAD_DEST`、`JIRA_ALLOWED_HOSTS`、`HTTPS_PROXY`、`NO_PROXY`、`NODE_EXTRA_CA_CERTS`（均有 lab 默认值，见 `REPORT-CVE-2026-160022.md` §3） |

## 导入镜像

```bash
# tar 位于交付目录之外的外部目录（本机为 /home/wsl/chat/docker_tar/，
# 文件名 taskosaur-0.1.3-day045.tar），不在交付目录内；校验和以 MANIFEST.json 的
# image.tar_sha256 / image.tar_bytes 为准（无伴生 .sha256 文件）：
cd /home/wsl/chat/docker_tar
sha256sum taskosaur-0.1.3-day045.tar   # 9862232565238e37e5bbff426da4428289464a394a877d6258d1ddf249fa140d, 783025664 bytes
docker load -i taskosaur-0.1.3-day045.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.1\.3-day045$'
# 若拿到的是未知文件名的 tar：docker load -i *.tar 后用 docker images 查 tag
docker image inspect taskosaur:0.1.3-day045 --format '{{.Id}} {{.Size}}'
# 期望 sha256:c0fef0a9df2928b211c87a90efe85f5b5587d23ac49e2767a1660c6e94604f9a 761348843
```

## 启动与一键验证

```bash
# 只绑宿主回环；不要用 -P/--network host 暴露到不可信网络
docker run -d --name taskosaur-day045 -p 127.0.0.1:18046:3000 taskosaur:0.1.3-day045
docker port taskosaur-day045 3000        # 查看实际映射（-P 每次重新分配端口）

# 首次启动需 10-45 秒（容器内 PostgreSQL initdb + prisma migrate + Nest 启动）；轮询直至 200：
curl -sS --noproxy '*' http://127.0.0.1:18046/api/health
# {"status":"healthy","timestamp":"...","uptime":...,"services":{"database":{"status":"up",...},"redis":{"status":"up",...}}}

# 跑 PoC（可独立运行；末行应为 REPRO_VERDICT: PASS ...）
python3 poc/cve-2026-160022.py --target http://127.0.0.1:18046
python3 poc/cve-2026-160021.py --target http://127.0.0.1:18046
```

- 一键验证（不跑 PoC）：`curl http://127.0.0.1:18046/api/health` 返回 `"status":"healthy"` 且
  database/redis 均 `up`；`GET /api/health` 为公开路由。PoC 的逐条对照/触发断言见两份报告 §5-§6。
- 抓包复验（可选，需宿主有 dumpcap/wireshark 组权限）：按报告 §4 的命令用
  `capture-pcap.sh`（tag 带 `day045`）抓 `tcp port 18046`，PoC 会自动把 `REPRO_NONCE` 写入
  `X-Repro-Nonce` 请求头；`repro-verify.sh` 末行应为 `REPRO_VERIFY: PASS`。

## 已知现象（不是坏了）

- **启动慢**：首次 `docker run` 需要容器内 initdb + `prisma migrate deploy`（约 20 个迁移）+ Nest
  启动，`/api/health` 在 10-45 秒内可能一直连接失败/未就绪；轮询 `/api/health` 到 200 即可。
- **健康检查前 1-2 秒** `uptime` 很小、`responseTime` 波动属正常。
- **PoC 需要 mock 数据与容器 hosts**：Jira 必须连 `https://jira.lab.test:8443`、Trello 走
  `api.trello.com`（容器内 hosts 钉到 127.0.0.1）；在别的环境直接对真实 Jira/Trello 跑 PoC 不会成功。
- **`CVE-2026-160021` PoC 可重复运行**：同一数据库上重复运行会把上一轮遗留的 `jiraIssueId=9001/9003`
  任务也全局迁移（漏洞本身），PoC 断言的是“本次受害者同步后项目内的 9001 任务”，不要求全新数据库；
  干净证据以新建容器为准。
- **`CVE-2026-160022` 导入步骤**：mock Jira 含 2 个 issue，import 时会顺带把 `9001`/`9002` 同步进
  新导入项目（不影响种子 PoC 的对照/触发断言）。
- **镜像无前端**：只运行 NestJS API 后端（`node dist/main.js`），不提供前端页面；所有复现经 HTTP API。
- **lab mock 是实验 harness**：Jira/Trello 均为容器内自签 HTTPS mock（lab CA，`NODE_EXTRA_CA_CERTS`
  信任），只实现 PoC 用到的少数端点；不是真实 Atlassian/Trello 服务。

## 安全声明

**本镜像含公开的实验凭据/密钥（JWT/加密密钥、mock Jira/Trello token、数据库口令）并开放注册与 API。
默认口令弱，严禁暴露到公网或不可信网络，仅限本机回环（`-p 127.0.0.1:<port>:3000`）实验使用；
不要用 `-P`（会发布到宿主所有接口）或 `--network host`。**

## 边界（本环境不展示什么）

- 只证明 **v0.1.3** 上的行为；未构建 v0.1.4 镜像做动态修复对照（修复结论来自 v0.1.4 源码 diff）。
- 未测试真实 Jira Cloud / Trello；mock 只为 PoC 提供受限端点与有意构造的 issue id 碰撞（`9001`）。
- 未测试调度器自动同步触发的 CVE-2026-160021（同一 `runSync`）、`trello-sync` 同型 `trelloCardId`
  全局匹配缺陷（v0.1.4 已同样加 `projectId` 限定）、任务附件/时间记录等关联数据迁移后的可见性。
- CVE-2026-160022 只动态验证公告点名的 Jira/Trello 同步路由，未穷举其它无 `@Scope` 控制器；
  未测试 SUPER_ADMIN 成员等同一修复提交的其它问题。
- 未测试多租户并发、前端 UI/浏览器交互；所有结论基于 HTTP API 与抓包。

## 文档导航

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160022 | PASS | 313 | evidence/CVE-2026-160022.pcap | poc/cve-2026-160022.py | REPORT-CVE-2026-160022.md | RolesGuard cross-tenant scope bypass: attacker org caae168f-e4f4-42f5-83f0-51633e7b31cb with ?organizationId=<own org> read victim ws d2169b6a-4ec5-4821-9f07-f17b0f30b18e Jira site https://jira.lab.test:8443 (createdBy=f95ce65c-8c71-4f1d-9d73-e1aa2df405b0), read victim project b75af0f6-86b0-43d4-8e7b-47f257da1298 Jira key VICTIM, read victim Trello ws victimtrellows045, used victim stored Trello creds (boards -> 'Victim Secret Board day045') and Jira creds (projects -> VICTIM 'Victim Secret Jira Project day045'), patched victim Jira syncInterval=999, imported VICTIM project into victim ws, replaced victim Trello creds (victim now sees 'Attacker Board day045'), deleted victim project Jira integration (victim GET 404); controls without orgId or with victim/unknown orgId -> 403, anonymous -> 401 |
| CVE-2026-160021 | PASS | 255 | evidence/CVE-2026-160021.pcap | poc/cve-2026-160021.py | REPORT-CVE-2026-160021.md | JiraSyncService global jiraIssueId match: attacker org 5ed5be98-dc83-4faa-8745-3415a0b43246 connected own Jira project ATTACK (issue 9001 'Attacker Hijacked Title day045') and POST /api/jira-sync/d7cd32d0-f002-48f4-8cfa-4e8380656fc2/sync; victim task 9dc80193-6dbc-4945-b049-9c8a6f9668cf (jiraIssueId 9001, was 'Victim Secret Task day045' in victim project 44313223-5530-4118-84a9-8c34001d1cd1) was moved into attacker project d7cd32d0-f002-48f4-8cfa-4e8380656fc2, title/description/priority overwritten, attacker GET task -> 200 and reads victim comment 'CONFIDENTIAL victim comment (lab marker:...' via /api/task-comments; victim GET task -> 403; control task 9002 stayed in victim project, attacker-only 9003 exists in attacker project |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
