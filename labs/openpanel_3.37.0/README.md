# OpenPanel 3.37.0 —— CVE-2026-156530 / CVE-2026-156529 复现交付

本目录是交付根目录。包含一个复现镜像（`role=repro`，单容器内 4 个 Bun HTTP 实例 = 2 组
「受害 3.37.0 / 修复对照」lab）和两条漏洞的复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156530`（种子）：OpenPanel `< 3.38.0` 的 webhook JavaScript 模板校验器可被绕过
  （`packages/core/src/shared/js-runtime/validate.ts` 的已声明标识符集合不分作用域，
  `[0].map((globalThis, Reflect) => 0)` 的回调参数让真正的 `globalThis`/`Reflect` 全模板可用；
  `validateCall()` 只检查被调用成员的名字不检查其值，`o.map = Reflect.get` 后可在 allowlist
  方法名下调用任意 built-in，串到 host realm 的 `Function`，在 worker 沙箱子进程里执行宿主代码、
  读 `/proc/<ppid>/environ` 里的 worker 凭据）。CVSS 3.1 9.9 CRITICAL，CWE-94（+ CWE-693）。
  公告 GHSA-8vg5-8rxw-wx38，修复版本 3.38.0。
- `CVE-2026-156529`（`expand` 扩展候选，`discovered_from: CVE-2026-156530`）：OpenPanel `< 3.38.1`
  的 tRPC `enforceAccess` 授权绕过——SuperJSON 2.2.2（copy-anything 3.0.5）反序列化时
  `{"__proto__":{"projectId":"VictimProject"}}` 把 `projectId`/`organizationId` 放到对象原型上，
  `ramda.has()` 的自有属性检查看不到 → 跳过权限校验；只读项目成员即可越权读其他项目/组织的
  dashboards、通知（客户数据）、组织订阅字段，并在别的项目里创建会话行。CVSS 3.1 7.1 HIGH，
  CWE-1321。公告 GHSA-w2jf-h495-6xwp，修复版本 3.38.1。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156530.md`、`REPORT-CVE-2026-156529.md`
- PoC：`poc/cve-2026-156530.py`、`poc/cve-2026-156529.py`
- 证据：`evidence/CVE-2026-156530.pcap`、`evidence/CVE-2026-156529.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156530-nvd-candidates.md`（命中 43、候选 42、已选 2：
  `CVE-2026-156529` 已复现，`CVE-2026-156531` 未尝试，见该文档与报告 §7.1）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156530 | PASS | 224 | evidence/CVE-2026-156530.pcap | poc/cve-2026-156530.py | REPORT-CVE-2026-156530.md | OpenPanel 3.37.0 webhook /api/integrations/webhook accepted the shadowing template ([0].map((globalThis, Reflect) => 0); o.map = Reflect.get; host Function via o.map(o.map(globalThis,'constr'+'uctor'),'constr'+'uctor')) while the 4 control shapes (this/globalThis/Reflect.get/computed key) were refused 400; delivering the notification ran it in the sandbox child (uid 1000 bun) and escaped to the host realm: Bun.spawnSync(['id']) -> uid=1000(bun) gid=1000(bun), hostname, marker file written+read back, /proc/<ppid>/environ (ppid == /health pid) leaked DATABASE_URL/CLICKHOUSE_PASSWORD/REDIS_URL/ENCRYPTION_KEY/JWT_SECRET, run nonce echoed; control 3.38.0 rejected the same template 400 'JavaScript payloads are not available. Switch the webhook to Message.' and a seeded pre-upgrade javascript row failed delivery with ProviderError (no execution, no nonce); message webhooks and legitimate templates unchanged |
| CVE-2026-156529 | PASS | 154 | evidence/CVE-2026-156529.pcap | poc/cve-2026-156529.py | REPORT-CVE-2026-156529.md | OpenPanel 3.37.0 tRPC enforceAccess (packages/core/src/rpc/base.ts ramda has() on the SuperJSON-deserialised raw input): read-only attacker session (AttackerProject) got 403 with plain {'projectId':'VictimProject'} but HTTP 200 with {'__proto__':{'projectId':'VictimProject'}} on dashboard.list (dash_vic_1/2), notification.list (customer e-mails/ORD-9001), organization.get with __proto__.organizationId (VictimOrg subscription cus_victim_9001) and conversation.rename (row written into VictimProject/VictimOrg, title echoes the run nonce); no session 401; control 3.38.1 rejects every poisoned input 400 'Input may only contain plain objects, arrays and dates' (rejectNonPlainInput) while own-project and plain-403 baselines are unchanged |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.37.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`openpanel:3.37.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f op-lab-156530 >/dev/null 2>&1 || true
docker run -d --name op-lab-156530 \
    -p 127.0.0.1:28080:8080 -p 127.0.0.1:28081:8081 \
    -p 127.0.0.1:28082:8082 -p 127.0.0.1:28083:8083 "$IMG"
# 等就绪（约 2-3 秒内四个实例都起来）
for p in 28080 28081 28082 28083; do curl -sS --noproxy '*' http://127.0.0.1:$p/health; echo; done
```

（`run-app.sh` 用 `-P` 会随机分配宿主端口——`-P` 每次重新分配，必须 `docker port <容器名>` 现查；
本交付/复现使用的固定映射是 28080→8080、28081→8081、28082→8082、28083→8083。同机若端口已被占用，
改映射即可；每个 PoC 用 `--target http://127.0.0.1:<P>` 指定目标、默认取 `<P>+1` 作为对照端口，
或用 `--control`。）

| 宿主端口（本实验固定映射） | 容器端口 | 实例 | 角色 |
|---|---|---|---|
| 127.0.0.1:28080 | 8080 | OpenPanel **3.37.0** webhook registry（`APP_MODE=337`） | **CVE-2026-156530 受害目标** |
| 127.0.0.1:28081 | 8081 | OpenPanel **3.38.0** webhook registry（`APP_MODE=338`） | CVE-2026-156530 修复对照 |
| 127.0.0.1:28082 | 8082 | OpenPanel **3.37.0** tRPC enforceAccess（`PROTO_MODE=337`） | **CVE-2026-156529 受害目标** |
| 127.0.0.1:28083 | 8083 | OpenPanel **3.38.1** tRPC enforceAccess（`PROTO_MODE=3381`） | CVE-2026-156529 修复对照 |

容器内 4 个 Bun 进程（用户 `bun`，uid 1000），共用一份 `server.ts`（webhook lab）与
`proto-lab.ts`（tRPC lab）。

### webhook lab（8080 / 8081）

- `GET /` —— 首页 HTML（`<title>OpenPanel Webhook Lab</title>`）
- `GET /health` —— `{"ok":true,"openpanel_version":"3.37.0","webhook_javascript":"enabled",...}`
- `POST /api/integrations/webhook` —— 等价 `integration.createOrUpdate`（webhook）。
  body：`{"id"?, "name", "projectId", "config":{"type":"webhook","url","headers","mode":"message"|"javascript","javascriptTemplate"?}}`；
  `mode=javascript` 时走 `webhookServer.validateConfig` → 真实 `validate()`；不合法返回 400
  `Invalid config: <validator error>`
- `POST /api/notifications/trigger` —— 等价通知规则触发 → `webhookServer.notification.deliver`。
  body：`{"integrationId", "notification":{"title","message"}, "payload":{"type":"event","event":{...}}}`
- `GET /api/integrations/webhook` —— 已存 webhook 列表（header 值脱敏）
- `POST /api/lab/legacy-webhook` —— **仅 3.38.0 对照实例**：直接存入一行 javascript 配置（模拟升级前
  已保存的行），用于验证 3.38.0 的 `deliver` 不执行已存模板

认证语义（无真实账号；用请求头模拟项目成员）：`Authorization: Bearer <session>`（缺 → 401）、
`x-openpanel-project-role: write`（`read` → 403）、`x-openpanel-project-id: <project>`。
PoC 用 `Authorization: Bearer lab-session-token`、`x-openpanel-project-id: proj_lab`、
`x-openpanel-project-role: write`。

### tRPC lab（8082 / 8083）

- `GET /health` —— `{"service":"openpanel-trpc-lab","openpanel_version":"3.37.0","superjson":"2.2.2","input_guard":"none (ramda has())"|"rejectNonPlainInput",...}`
- `GET /api/trpc/<procedure>?input=<urlencoded {"json": <input>}>`（query）与
  `POST /api/trpc/<procedure>` body `{"json": <input>}`（mutation）—— tRPC + SuperJSON 信封；
  响应 `{"result":{"data":{"json":<data>}}}` 或 `{"error":{"json":{"message","code","data":{...}}}}`
- procedure（名字与输入 schema 照 v3.37.0）：`dashboard.list`、`notification.list`（`{projectId}`）、
  `organization.get`（`{organizationId}`）、`conversation.rename`（mutation、`readOnlyMutation`，
  `{id,title,projectId}`）
- 会话：请求头 `x-openpanel-session`。fixture：`lab-session-attacker` = `user_attacker`，对
  `AttackerProject` 只有 **read** 权限（`AttackerOrg`）；`lab-session-victim` 管 `VictimProject`/`VictimOrg`

### 容器环境变量（dummy 凭据，模拟 worker 进程环境）

`DATABASE_URL` / `CLICKHOUSE_URL` / `CLICKHOUSE_USER` / `CLICKHOUSE_PASSWORD` / `REDIS_URL` /
`ENCRYPTION_KEY` / `JWT_SECRET` / `ROLE=all`，取值见 Dockerfile（如
`postgres://openpanel:OP_DB_S3CRET_156530@postgres:5432/openpanel`）。这些是靶场占位值，不是真凭据；
漏洞点在于模板逃逸后能读到它们，真实部署里这里放的是生产库/ClickHouse/Redis/加密密钥。

## 溯源（镜像里跑的是 OpenPanel 原样源码 + 标签锁定版本的真依赖）

| 项 | 值 |
|---|---|
| 上游仓库 / tag | `Openpanel-dev/openpanel` tag `v3.37.0`（受害）、`v3.38.0`、`v3.38.1`（修复对照）；tarball `codeload.github.com/.../tar.gz/refs/tags/<tag>` |
| 原样复制的模块（v3.37.0） | `packages/core/src/shared/js-runtime/`（8 个运行时文件，逐字节相同） |
| 原样复制的模块（v3.38.1，仅对照） | `packages/core/src/rpc/input-guard.ts` → `input-guard-3381.ts`（`findNonPlainInput`） |
| 运行时 | Bun **1.4.4**（上游 `apps/api/Dockerfile` 的 `BUN_VERSION=1.4.4`），镜像基础 `oven/bun:1.4.4-slim` |
| 依赖（版本取自上游 tag） | `@babel/parser` 7.29.7、`superjson` 2.2.2（带 copy-anything 3.0.5）、`ramda` 0.29.1、`zod` 4.6.7 |
| 重写的胶水（非原样） | `registry-337.ts` / `registry-338.ts`（按对应 tag `registry.ts` 的 `webhookServer.validateConfig` / `notification.deliver`）、`server.ts`（webhook HTTP 面）、`proto-lab.ts`（tRPC 传输/中间件编排/procedure handler 的精简模拟，见文件头注释） |

js-runtime 文件 sha256（与 v3.37.0 tag 内文件一致，v3.38.0 / v3.38.1 / v3.38.2 也完全一致；镜像内
`/app/UPSTREAM.txt` 记了一份）：

| 文件 | sha256 |
|---|---|
| `validate.ts` | `bd7a302ad08d176620356aa9941d3880d112e3290b055840cc25b53f1dd39ffa` |
| `execute.ts` | `4375eb8adef2b4d5d9eba6340810d0353f656ea086a575428fec6b1854ef81fe` |
| `sandbox-child.ts` | `93cfc2f864b6695779fa50ffff19866bc6c249aeb3c4bf9c8f84016ec20fd674` |
| `ast-walker.ts` | `7ada9e82ad6decdc2041b03c3d017e544b6971373f78db5731925d3befd1fc19` |
| `constants.ts` | `ee8aae8519040e87fbfd3fed648ce8055de1b3f6320572aaa5c2df3cf884281d` |
| `concurrency-limit.ts` | `0f053d331c66fb6464ccc45d48424d960f100c0033a16ac99d56bfab28c9058c` |
| `sandbox-protocol.ts` | `911346158b710d0dc7c7aab5f00b7061de4108f0a4c7a8b29c856fb441634bfd` |
| `index.ts` | `c3fb4798572ec74be396cda44c896b709bcfe2a1270e229161d258f06c21362a` |
| `input-guard-3381.ts`（v3.38.1） | `f5f3b23c968b3f73aedc32c6b09d5ffc25a78d47584d64b6226c5776054f183e` |

**修复方式提示（CVE-2026-156530，重要）**：v3.38.0 并没有修校验器——`packages/core/src/shared/js-runtime/`
在 v3.37.0、v3.38.0、v3.38.1、v3.38.2 之间 `diff -r` 为空（逐字节相同），3.38.0 是把 webhook 的
JavaScript payload 模式**整条下线**（`registry.ts`：`validateConfig` 对 `mode=javascript` 直接返回
`JavaScript payloads are not available. Switch the webhook to Message.`；`deliver` 对已存 javascript
行抛 `ProviderError`）。别把 3.38.0 对照实例的 `"unavailable"` 当成「校验器修好了」。

**修复方式（CVE-2026-156529）**：v3.38.1 增加了 `rejectNonPlainInput`（`findNonPlainInput` 拒收非
plain object / 含 `__proto__`/`constructor`/`prototype` 键的输入，400）并把 `enforceAccess` 的
`ramda.has('projectId', rawInput)` 换成直接读值的 `readScopeId`（继承来的 id 也会被校验 → 403）。

## 一键验证

```bash
# 种子 CVE-2026-156530（target 28080，control 默认 28081）
python3 poc/cve-2026-156530.py --target http://127.0.0.1:28080
# 末行应为：REPRO_VERDICT: PASS ...
bash <插件根>/kit/scripts/repro-verify.sh poc/cve-2026-156530.py \
  --target http://127.0.0.1:28080 --cve CVE-2026-156530 --project . \
  --capture-filter "tcp port 28080 or tcp port 28081" --iface lo --update-manifest

# 扩展候选 CVE-2026-156529（target 28082，control 默认 28083）
python3 poc/cve-2026-156529.py --target http://127.0.0.1:28082
# 末行应为：REPRO_VERDICT: PASS ...
bash <插件根>/kit/scripts/repro-verify.sh poc/cve-2026-156529.py \
  --target http://127.0.0.1:28082 --cve CVE-2026-156529 --project . \
  --capture-filter "tcp port 28082 or tcp port 28083" --iface lo --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

PoC 断言摘要：

- `cve-2026-156530.py`：两端 `/health` 版本与模式 → 认证对照（无 session 401 / read 角色 403）→
  `mode=message` 基线（两端一致）→ 3.37.0 合法 javascript 模板正常转换 → 4 个直接逃逸形态全部 400 →
  恶意模板保存 200 → 触发投递 200：`uid=1000(bun)`、容器 hostname、marker 写入回读、
  `/proc/<ppid>/environ`（ppid == `/health` 返回的 3.37.0 进程 pid）泄露
  `DATABASE_URL`/`CLICKHOUSE_PASSWORD`/`REDIS_URL`/`ENCRYPTION_KEY`/`JWT_SECRET`、nonce 回显 →
  3.38.0 同模板保存 400 → 3.38.0 预置已存 javascript 行投递 500 `ProviderError` 且无执行/无 nonce。
- `cve-2026-156529.py`：两端 `/health`（3.37.0 `ramda has()` vs 3.38.1 `rejectNonPlainInput`）→
  无 session 401 → 自己项目 200（两端基线）→ 明文 `projectId: VictimProject` 403 →
  `{"__proto__":{"projectId":"VictimProject"}}` 越权读 dashboards / notifications（客户邮箱、`ORD-9001`）→
  `{"__proto__":{"organizationId":"VictimOrg"}}` 越权读组织订阅字段 → `conversation.rename` mutation 在
  受害者项目建会话行（title 回显 nonce）→ 3.38.1 对照对 4 个 `__proto__` 请求全部 400，明文 403 基线不变。

## 已知现象（不是镜像坏了）

- **PoC 开头等 1.2s、结尾等 1.5s**（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包
  留出排空缓冲的时间；抓包在 PoC 退出后立刻被 stop，最后几毫秒的包可能来不及读走。
- 3.37.0 webhook lab 触发投递时会在容器 `/tmp` 下生成 `openpanel_js_pwned_<nonce>` 文件（模板自己写的）；
  这正是「任意文件写入」的证据，`docker exec` 进去能看到。
- 修复对照实例对恶意输入返回 HTTP 400 / 500 `ProviderError`，是**预期行为**（拒绝/不执行），不是故障。
- 4 个进程各自写一行 `{"event":"listening",...}` JSON 日志；健康检查每 10s 请求 `127.0.0.1:8080/health`。
- 每次 `docker restart` 后进程 pid 会变（webhook PoC 断言 `ppid == /health 的 pid`，不写死数字）。
- 容器以非 root 用户 `bun`（uid 1000）运行，没有额外 capability/特权；`id` 输出 `uid=1000(bun)` 即该账号。
- tRPC lab 的 `__proto__` 在 GET 里是 URL-encoded query 的一部分，在 mutation 里在 POST body 里；
  `tshark` 看请求行会更易读（见各报告 §5.1 的复核命令）。

## 安全声明

- 该镜像是**故意包含漏洞的靶场**：3.37.0 的 webhook 实例可被模板触发 worker 宿主 realm 的任意 JS/
  系统命令执行（以容器内 `bun` 用户身份）；3.37.0 的 tRPC 实例可被任意已认证（含只读）会话越权读/写
  其他项目。
- 默认映射只绑 `127.0.0.1`；**严禁**改成 `0.0.0.0` 或用 `-P` 发布到公网/不可信网络。
- 镜像里的凭据全是 dummy 占位值；不要把它们当成真凭据使用。
- 做完实验请 `docker rm -f op-lab-156530`。

## 这个环境不展示什么（边界）

- **不是完整 OpenPanel 部署**：没有 Postgres / ClickHouse / Redis / Prisma / 前端 / 真实队列 / 真实 tRPC
  服务器。webhook lab 用内存 map + 请求头模拟认证与存储，`deliver` 的最后一步 `postWebhook`（向用户 URL
  发 POST）在无外网出口的靶场里改为把 body 原样返回在响应 `delivery.webhook_body`。
- tRPC lab 的传输层、中间件编排和 4 个 procedure handler 是精简模拟（procedure 名与 Zod schema 照
  v3.37.0），数据是内存 fixture；其它同样受影响的 procedure（`report.list`、`share.dashboardSettings`、
  `widget.get` 等）未逐一模拟/实测。
- 3.38.0 的「已存 javascript 行不执行」对照依赖仅存在于对照实例的 `POST /api/lab/legacy-webhook`
  预置行（3.38.0 的正常保存路径已拒绝 javascript 模式）。
- 未测：3.32.0–3.36.x 的每个 tag（js-runtime 在 v3.32.0 / v3.37.0 / v3.38.0 / v3.38.1 / v3.38.2 一致已用
  diff 验证）、其它绕过变体、真实凭据拿到后的连库利用、`apps/start` 前端。
- 扩展检索选出的另一个候选 `CVE-2026-156531`（ingest 流水线敏感 URL 参数暴露，3.38.2 修复）本轮**未尝试**。
- 完整边界、对照表与「没测的部分」见 `REPORT-CVE-2026-156530.md` / `REPORT-CVE-2026-156529.md` §2、§6、§7。
