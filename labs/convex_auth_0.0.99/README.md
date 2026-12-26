# convex-auth 0.0.99 —— 复现镜像 + CVE-2026-159420 复现交付

本目录是交付根目录。包含一个基于 npm 包 `@convex-dev/auth@0.0.99`（**真实 npm 包**，未改动库代码）
的最小 Convex Auth 应用环境（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-159420`（CWE-307，CVSS 7.4 HIGH）：Convex Auth < 0.0.100 的
  `verifyCodeAndSignInImpl()` 把「邮箱验证码/重置码失败次数限制」的计数键取成**客户端提交的
  `params.email` 原始字符串**。应用 `Password` provider 配了 `verify` 或 `reset` 选项、且
  `profile` 会改写 email（例如 `trim()`/`toLowerCase()`）时，同一受害者邮箱的等价变体
  （尾部/前导空白、制表符、大小写变化……）各自拥有独立的 `authRateLimits` 计数行，未认证攻击者
  因此可以无限次穷举邮件验证码/重置码并登录为受害者（**未认证账号接管**）。
  官方修复 0.0.100（commit `7a5faf91323a411acb3cfea4faa96c74cc480769`，GHSA-2rvq-qw9x-f762）：
  `identifier` 改为从 `args.accountId` 对应账号的 `providerAccountId` 取；另外 `Password`
  `reset` 流拒绝 `code` 参数、`email-verification` 流拒绝已验证邮箱。

- 交付契约：`MANIFEST.json`（镜像 digest、slimming、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-159420.md`
- 根因与修复对照：`docs/CVE-2026-159420-root-cause.md`
- PoC：`poc/cve-2026-159420.py`
- 证据：`evidence/CVE-2026-159420.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 镜像 tar：位于交付目录之外的外部 tar 目录；校验和/字节数见 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes`（本交付**不做扩展复现**，未生成 NVD 候选文档）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159420 | PASS | 166160 | evidence/CVE-2026-159420.pcap | poc/cve-2026-159420.py | REPORT-CVE-2026-159420.md | 未认证攻击者：规范邮箱 victim@example.com 10 次失败后 attemptsLeft=0、正确重置码被限流拒绝；改用 profile 归一化等价变体（'victim@example.com'+空格/制表符、大小写）各自独立计数（authRateLimits 行数=1383）；不读邮箱，以变体邮箱穷举 4 位码：reset 流第 7480 次猜测（748 个变体）、email-verification 流第 6342 次猜测分别取得受害者会话 token，/api/me 得 name=Victim User/email=victim@example.com/vaultKey=VICTIM-VAULT-KEY-9c4e1b77/userId=10000;users，/api/notes 得受害者私有笔记；对照：无/伪造 token 401、规范邮箱正确码被限流拒绝 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 导入外部 tar 目录里的本镜像 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
docker load -i <外部tar目录>/convex-auth_0.0.99.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'convex-auth:0.0.99$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签可能带本机私有命名空间前缀（见 tar 内 RepoTags），MANIFEST 的 `image.tag`
只记录 `convex-auth:0.0.99` 这段仓库名:版本；导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `node:22-slim`（经本机镜像加速器拉取）；`role=repro`，瘦身后 244,273,528 bytes
  （瘦身前 292,446,556 bytes；方法见 MANIFEST `image.slimming`）。
- `/opt/app`：
  - `package.json` / `package-lock.json`：锁定 `@convex-dev/auth@0.0.99`（tarball sha256
    `feb01bfd8c8fc7fef136f08966ddf0b953495885ccbd6f18363c40581f71cb29`）、`convex@1.17.3`、
    `convex-test@0.0.32`、`jose`；`node_modules/` 保留在镜像内可核对脆弱代码
    （`grep -c "params.email ?? params.phone" node_modules/@convex-dev/auth/dist/server/implementation/mutations/verifyCodeAndSignIn.js` → 1）。
  - `dist/server.mjs`：构建期用 esbuild 把 `server.js` + 上述 npm 包打成的单文件（库代码未改）。
  - `convex/auth.js`：真实 `convexAuth({ providers: [Password({ id: "password", verify, reset, profile })] })`；
    `profile` 做 `params.email.trim().toLowerCase()` 归一化（受影响应用的典型写法）。
  - `convex/providers.js`：`email-verify-otp` / `email-reset-otp` 两个**原始 EmailConfig**
    （`type: "email"`、没有 `authorize` 回调；上游测试夹具注释为「what real users do when
    building custom email providers」），`generateVerificationToken()` 生成 4 位数字码，
    `sendVerificationRequest` 把验证码投递到本地模拟邮件网关（非 E.164/非邮箱目的地拒绝）。
  - `convex/schema.js`：`...authTables`（含 `authAccounts` / `authVerificationCodes` /
    `authRateLimits`）+ `users`（plan/vaultKey）+ `notes`。
  - `convex/users.js` / `convex/notes.js`：受保护 query（`getAuthUserId`）。
  - 后端运行时：官方 `convex-test@0.0.32`（进程内 Convex 模拟：真实 schema 校验、索引查询、
    action/mutation 调度、内存 DB）。
- HTTP 端点（容器内 8080）：
  - `GET /health` → 库版本/provider/演示受害者邮箱
  - `POST /api/auth/signin` → 真实 `auth:signIn` action（`{provider, params, verifier?}`）
  - `GET /api/me`、`GET /api/notes` → 校验 `Authorization: Bearer <JWT>`（`jose` + 运行期 JWKS，
    issuer/audience 与库一致）后走 `getAuthUserId` 查询；无/坏 token → 401
  - `GET /api/gateway/mail?to=<email>` → 模拟受害者邮箱收件箱（只有对照组用它读正确验证码以
    隔离变量；攻击阶段不读）
  - `GET /api/debug/ratelimits[?identifier=<id>]` → 查看 `authRateLimits` 行（每个邮箱变体一行）
- 启动时应用用真实库流程自建受害者：`signUp` (`victim@example.com`) → 触发 verify 邮件码 →
  给 user 打上 `name=Victim User`、`plan=enterprise`、`vaultKey=VICTIM-VAULT-KEY-9c4e1b77`、
  一条私有笔记 `VICTIM-PRIVATE-NOTE...`。
- 构建材料（`Dockerfile`、`server.js`、`convex/`、`lib/`、`package*.json`、固定版 0.0.100 对照
  构建目录）不在交付目录，已归档到兄弟目录 `convex_auth_0.0.99_build/`（可重跑构建）。

## 启动与访问

镜像不需要任何额外配置或环境变量，默认即监听 `0.0.0.0:8080`：

```bash
docker run -d --name ca-159420 -P convex-auth:0.0.99
PORT=$(docker port ca-159420 8080/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' "http://127.0.0.1:$PORT/health"
# 预期: {"status":"ok","service":"convex-auth-password-email-code-demo","library":"@convex-dev/auth","version":"0.0.99",...}
```

> **安全警告**：
> - `-P` 会把容器 8080 端口发布到宿主机的**所有接口**（含 `0.0.0.0`）；本镜像**没有任何认证
>   保护**，且故意包含漏洞，**严禁暴露到公网或不可信网络**。只应在隔离实验主机使用，或改用
>   `-p 127.0.0.1:<端口>:8080` 只绑回环。
> - 镜像内演示邮箱/账号/笔记均为虚拟数据；邮件网关为本地模拟，不连外网。

## 复现步骤（PoC）

```bash
python3 poc/cve-2026-159420.py --target 127.0.0.1 --port "$PORT"
# 末行应为 REPRO_VERDICT: PASS ...（约 1 分钟：两次真实穷举 + 对照组）
```

按插件流程（抓包 + 清单回写）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159420.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-159420 \
    --capture-port "$PORT" --iface lo --project . --update-manifest --timeout 180
```

PoC 内容：健康检查；无/伪造 token 401 对照；规范 `victim@example.com` 10 次错码后
`attemptsLeft=0` 且**正确**验证码仍被限流拒绝（对照）；同一邮箱的制表符/空白/大小写变体
各自独立计数；不读受害者邮箱，用变体邮箱穷举 4 位码，分别从 `Password` 的 `reset`（重置码）
与 `email-verification`（邮箱验证码）两条路径拿到受害者会话 token，访问 `/api/me`、`/api/notes`
读出受害者资料与私有笔记（账号接管）。PoC 在开始/结束处各留了 1.5s 余量
（`POC_WARMUP_SECS`/`POC_FLUSH_SECS`），便于宿主机 dumpcap 在请求前后完成附加与落盘；
可用 `--max-attempts` 限制穷举次数（默认 10000，覆盖 4 位码全空间）。

## 边界提示

- 受影响配置：`Password` provider 配了 `verify` 或 `reset` 选项 **且** `profile` 会改写 email
  （trim/lowercase 等）**且** 邮件码 provider 没有会严格比对 `params.email` 的 `authorize`
  回调（本镜像用原始 EmailConfig；若用 `Email()` 包装器，默认 `authorize` 会挡住变体）。
- 演示 provider 使用 4 位 OTP 以便单次 PoC 运行内完成真实穷举；6 位码同一路径可行，只是请求量
  线性放大（约 10^6 次 `auth:signIn`）。
- 0.0.100 固定版对照仅本地验证（PoC FAIL：`reset`+`code` 被拒绝、`email-verification` 的
  计数键改为账号的 `providerAccountId`），其构建材料在 `convex_auth_0.0.99_build/local-test-100/`，
  未纳入本交付镜像。
