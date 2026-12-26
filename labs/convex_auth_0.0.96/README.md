# convex-auth 0.0.96 —— 复现镜像 + CVE-2026-159421 复现交付

本目录是交付根目录。包含一个基于 npm 包 `@convex-dev/auth@0.0.96`（**真实 npm 包**，未改动库代码）
的最小 Convex Auth 应用环境（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-159421`（CWE-287 / CWE-307；NVD CVSS 3.1 7.4 HIGH、CVSS 4.0 9.1 CRITICAL）：
  Convex Auth `>= 0.0.25, < 0.0.97` 的 `verifyCodeAndSignInImpl()` / `verifyCodeOnly()`
  只在请求带 `email`/`phone` 时才检查并记录登录限流（`identifier = args.params.email ?? args.params.phone`），
  且 0.0.96 没有「无标识短码」低熵保护、也没有按 `identifier` 绑定账号的校验。
  未认证攻击者提交**只带 `code` 参数**的 `auth:signIn` 请求（无 `email`/`phone`/`provider`/`verifier`）时，
  登录限流整个被跳过，可无限次穷举短 OTP（本演示 4 位）并登录为验证码所属用户（**未认证账号接管**）。
  官方修复 0.0.98（`0.0.97` 缺构建产物无法安装；commit
  `5a14a6df2ef68bf6eead2a00d1df76c957af13ad`，GHSA-hmvv-g278-4x95）：`verifyCodeOnly()` 对
  「无 accountId、无 identifier、无 verifier 且 `code.length < 20`」的短码直接拒绝，并做
  `accountId` / `account.providerAccountId` 绑定；`signIn` 传入 `accountId`。

- 交付契约：`MANIFEST.json`（镜像 digest、slimming、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-159421.md`
- 根因与修复对照：`docs/CVE-2026-159421-root-cause.md`
- PoC：`poc/cve-2026-159421.py`
- 证据：`evidence/CVE-2026-159421.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 镜像 tar：位于交付目录之外的外部 tar 目录；校验和/字节数见 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes`（本交付**不做扩展复现**，未生成 NVD 候选文档）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159421 | PASS | 42755 | evidence/CVE-2026-159421.pcap | poc/cve-2026-159421.py | REPORT-CVE-2026-159421.md | 未认证攻击者：带 email=victim@example.com 10 次错码后 attemptsLeft=0、正确 4 位 OTP 也被限流拒绝（HTTP 400）；随后仅提交 {'params':{'code':..}}（无 email/phone/provider/verifier）继续穷举，限流行数保持 1->1、受害者行仍 attemptsLeft=0，第 3539 次猜测命中并取得受害者会话 token；/api/me 得 name=Victim User/email=victim@example.com/emailVerified=True/vaultKey=VICTIM-VAULT-KEY-0b5d7e21/userId=10000;users，/api/notes 得受害者私有笔记；对照：无/伪造 token 401、带 email 正确码被限流拒绝 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 导入外部 tar 目录里的本镜像 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
docker load -i <外部tar目录>/convex-auth_0.0.96.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'convex-auth:0.0.96$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签可能带本机私有命名空间前缀（见 tar 内 RepoTags），MANIFEST 的 `image.tag`
只记录 `convex-auth:0.0.96` 这段仓库名:版本；导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `node:22-slim`（经本机镜像加速器拉取）；`role=repro`，瘦身后 244,268,205 bytes
  （瘦身前 292,439,854 bytes；方法：多阶段构建 + 去掉 npm 缓存/构建工具 + 去掉运行时不需要的包管理器，
  最后 export/import 拍平成单层。见 MANIFEST `image.slimming`）。
- `/opt/app`：
  - `package.json` / `package-lock.json`：锁定 `@convex-dev/auth@0.0.96`（npm tarball sha256
    `1ff4ea254c1dd09ef500aed9bbcf0fd023b93906cb7ad026bbd46764670b501d`，shasum
    `e59cad14f601f14671f9ef5cc68ef872d4f239c1`）、`convex@1.17.3`、`convex-test@0.0.32`、`jose@5.10.0`；
    `node_modules/` 保留在镜像内可核对脆弱代码
    （`grep -n "const identifier" node_modules/@convex-dev/auth/dist/server/implementation/mutations/verifyCodeAndSignIn.js`
    → 第 23 行 `const identifier = args.params.email ?? args.params.phone;`；
    `grep -c MIN_HIGH_ENTROPY_CODE_LENGTH …` → 0；`grep -c "args.accountId" …` → 0）。
  - `dist/server.mjs`：构建期用 esbuild 把 `server.js` + 上述 npm 包打成的单文件（库代码未改）。
  - `convex/auth.js`：真实 `convexAuth({ providers: [Password({ id: "password", verify, reset, profile }), otpEmailProvider] })`；
    `profile` 做 `params.email.trim().toLowerCase()` 归一化（典型真实应用写法）。
  - `convex/providers.js`：三个**原始 `EmailConfig`**（`type: "email"`、没有 `authorize` 回调；上游测试
    夹具注释为「what real users do when building custom email providers」），
    `generateVerificationToken()` 生成 4 位数字码，`sendVerificationRequest` 把验证码投递到本地
    模拟邮件网关（非邮箱目的地拒绝）：
    - `email-otp`：**顶层** Email OTP 登录 provider（`kind="otp"`，`maxAge` 用库默认 24h）
    - `email-verify-otp` / `email-reset-otp`：`Password` 的 `verify` / `reset` 选项（20 分钟）
  - `convex/schema.js`：`...authTables`（含 `authAccounts` / `authVerificationCodes` /
    `authRateLimits` / `authSessions`）+ `users`（plan/vaultKey）+ `notes`。
  - `convex/users.js` / `convex/notes.js`：受保护 query（`getAuthUserId`）。
  - 后端运行时：官方 `convex-test@0.0.32`（进程内 Convex 模拟：真实 schema 校验、索引查询、
    action/mutation 调度、内存 DB）。
- HTTP 端点（容器内 8080）：
  - `GET /health` → 库版本/provider/演示受害者邮箱/待验证码提供方
  - `POST /api/auth/signin` → 真实 `auth:signIn` action（`{provider?, params?, verifier?, refreshToken?}`）
  - `GET /api/me`、`GET /api/notes` → 校验 `Authorization: Bearer <JWT>`（`jose` + 运行期 JWKS，
    issuer/audience 与库一致）后走 `getAuthUserId` 查询；无/坏 token → 401
  - `GET /api/gateway/mail?to=<email>` → 模拟受害者邮箱收件箱（只有对照组用它读正确验证码以隔离变量；
    攻击阶段不读）
  - `GET /api/debug/ratelimits[?identifier=<id>]` → 查看 `authRateLimits` 行（identifier / attemptsLeft）
  - `GET /api/debug/state` → 各表行数（users/accounts/verificationCodes/rateLimits/sessions）
- 启动时应用用真实库流程自建受害者：用 `email-otp` 请求一次性 OTP 登录码（库把 4 位码写入
  `authVerificationCodes` 并把验证码投递到模拟受害者邮箱的收件箱），为让攻击阶段穷举次数显著超过
  10 次限流上限，启动时会重新请求直到随机码数值 `>= 1000`（最多 50 次）；再给 user 打上
  `name=Victim User`、`plan=enterprise`、`vaultKey=VICTIM-VAULT-KEY-0b5d7e21`，并插入私有笔记
  `VICTIM-PRIVATE-NOTE: Q4 acquisition memo, do not share`。
- 构建材料（`Dockerfile`、`server.js`、`convex/`、`lib/`、`package*.json`、npm 包源码对照、
  `local-test-98/` 0.0.98 固定版对照）不在交付目录，已归档到兄弟目录 `convex_auth_0.0.96_build/`
  （可重跑构建）。

## 启动与访问

镜像不需要任何额外配置或环境变量，默认即监听 `0.0.0.0:8080`：

```bash
docker run -d --name ca-159421 -P convex-auth:0.0.96
# 注意：-P 每次新建容器都会重新分配宿主端口，必须用 docker port 现查
PORT=$(docker port ca-159421 8080/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' "http://127.0.0.1:$PORT/health"
# 预期: {"status":"ok","service":"convex-auth-otp-code-demo","library":"@convex-dev/auth","version":"0.0.96",
#        "providers":["password","email-otp","email-verify-otp","email-reset-otp"],
#        "demo_victim_email":"victim@example.com","pending_code_provider":"email-otp",...}
```

> **安全警告**：
> - `-P` 会把容器 8080 端口发布到宿主机的**所有接口**（含 `0.0.0.0`）；本镜像**没有任何认证
>   保护**，且故意包含漏洞，**严禁暴露到公网或不可信网络**。只应在隔离实验主机使用，或改用
>   `-p 127.0.0.1:<端口>:8080` 只绑回环。
> - 镜像内演示邮箱/账号/笔记均为虚拟数据；邮件网关为本地模拟，不连外网。

## 复现步骤（PoC）

```bash
python3 poc/cve-2026-159421.py --target 127.0.0.1 --port "$PORT"
# 末行应为 REPRO_VERDICT: PASS ...（约 10 秒：对照组 + 仅 code 参数真实穷举）
```

按插件流程（抓包 + 清单回写）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159421.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-159421 \
    --capture-port "$PORT" --iface lo --project . --update-manifest --timeout 180
```

PoC 内容：健康检查；无/伪造 token 401 对照；干净初始态检查（`authVerificationCodes=1, rateLimits=0`）；
对照（带 `email=victim@example.com` 时登录限流确实生效：10 次错码后 `attemptsLeft=0`，
**正确** 4 位 OTP 也被限流拒绝）；随后在受害者标识已被锁的情况下，**不读受害者邮箱**，
只提交 `{"params":{"code":"0000".."9999"}}`（无 `provider`/`email`/`phone`/`verifier`）穷举 4 位 OTP，
命中返回受害者会话 token，并用它访问 `/api/me`、`/api/notes` 读出受害者资料与私有笔记；
同时校验攻击期间 `authRateLimits` 行数不变（1→1）、受害者行仍被锁、验证码被消费（1→0）。
PoC 在开始/结束处各留 1.5s 余量（`POC_WARMUP_SECS`/`POC_FLUSH_SECS`），便于宿主机 dumpcap 在
请求前后完成附加与落盘；可用 `--max-attempts` 限制穷举次数（默认 10000，覆盖 4 位码全空间）。

## 已知现象

- 启动日志里有一行 `{"seed":"victim OTP pending","code_ge":1000}` 是预期行为（启动时为受害者
  重新请求 OTP 直到随机 4 位码 `>= 1000`）；`/health` 的 `mails_captured` 会是 1。
- 容器启动时一次性 OTP 码有效期 24h（库默认）；如果容器跑了很久或被人用掉，重启容器即可恢复初始态
  （PoC 里的「干净初始态」断言会检查这一点）。
- `/api/me` 返回的 `userId` 形如 `10000;users`（`convex-test` 内存 DB 的 id）——正常。

## 边界提示（这个环境不展示什么）

- **`Password` 的 `verify`/`reset` 验证码不能以「仅 code」方式打**：0.0.96 的 `Password` 流先按
  `params.email` 调 `retrieveAccount()`（未带 email 实测 `HTTP 400 {"error":"InvalidAccountId"}`），
  带上 email 后 `identifier` 有值、限流照常生效；且 `auth:signIn` action 的 `allowExtraProviders:false`
  使 extraProviders 在仅 code 路径下解析不到。本环境复现的「仅 code 参数」路径是**顶层 OTP provider**
  （`email-otp`）。
- 演示 OTP 是 **4 位**数字码以便单次运行内完成真实穷举；6 位码（10^6）是同一缺陷的 100 倍请求量，
  未实跑。手机 OTP 与邮件 OTP 共用同一代码路径，未单独实测。
- 镜像内是官方 `convex-test` 进程内运行时 + 本地模拟邮件网关，不是真实 Convex 云端/自托管部署。
- 0.0.97 未测（发布时缺构建产物无法安装，公告说明 0.0.98 含同一修复）；0.0.98 固定版对照仅本地
  验证（构建材料在 `convex_auth_0.0.96_build/local-test-98/`），未纳入本交付镜像。
- 本交付不做扩展复现，未生成 `docs/CVE-2026-159421-nvd-candidates.md`。
