# convex-auth 0.0.98 —— 复现镜像 + CVE-2026-159417 复现交付

本目录是交付根目录。包含一个基于 npm 包 `@convex-dev/auth@0.0.98`（**真实 npm 包**，未改动库代码）
的最小 Convex Auth 应用环境（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-159417`（CWE-287，CVSS 4.0 9.3 CRITICAL）：Convex Auth < 0.0.99 的
  `createVerificationCodeImpl()` 对 `type: "phone"` 登录 provider（SMS OTP）仍使用
  `identifier = email ?? phone`：客户端提交的 `email` 参数会覆盖 `phone` 成为账号标识与 OTP
  目的地。未认证攻击者提交 `{email: <自己的手机号>, phone: <受害者手机号>}` 时，OTP 发到攻击者
  手机，而新建的 authAccounts 行因 `uniqueUserWithVerifiedPhone(phone)` 命中受害者用户并挂到
  受害者名下；攻击者验证自己收到的验证码后即获得受害者会话/JWT（**未认证账号接管**）。
  变体：已登录自己的账号时提交 `{email: <自己的账号标识>, phone: <任意手机号>}` 可把任意手机号
  标记为已验证。官方修复 0.0.99（commit `a0474d3b`）：`identifier = provider.type === "email" ? email : phone`，
  且验证码只记录/采信与 provider 类型匹配的 `emailVerified`/`phoneVerified`。

- 交付契约：`MANIFEST.json`（镜像 digest、slimming、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-159417.md`
- 根因与修复对照：`docs/CVE-2026-159417-root-cause.md`
- PoC：`poc/cve-2026-159417.py`
- 证据：`evidence/CVE-2026-159417.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 镜像 tar：位于交付目录之外的外部 tar 目录；校验和/字节数见 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes`（本交付**不做扩展复现**，未生成 NVD 候选文档）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159417 | PASS | 185 | evidence/CVE-2026-159417.pcap | poc/cve-2026-159417.py | REPORT-CVE-2026-159417.md | 未认证攻击者 signIn(sms, email=+15550100002, phone=+15550100001) 使 OTP 发到攻击者手机号并把新账户绑定到受害者用户；验证后 /api/me 返回受害者 name=Victim User/vaultKey=VICTIM-VAULT-KEY-7f3a9c2e/userId=10000;users（email 被改写为 +15550100002），/api/notes 返回受害者私有笔记；对照：无/伪造 token 401、正常注册控制号只得空账号（userId=10006;users, vaultKey=null）、任意手机号 +15550100005 在攻击者账号被标记已验证 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 导入外部 tar 目录里的本镜像 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
docker load -i <外部tar目录>/convex-auth_0.0.98.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'convex-auth:0.0.98$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签可能带本机私有命名空间前缀（见 tar 内 RepoTags），MANIFEST 的 `image.tag`
只记录 `convex-auth:0.0.98` 这段仓库名:版本；导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `node:22-slim`（经本机镜像加速器拉取）；`role=repro`，瘦身后 244,252,365 bytes
  （瘦身前 292,424,529 bytes；方法见 MANIFEST `image.slimming`）。
- `/opt/app`：
  - `package.json` / `package-lock.json`：锁定 `@convex-dev/auth@0.0.98`（tarball sha256
    `c0595f08cb3cdd3850575a3153d62b7584e99d6625f54b8d31d81337a90e7861`）、`convex@1.17.3`、
    `convex-test@0.0.32`、`jose`；`node_modules/` 保留在镜像内可核对脆弱代码
    （`grep -c "email ?? phone" node_modules/@convex-dev/auth/dist/server/implementation/mutations/createVerificationCode.js` → 3）。
  - `dist/server.mjs`：构建期用 esbuild 把 `server.js` + 上述 npm 包打成的单文件（库代码未改）。
  - `convex/auth.js`：`convexAuth({ providers: [smsProvider, emailProvider] })`（真实 `convexAuth()`）。
  - `convex/providers.js`：`smsProvider = Phone({ id: "sms", ... })`（官方 `Phone()` helper；
    `sendVerificationRequest` 按官方 TwilioOTP 示例把 OTP 投递到库传入的 `identifier`，模拟短信
    网关；非 E.164 目的地拒绝，与 Twilio 一致），`emailProvider = Email({ id: "email-otp", ... })`。
  - `convex/schema.js`：`...authTables`（来自 `@convex-dev/auth/server`）+ `users`（email/phone
    索引 + plan/vaultKey）+ `notes`。
  - `convex/users.js` / `convex/notes.js`：受保护 query（`getAuthUserId`）。
  - 后端运行时：官方 `convex-test@0.0.32`（进程内 Convex 模拟：真实 schema 校验、索引查询、
    action/mutation 调度、内存 DB）。
- HTTP 端点（容器内 8080）：
  - `GET /health` → 库版本/提供方/受害者演示手机号
  - `POST /api/auth/signin` → 真实 `auth:signIn` action（`{provider, params, verifier?}`）
  - `GET /api/me`、`GET /api/notes` → 校验 `Authorization: Bearer <JWT>`（`jose` + 运行期 JWKS，
    issuer/audience 与库一致）后走 `getAuthUserId` 查询；无/坏 token → 401
  - `GET /api/gateway/sms?to=<phone>` / `GET /api/gateway/mail?to=<email>` → 模拟手机/邮箱收件箱
    （复现中代替「攻击者看自己手机收到的短信」；只按库传入的 `identifier` 投递）
- 启动时应用用真实库流程自建受害者：`+15550100001`（name=`Victim User`、plan=`enterprise`、
  vaultKey=`VICTIM-VAULT-KEY-7f3a9c2e`、一条私有笔记 `VICTIM-PRIVATE-NOTE...`）。
- 构建材料（`Dockerfile`、`server.js`、`convex/`、`lib/`、`package*.json`、固定版 0.0.99 对照
  构建目录）不在交付目录，已归档到兄弟目录 `convex-auth_0.0.98_build/`（可重跑构建）。

## 启动与访问

镜像不需要任何额外配置或环境变量，默认即监听 `0.0.0.0:8080`：

```bash
docker run -d --name ca-159417 -P convex-auth:0.0.98
PORT=$(docker port ca-159417 8080/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' "http://127.0.0.1:$PORT/health"
# 预期: {"status":"ok","service":"convex-auth-phone-signin-demo","library":"@convex-dev/auth","version":"0.0.98",...}
```

> **安全警告**：
> - `-P` 会把容器 8080 端口发布到宿主机的**所有接口**（含 `0.0.0.0`）；本镜像**没有任何认证
>   保护**，且故意包含漏洞，**严禁暴露到公网或不可信网络**。只应在隔离实验主机使用，或改用
>   `-p 127.0.0.1:<端口>:8080` 只绑回环。
> - 镜像内演示手机号/账号/笔记均为虚拟数据；短信/邮件网关为本地模拟，不连外网。

## 复现步骤（PoC）

```bash
python3 poc/cve-2026-159417.py --target 127.0.0.1 --port "$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
```

按插件流程（抓包 + 清单回写）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159417.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-159417 \
    --capture-port "$PORT" --iface lo --project . --update-manifest
```

PoC 内容：健康检查；无/伪造 token 401 对照；控制号正常注册只得到自己的空账号；变体（任意手机号
被标记已验证）；主攻击（`email=+15550100002, phone=+15550100001` → 攻击者手机收到 OTP →
verify 得 token → `/api/me` 返回受害者资料、`/api/notes` 返回受害者私有笔记）。
PoC 在开始/结束处各留了 1.5s 余量（`POC_WARMUP_SECS`/`POC_FLUSH_SECS`），便于宿主机 dumpcap
在请求前后完成附加与落盘。

## 边界提示

- NVD/VulnCheck 的「submit a victim's email alongside their own phone number」措辞在真实 Twilio
  语义下按字面不可用（`identifier=email`，短信网关会拒绝把验证码发往邮箱地址）；实测可复现的
  接管路径是 `email` 参数取攻击者自己的手机号、`phone` 参数取受害者手机号。详见报告 §7。
- 固定版 `@convex-dev/auth@0.0.99` 对照仅本地验证（PoC FAIL，OTP 发往受害者手机号），其镜像
  构建材料在 `convex-auth_0.0.98_build/docker-fixed/`，未纳入本交付。
