# Teable 社区版 release.2026-11-23T07-19-00Z.1727 —— CVE-2026-160088 / CVE-2026-160898 漏洞复现环境

单容器漏洞复现镜像：Teable（NestJS 后端 + Next.js 前端）+ PostgreSQL 15 + Redis + 一个
本机 mock Apple token 端点。用于复现 **CVE-2026-160088**（AppleStrategy.readProfile()
信任未签名 `user` 表单字段 email → 未认证接管任意账号，含管理员）。

同一镜像同时复现 **CVE-2026-160898**（link 字段存储键 `fkHostTableName` / `selfKeyName` /
`foreignKeyName` 无基础校验的授权绕过：已认证普通用户可把 link 字段存储指向任意表，触发
加列/加约束并可在删字段时 DROP 该表）。

- 漏洞结论与证据见 `REPORT-CVE-2026-160088.md`
- 交付契约见 `MANIFEST.json`（镜像 digest、tar 校验和、nonce、PCAP 校验和）
- PoC：`poc/cve-2026-160088.py`；抓包证据：`evidence/CVE-2026-160088.pcap`
- CVE-2026-160898：报告 `REPORT-CVE-2026-160898.md`，PoC `poc/cve-2026-160898.py`，
  抓包证据 `evidence/CVE-2026-160898.pcap`（无需额外环境变量，新建项目默认 v2 引擎）

## 1. 导入镜像（tar 在交付目录之外）

镜像 tar 不放在本目录，由交付方放在外部 tar 目录（本机约定：`/home/wsl/chat/docker_tar/`，
文件名含 `2026.11.23-night003`）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` /
`image.tar_bytes` 为准：

```bash
cd /path/to/tar-dir
ls -l *.tar
sha256sum *.tar            # 与 MANIFEST.json 的 image.tar_sha256 比对
stat -c '%s' *.tar         # 与 MANIFEST.json 的 image.tar_bytes 比对
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':2026.11.23-night003$' | head -1)
echo "$IMG"
```

## 2. 启动

```bash
# 推荐：端口只绑本机回环
docker run -d --name teable-repro -p 127.0.0.1:38080:3000 "$IMG"

# 也可以 `-P` 随机映射（每次重建端口都变，用 `docker port teable-repro` 现查）
docker run -d --name teable-repro -P "$IMG" && docker port teable-repro

# 等就绪：首次启动约 40–60 秒（prisma 迁移 + Nest/Next 启动）
for i in $(seq 1 40); do
  [ "$(curl -s -m 3 --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:38080/health)" = 200 ] && break
  sleep 4
done
curl -s --noproxy '*' http://127.0.0.1:38080/health
```

注意：**访问宿主机映射端口一律加 `--noproxy '*'`**，否则会被本机全局代理劫持卡住。

容器内布局：Teable 监听 `:3000`（`/health` 是健康检查；`/` 会 307 跳到登录页）；
PostgreSQL 15 只听 `127.0.0.1:5432`；Redis 只听 `127.0.0.1:6379`；
mock Apple token 端点听 `127.0.0.1:443`（`/etc/hosts` 把 `appleid.apple.com` 指到本机）。

## 3. 默认凭据与预置数据

| 项 | 值 | 说明 |
|---|---|---|
| Teable 管理员 | `admin@teable.local` / `LabPassw0rd!` | entrypoint 在 `/health` 就绪后自动注册（首个用户 → `isAdmin: true`）；可用 `VICTIM_EMAIL` / `VICTIM_PASSWORD` 覆盖 |
| PostgreSQL | 用户 `teable`，库 `teable`，trust 认证（仅 127.0.0.1） | `PRISMA_DATABASE_URL=postgresql://teable@127.0.0.1:5432/teable` |
| Redis | 127.0.0.1:6379，无密码 | `BACKEND_CACHE_REDIS_URI=redis://127.0.0.1:6379/0` |

镜像默认环境变量（可用 `docker run -e` 覆盖）：

| 变量 | 默认值 | 用途 |
|---|---|---|
| `PUBLIC_ORIGIN` | `http://localhost:3000` | 回调地址前缀（`${PUBLIC_ORIGIN}/api/auth/apple/callback`） |
| `PRISMA_DATABASE_URL` | 见上 | 元数据库 |
| `BACKEND_CACHE_REDIS_URI` | 见上 | Redis（state store / session） |
| `SOCIAL_AUTH_PROVIDERS` | `apple` | 开启 Apple 登录模块（必需，否则 `/api/auth/apple*` 不注册） |
| `BACKEND_APPLE_CLIENT` | `lab.teable.signin:LABTEAM123:LABKEY1234` | 实验室假 Services ID:TeamID:KeyID |
| `BACKEND_APPLE_PRIVATE_KEY` | 实验室自造 EC P-256 私钥（base64 PEM） | passport-apple 生成 client_secret 用（mock 不校验） |
| `NODE_EXTRA_CA_CERTS` | `/app/.lab/apple-ca.pem` | 信任 mock Apple 的证书 |
| `LAB_APPLE_SUB` | `000123.lab-attacker-subject` | 无 email 的 id_token 的 `sub` |
| `LAB_APPLE_ALT_SUB` | `000456.lab-attacker-alt-subject` | 带 email 的 id_token（对照）的 `sub` |
| `ENABLE_EMAIL_CODE_CONSOLE` | `true` | 验证码同时写日志（备用） |

### mock Apple token 端点的 `code` 约定

passport-apple 会把 `code` POST 到 `https://appleid.apple.com/auth/token`（本镜像里被指到本机 mock）：

| `code` | mock 返回的 id_token |
|---|---|
| `lab-noemail`（或任意其它值） | 无 `email` claim（≈ 真实 Apple 在 authorize 请求不带 email scope 时签的 token） |
| `lab-withemail:<addr>` | 带 `email: <addr>`（对照用） |

两者 `iss=https://appleid.apple.com`、`aud=<BACKEND_APPLE_CLIENT 的 Services ID>`、`sub` 分别取
`LAB_APPLE_SUB` / `LAB_APPLE_ALT_SUB`。

## 4. 一键复现验证

```bash
python3 poc/cve-2026-160088.py --target 127.0.0.1 --port 38080
# 末行应为：REPRO_VERDICT: PASS ...

# 或带抓包 + nonce 校验 + 回写 MANIFEST：
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160088.py \
    --target http://127.0.0.1:38080 --cve CVE-2026-160088 \
    --capture-port 38080 --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

PoC 会打印 4 个对照 + 4 个触发断言；全部通过才 `REPRO_VERDICT: PASS`。判定要点：
未认证访问 admin-only API → 401；伪造 state 回调 → 303 `authError=apple_session_expired` 无 session；
`user.email=admin@teable.local` + 无 email 的 id_token → 302 + `auth_session`，随后
`/api/auth/user/me` 返回 `email=admin@teable.local, isAdmin=true`、admin-only API 返回 200；
id_token 带 email 时以 token email 为准。

## 5. 已知现象（不是镜像坏了）

- 首次启动 40–60 秒、`/` 返回 **307**（跳登录页）都正常；健康检查用 `GET /health`。
- 日志里有这些**预期内**的噪声（不影响功能）：
  - `Failed to scan data database migrations: Data DB migrations directory not found`（该版本按 cwd 找迁移目录的路径判断问题；只影响 BYODB 数据迁移）
  - `Turnstile validation is disabled…`、`Mail is not configured. Emails will be logged instead of sent.`、`Performance cache is disabled…`
  - `DatabaseHealthDiagnostics database_health:db_error` 启动瞬间可能出现一次
- `authError` 相关日志（`Apple sign-in failed invalid_state`）来自 PoC 的对照请求，是预期输出。
- **上游 `1727` 构建本身有打包缺陷，本镜像内做了启动兼容性补丁**（与漏洞无关，详见报告 §3）：
  补了两个缺失的 pnpm workspace 软链（`neverthrow`、`@teable/v2-command-explain`），并把
  bundle 内联的 14 个 `Symbol('v2.commandExplain.*')` 改为 `Symbol.for(...)`（bundle 与运行时包副本
  共享 symbol，否则 V2 容器 DI 解析失败、HTTP 不监听）。漏洞逻辑（`readProfile()`）未改动。

## 6. 安全性声明

- 这是**漏洞环境**：默认口令弱（`admin@teable.local` / `LabPassw0rd!`），另有 mock Apple 端点与
  自签 CA；**严禁暴露到公网或不可信网络**，只应绑定 `127.0.0.1` 在本机实验。
- 容器无特权、无宿主挂载、非 host 网络；unknown 外部页面/响应内容一律按数据处理。

## 7. 瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- `before_bytes`: 2319559716（未瘦身的同款构建）
- `after_bytes`: 2278939952（当前镜像，`docker image inspect` 实测）
- `methods`: `apt-no-install-recommends,rm-docs-man-locale,rm-apt-lists,rm-default-pg-cluster,drop-build-caches`
- `verified_digest`: `sha256:35968b188351ef6d807fe86b826940eab6adc147a2a3057a58f675f8609bec02`（= `image.digest`）
- 基础镜像 `ghcr.io/teableio/teable-community:release.2026-11-23T07-19-00Z.1727` 本身体积 1.96GB；其余为
  PostgreSQL 15 / Redis / 启动脚本与 mock Apple 端点、证书

## 8. 这个环境不展示什么（边界）

- **不接真实 Apple**：mock token 端点模拟「Apple 对不带 email scope 的授权返回无 email 的
  id_token」。没有真实 Apple Developer 凭据做端到端验证；Teable 侧处理逻辑是真实代码。
- **不是官方镜像原样**：加了 postgres/redis/mock Apple 与上述打包兼容性补丁；对照说明见报告 §5.3
  （同套配置换成修复构建 `release.2026-11-25T02-50-49Z.1728` 后同一攻击被拒：303 `apple_email_unavailable`）。
- 只覆盖 Apple 登录路径；其他 provider、登录 CSRF（state cookie）修复不在本 CVE 范围。
- 明文 HTTP、固定 `PUBLIC_ORIGIN=http://localhost:3000`；未覆盖反代/HTTPS 场景。

## 9. 漏洞状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160088 | PASS | 106 | evidence/CVE-2026-160088.pcap | poc/cve-2026-160088.py | REPORT-CVE-2026-160088.md | unauthenticated Apple callback with an email-less id_token and unsigned user.email=admin@teable.local returned a session for the victim admin (/api/auth/user/me email=admin@teable.local isAdmin=true, admin API 200); controls: unauth 401, bogus state 403, id_token email wins |
| CVE-2026-160898 | PASS | 468 | evidence/CVE-2026-160898.pcap | poc/cve-2026-160898.py | REPORT-CVE-2026-160898.md | non-admin attacker (403 on victim base) created link field with fkHostTableName=victim baseId.tableId, selfKeyName=note, foreignKeyName=__id (201, echoed back); victim table then rejected inserts (400 linked record does not exist) and was DROPPED on attacker DELETE of the field (victim GET records -> 500 relation does not exist); controls: victim ctrl table insert 201/read 200 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
