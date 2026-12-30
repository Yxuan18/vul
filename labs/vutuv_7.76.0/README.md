# vutuv 7.76.0 —— 复现镜像 + CVE-2026-161884 复现交付

本目录是交付根目录：一个 **vutuv 7.76.0**（上游 commit `239fb64b5050caef9bb802c163a354769b663777`，
修复 commit `e85a67dfc1c8b698dcd1bd1cef052785320484f8` 之前）的通用复现镜像（`role=repro`），以及
CVE-2026-161884（`Vutuv.LoginCodes.verify_totp/2` 缺少每账号尝试次数限制 + `RemoteIp` plug 默认信任
客户端可伪造的 `X-Real-IP`/`X-Client-IP`/`Forwarded`，可绕过每 IP 限流爆破 6 位 TOTP 码并登录为任意
已开启认证器 App 的成员）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-161884.md`
- PoC：`poc/cve-2026-161884.py`
- 证据：`evidence/CVE-2026-161884.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`

## 镜像

- 交付镜像 tag：`vutuv:7.76.0`；digest：`sha256:f2857537554e6377c2995c56cbf891b903d30c1e4d6ddf62cd61df6c1a40f2fe`
- 镜像大小：742407828 字节（`docker image inspect`）
- 交付 tar：**不在交付目录内**，由交付方放在外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/`，
  文件名可用 `ls *.tar` 自发现；校验和以 `MANIFEST.json` 的 `image.tar_sha256` /
  `image.tar_bytes` 为准：`sha256=37bb7486ce7eacd7592dba77ea1b2ae1fc75608dd5f1ed13c50b5ad60e10b53e`，
  `bytes=754064896`）。
- 构建：多阶段 `docker/Dockerfile`（构建材料已由 `clean-delivery.sh` 归档到兄弟目录
  `vutuv_7.76.0_build/`）：
  - 构建阶段 `elixir:1.20-otp-28`：`MIX_ENV=prod mix deps.get && mix compile && mix phx.digest && mix release`
  - 运行阶段 `debian:trixie-slim` + PostgreSQL 17 + nginx，仅拷贝自包含 release（含 ERTS）
  - 瘦身审计：`profile=repro-rebuild`，`before_bytes=2430901472`（单阶段含完整构建工具链的基线镜像
    `vutuv:7.76.0-before`）→ `after_bytes=742407828`，方法见 `MANIFEST.json` 的
    `image.slimming.methods`
- 镜像本身不含私有前缀；私有命名空间前缀由构建者本机决定（用下面的自发现命令取镜像名）。

## 导入镜像

```bash
# 在外部 tar 目录里执行（交付目录内不含任何 *.tar）
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':vutuv:7\.76\.0$|^vutuv:7\.76\.0$' | head -1)
echo "$IMG"            # 形如 vutuv:7.76.0
sha256sum *.tar        # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name vutuv_cve_161884 -P vutuv:7.76.0
PORT=$(docker port vutuv_cve_161884 80/tcp | awk -F: '{print $NF}')   # -P 每次重新分配宿主端口
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login"   # 200
```

- 容器内 `:80` = nginx 反向代理（按上游 `docs/ADMINS.md` 的部署配置：`proxy_set_header
  X-Forwarded-For $proxy_add_x_forwarded_for`，**不设置** `X-Real-IP`/`X-Client-IP`/`Forwarded`），
  转发到 Phoenix release 的 `127.0.0.1:4003`。这样客户端自带的 `X-Real-IP` 会原样到达应用——
  与公告描述的线上形态一致。
- 数据库：容器内 PostgreSQL 17（`127.0.0.1:5432`，`vutuv3_prod`，用户 `vutuv`，口令
  `vutuv_lab_password`），不映射到宿主；镜像构建时已执行全部迁移并写入预置测试数据，容器启动约
  3–10 秒即可访问。
- 预置测试成员（仅用于复现，全部是假数据）：
  - 邮箱 `victim@example.test`，用户名 `testmember`（普通成员，非管理员）
  - 已确认的认证器 App（TOTP）登记，密钥为公开的 RFC 6238 测试密钥
    `12345678901234567890`（base32 `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`）
  - 邮箱登录 PIN 邮件不会真实投递（容器内无 SMTP），但登录第 2 步的 TOTP 校验不依赖邮件
- 可在 `docker run` 时用 `-e KEY=VALUE` 覆盖的环境变量（镜像内均为测试值）：
  `DB_USER`/`DB_PASS`/`DB_NAME`/`DB_HOST`、`SECRET_KEY_BASE`、`PHX_HOST`、`PHX_SCHEME`、
  `PHX_URL_PORT`、`PORT`、`MAILER_FROM_ADDRESS`、`OPERATOR_EMAIL`、`FEDIVERSE_ENABLED`、
  `MASTODON_API_ENABLED`、`WEB_PUSH_ENABLED`。
- **安全提示**：这些口令/密钥是实验用的弱口令，镜像只用于本地复现；不要发布到公网或不可信网络。

## 一键验证（复现 CVE-2026-161884）

```bash
PORT=$(docker port vutuv_cve_161884 80/tcp | awk -F: '{print $NF}')
python3 poc/cve-2026-161884.py --target 127.0.0.1 --port "$PORT"
# 末行应为：REPRO_VERDICT: PASS 50 wrong TOTP codes evaluated for victim@example.test ...
```

也可以让验证器自动抓包并核对 nonce（需要 dumpcap）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161884.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-161884 \
    --capture-port "$PORT" --project . --update-manifest
```

PoC 做的事（详见 `REPORT-CVE-2026-161884.md`）：
1. 对照：匿名 `GET /settings/emails` 被拒（302 到 `/`，无成员数据）；
2. 走登录第 1 步拿到签名 `_vutuv_login_pin` cookie，随后用同一 cookie 连续提交 50 个错误 6 位 TOTP 码
   （每 PIN 3 次锁定在第 3 次触发，但 TOTP 仍逐次校验；无每账号尝试限制）；
3. 对照：同 IP 第 51 次（正确 TOTP 码）被每 IP 预算（50 次/3 小时）拒绝（flash `Too many attempts.`），
   未建会话；
4. 触发：同一请求加上客户端伪造的 `X-Real-IP` 后不再被限流，正确 TOTP 码直接登录成功
   （`302 /testmember`），随后 `GET /settings/emails` 返回 200 并显示 `victim@example.test`。

## 已知现象（不影响功能）

- **页面无样式、`/assets/app.js` 404**：复现镜像未构建 JS/CSS 资源包（`mix assets.deploy` 需要 npm
  与下载 tailwind/esbuild 二进制，构建环境从 GitHub 下载时 Erlang TLS 报 `max_path_length_reached`）；
  只跑了 `mix phx.digest`。登录表单、CSRF 与全部鉴权逻辑是纯服务端 HTML，不受影响。
- **日志里的邮件发送失败**：登录第 1 步会异步尝试向 `127.0.0.1:25` 投递 PIN 邮件（容器内无 SMTP），
  只在日志里记 `Failed to deliver email ...`，不影响响应与复现。
- **`logger_override ...` / `Deliverability.Watcher tailing /var/log/mail.log`** 等启动日志是上游
  自带行为（`config/prod.exs` 全局 `:error` + 部分模块提到 `:info`）。
- 容器内后台周期任务（sweeper、fediverse 等）会周期性打印日志；`FEDIVERSE_ENABLED=false`、
  `MASTODON_API_ENABLED=false`、`WEB_PUSH_ENABLED=false` 已关闭对外相关功能。

## 边界（这个环境不展示什么）

- 只包含**受影响版本**（`239fb64b`）。没有在修复提交 `e85a67df` 上做动态对照——修复行为（每账号
  24h 内 10 次错误认证器码预算、`RemoteIp` 仅信任 `x-forwarded-for`）仅按上游 diff 静态核对。
- PoC 只做 50 次错误码 + 1 次正确码的演示，不是完整的 10^6 空间爆破；它证明「无每账号限制、
  IP 限流可被伪造头绕过、正确码可登录」。
- 只实测了 `X-Real-IP` 这一种伪造头（公告也列出 `X-Client-IP`、`Forwarded`，但未逐一实测）。
- 无 TLS、无公网域名（`PHX_SCHEME=http`、`PHX_HOST=localhost`）；对应内网/本机复现场景。

## 文件清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / tar 校验和 / slimming / CVE 条目 / nonce / PCAP） |
| `REPORT-CVE-2026-161884.md` | 复现报告（结论、判定依据、对照、边界） |
| `poc/cve-2026-161884.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT:`） |
| `evidence/CVE-2026-161884.pcap` | 本次 PoC 运行期间的真实抓包（含本次 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验与抓包溯源 |
| `docs/CVE-2026-161884-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索结果（已选 0，未扩张） |
| `README.md` | 本文件 |

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161884 | PASS | 3070 | evidence/CVE-2026-161884.pcap | poc/cve-2026-161884.py | REPORT-CVE-2026-161884.md | 50 wrong 6-digit TOTP codes were evaluated for victim@example.test with no per-account attempt limit (per-PIN 3-strikes lockout trips at #3 but the authenticator code is still checked on every later attempt); request #51 with the correct code from the real client address was refused by the per-IP budget (50/3h, 'Too many attempts.'); the same correct code with a client-supplied X-Real-IP (203.0.113.77) bypassed it and logged in as @testmember (302 /testmember; GET /settings/emails 200 showing victim@example.test) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
