# Invoice Ninja 5.14.3 —— CVE-2026-82030 复现环境

Invoice Ninja 5.14.3（上游官方 release `invoiceninja.tar.gz`，git tag `v5.14.3`）的漏洞复现镜像。
单容器：Apache 2.4 + PHP 8.3 (mod_php) + MariaDB 11.8 + 本地 mock Microsoft 身份/Graph 服务
（代替 `graph.microsoft.com`），用于验证 `POST /api/v1/oauth_login` 的 Microsoft 登录路径绕过 TOTP 2FA。

镜像内容与应用代码未做安全补丁；仅用于隔离实验环境。

## 交付物

- `MANIFEST.json` —— 契约（镜像 digest、外部 tar 的 `tar_sha256`/`tar_bytes`、CVE 条目与证据绑定）。
- `REPORT-CVE-2026-82030.md` —— 复现报告（环境、步骤、证据、边界）。
- `poc/cve-2026-82030.py` —— 单文件 PoC（对照 + 触发 + token 重放）。
- `evidence/CVE-2026-82030.pcap`（+ `SHA256SUMS` / `MAP.tsv`） —— 本次验证抓包。
- `docs/CVE-2026-82030-nvd-candidates.md` —— 扩展候选检索记录（本轮 selected=0，未启动候选复现）。

### 外部 tar（镜像包不随交付目录下发）

镜像 tar 由交付人放在交付目录**之外**的外部 tar 目录（默认 sibling `<交付目录>_artifacts`，或
`clean-delivery.sh --tar-dir` 指定的目录，例如 `/home/wsl/chat/docker_tar`）。README 不写 tar 文件名，
请用 `docker load -i *.tar` 自发现；校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准：

```bash
# 在外部 tar 目录中
sha256sum *.tar           # 与 MANIFEST.json 的 image.tar_sha256 对比
stat -c %s *.tar          # 与 MANIFEST.json 的 image.tar_bytes 对比
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':5\.14\.3$' | head -1)
echo "$IMG"
```

镜像 digest（`docker image inspect "$IMG" --format '{{.Id}}'`）应与 `MANIFEST.json` 的
`image.digest` 一致：`sha256:dbab316545bb9158bf7b50b35e5c4544c0e7ab47d016cbaef7518ad7252046df`。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（多阶段重构 + 应用树裁剪 + 精简运行期包）
- before_bytes = 2909818034（2.91 GB，单阶段 `php:8.3-apache` + 完整 `mariadb-server` + 未裁剪应用的基线构建实测）
- after_bytes = 1015080283（约 1.02 GB，交付镜像 `docker image inspect` 实测）
- methods：`multi-stage-build`, `slim-trixie-runtime`, `drop-phpize-deps-layer`, `mariadb-server-core`,
  `trim-vendor-tests-docs-maps`, `drop-flutter-web-bundle`, `apt-no-install-recommends-same-layer-clean`
  （完整字段见 `MANIFEST.json` 的 `image.slimming`）
- 说明：镜像瘦身不修改应用逻辑；仅移除编译工具链层、`vendor` tests/docs/source map、可选 Flutter Web
  静态产物与不必要的运行包。`verified_digest` 与 `image.digest` 相同。

## 启动

```bash
docker run -itdP --name invoice-ninja-lab "$IMG"
docker port invoice-ninja-lab 80/tcp | head -1     # -P 每次运行都会重新分配随机宿主端口
curl --noproxy '*' http://127.0.0.1:<HOST_PORT>/   # 应返回 HTTP 200，页面标题 "Invoice Ninja"
```

- 容器内会先启动 MariaDB（首次约 5–15 秒）再启动 mock Microsoft Graph 与 Apache；启动后
  `HEALTHCHECK` 才会变 healthy，请等待 `GET /` 返回 200。
- 单容器内数据在镜像自带 `/var/lib/mysql`，不挂载卷；删除容器即回到初始状态（如需保持状态自行挂卷）。
- 端口：容器 80/tcp；`-P` 会发布到宿主所有接口——**只应在隔离/受信任网络使用**。

## 默认凭据与配置

- 受害账号（已启用 TOTP 2FA，且已绑定 Microsoft 身份）：`victim@invoiceninja.lab` / `VictimPass!2026`
  - TOTP 密钥（固定 lab 值，base32）：`JBSWY3DPEHPK3PXP`
  - 关联的 Microsoft 身份对象 id：`a1000000-0000-4000-8000-000000000001`
  - `users.phone`：`+15550100123`
- Microsoft 登录配置（镜像内 `/var/www/invoiceninja/.env`）：
  `MICROSOFT_CLIENT_ID=11111111-2222-3333-4444-555555555555`、`MICROSOFT_CLIENT_SECRET=lab-microsoft-client-secret`。
- 数据库：容器内 `127.0.0.1:3306`，库 `ninja`，用户 `ninja` / `ninja_lab_pw`。
- `APP_KEY` 在镜像构建时生成，写入镜像内 `.env`；如需自定义请在构建期改 `docker/lab/app.env` 后重建。
- mock Microsoft Graph：容器内 `127.0.0.1:443`（HTTPS，证书 CN/SAN=`graph.microsoft.com`）；
  `/etc/hosts` 将 `graph.microsoft.com` 指到 127.0.0.1。附带 `http://127.0.0.1:8999/health` 与
  `/requests`（Apache 反代到 `/lab-microsoft/health`、`/lab-microsoft/requests`，仅供实验检查）。

## 一键验证

```bash
PORT=$(docker port invoice-ninja-lab 80/tcp | head -1 | awk -F: '{print $NF}')
python3 poc/cve-2026-82030.py --target "http://127.0.0.1:$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
```

严格验证（自动抓包 + 校验 nonce + 回写 MANIFEST，需要 vul kit）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-82030.py \
  --target "http://127.0.0.1:$PORT" --cve CVE-2026-82030 --project . \
  --pcap evidence/CVE-2026-82030.pcap --capture-port "$PORT" --update-manifest
# 末行 REPRO_VERIFY: PASS
```

## 已知现象

- 首次 `GET /` 之前容器启动 5–15 秒（MariaDB 初始化/启动），非故障。
- `POST /api/v1/login` 有速率限制（4 次/分钟，按 IP 与邮箱）；PoC 每次运行只发 2 次登录请求。
  同一容器 1 分钟内反复运行 PoC 可能得到 HTTP 429 `Too many requests`——重启容器即可恢复。
- 容器日志可能出现 `AH00558: apache2: Could not reliably determine the server's fully qualified domain name`，
  属正常警告。
- Web UI 为 React 单页（`public/build` 等已随 release 提供）；可选的 Flutter Web 静态包在瘦身时已移除，
  根路径页面标题与 API 不受影响。
- PDF 生成（PDF_GENERATOR=snappdf）未配置 Chromium，涉及 PDF 渲染的功能不在本复现范围。
- 未配置外发邮件（`MAIL_MAILER=log`）。
- `GET /api/v1/ping` 等带 `token_auth` 的端点无 token 返回 403 `{"message":"Invalid token"}` 属预期。

## 安全声明

- 镜像内为**实验室弱口令/固定密钥**（账号口令、DB 口令、TOTP 密钥、APP_KEY、mock CA 私钥均公开可知）。
- 默认 `docker run -itdP` 会把 80 端口发布到宿主机**所有接口**；**严禁将本环境暴露到公网或不可信网络**，
  仅限本机/隔离实验网使用。
- mock Microsoft Graph 仅监听容器内 127.0.0.1，不会对外提供身份服务；容器内 `/lab-microsoft/` 代理只暴露
  mock 的健康/请求检查接口。
- 复现完成后请 `docker rm -f invoice-ninja-lab` 清理。

## 边界（本环境不展示什么）

- 本环境**只动态验证 Microsoft 登录路径**（`handleMicrosoftOauth()` → `existingOauthUser()`）。
  公告同时提到的 Google / Apple 路径（`handleGoogleOauth()`、`loginOrCreateFromSocialite()`）只做了代码审查，
  未在其上做动态抓包验证。
- mock Microsoft Graph 代表 Microsoft 身份/Graph 服务：它按令牌载荷的 `oid` 判断令牌归属，不校验 JWT
  签名；现实攻击需要攻击者持有一个受害者已绑定 Microsoft 身份的有效令牌。
- 账号的 Microsoft 绑定（`oauth_provider_id` / `oauth_user_id`）是镜像构建期写入的前置 fixture
  （代表此前的 OAuth 绑定），未通过完整浏览器 OAuth 授权码流程动态完成。
- 仅验证 Invoice Ninja **5.14.3** 一个版本；不含 hosted 版/多 DB 部署形态，也不含 passkey 登录路径。
- 镜像只用于复现与教学，不应用作生产部署。

## 漏洞复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-82030 | PASS | 101 | evidence/CVE-2026-82030.pcap | poc/cve-2026-82030.py | REPORT-CVE-2026-82030.md | 2FA enforced on password login (no OTP -> 400; valid OTP -> 200 with API token), but POST /api/v1/oauth_login provider=microsoft without OTP -> HTTP 200 API token that reads victim /api/v1/users and /api/v1/companies |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
