# Waline 1.43.6 —— 复现镜像 + CVE-2026-160105 / CVE-2026-154829 复现交付

本目录是交付根目录：一个 Waline **@waline/vercel 1.43.6** 通用复现镜像（`role=repro`），以及两条漏洞的
PoC、抓包证据与复现报告：

- 种子 **CVE-2026-160105**（CWE-640，CVSS 8.1）：`SERVER_URL` 未配置时 `ctx.serverURL` 回退使用请求
  `Host` 头；伪造 `Host: attacker.example` 调用 `PUT /api/user/password`，受害者重置邮件中的链接变为
  `http://attacker.example/ui/profile?token=<受害者 JWT>`，可接管账号（含管理员）。
- 扩展候选 **CVE-2026-154829**（CVSS 8.1，`discovered_from: CVE-2026-160105`）：`GET /api/oauth` 回调
  分支未校验 `input.redirect`；攻击者构造 `/api/oauth?type=github&redirect=http://attacker.example/`，
  受害者完成 OAuth 后 Waline 以 `302 Location: http://attacker.example/?token=<受害者 JWT>` 把管理员
  JWT 交给攻击者主机。

- 交付契约：`MANIFEST.json`（镜像 digest、外部 tar 的 sha256/字节数、两条 CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160105.md`、`REPORT-CVE-2026-154829.md`
- PoC：`poc/cve-2026-160105.py`、`poc/cve-2026-154829.py`
- 证据：`evidence/CVE-2026-160105.pcap`、`evidence/CVE-2026-154829.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160105-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`waline:1.43.6-day031`；digest：
  `sha256:a989ea78e92c85b6ecc560c69c101e3dfa2f2aa9904f0e8a76f3fce507b94836`；大小 547,164,094 字节（约 522 MiB）
- 构建：`node:26-bookworm-slim`（匹配 `@waline/vercel@1.43.6` 的 `engines.node ^26.0.0`）多阶段构建；运行阶段只保留
  npm 包 `@waline/vercel@1.43.6`（`node vanilla.js`，端口 8360）及其生产依赖，外加：
  - `mail-sink.js`：最小 SMTP sink（容器内 2525，采集 Waline 发出的邮件）+ mailbox HTTP API（8377）
  - `mock-oauth.js`：最小 mock OAuth 网关（28390，`OAUTH_URL=http://127.0.0.1:28390`），支持 `github` provider，
    profile id `mock-github-1`，让 `/api/oauth` 流程离线可复现
  - `init-db.js` + 同 tag 仓库 `assets/waline.sqlite.sql`：首次启动时创建 SQLite `/app/data/waline.sqlite`
- 瘦身（`repro-rebuild`）：before 1,315,200,333 → after 547,164,094 字节；手段包括多阶段构建、剔除构建工具链
  （python3/make/g++）、清理 npm 缓存与测试/文档、用 `COPY --chown` 避免 `chown -R /app` 整层复制。
  审计字段由 `slim-audit.sh` 写入 `MANIFEST.json`。
- 构建文件与源码材料在交付目录之外的兄弟目录 `waline_1.43.6_day031_build/`；`work/` 由 `clean-delivery.sh`
  归档到 `waline_1.43.6_build/`（均不在交付目录内）。
- 镜像 tag 按本队列惯例使用无前缀命名；交付文件（README/报告/PoC/MANIFEST）内不写镜像前缀字面量。

## 导入镜像

交付 tar 位于交付目录之外（不随交付目录下发），校验以 `MANIFEST.json` 的 `image.tar_sha256` /
`image.tar_bytes` 为准（对该外部 tar 文件做 `sha256sum` 与字节数比对）：

```bash
docker load -i <与 MANIFEST 的 image.tar_sha256 匹配的外部 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':1\.43\.6-day031$' | head -1)
echo "$IMG"          # waline:1.43.6-day031
```

## 启动

```bash
docker run -d --name waline-day031 \
  -p 127.0.0.1:28360:8360 \
  -p 127.0.0.1:28377:8377 \
  -p 127.0.0.1:28390:28390 \
  waline:1.43.6-day031
# 约 5 秒就绪；看到日志 "Server running at http://127.0.0.1:8360" 即可用
curl -sS --noproxy '*' http://127.0.0.1:28360/ -o /dev/null -w '%{http_code}\n'   # 200
curl -sS --noproxy '*' http://127.0.0.1:28377/health                              # {"ok":true,...}
curl -sS --noproxy '*' http://127.0.0.1:28390/                                    # {"services":[...]}
```

- 容器内 8360/tcp = Waline（ThinkJS `node vanilla.js`）；8377/tcp = mailbox HTTP API；2525/tcp = 容器内 SMTP sink
  （不发布到宿主）；28390/tcp = mock OAuth 网关；全部以非 root 用户 `node`（uid 1000）运行。
- 镜像固定环境变量：`SQLITE_PATH=/app/data`、`JWT_TOKEN=waline-lab-cve-2026-160105-jwt-key`（实验用固定密钥）、
  `SITE_NAME="Waline Lab"`、`SITE_URL=http://127.0.0.1:8360`、`SMTP_HOST=127.0.0.1`/`SMTP_PORT=2525`/
  `SMTP_SECURE=false`/`SMTP_USER=noreply@example.test`/`SMTP_PASS=sink-unused`、
  `OAUTH_URL=http://127.0.0.1:28390`；**没有设置 `SERVER_URL`**（CVE-2026-160105 的触发前置条件）。
- **安全提示**：mailbox HTTP（8377）与 mock OAuth（28390）无认证，SMTP 无 TLS，全部为本机实验设施；
  端口只应绑定 `127.0.0.1`，**严禁发布到公网或不可信网络**（不要用 `-P` 发布到所有接口）。

## 一键验证

CVE-2026-160105（种子，重置邮件 Host 头污染）：

```bash
# 对照/触发/token 重放，手工跑：
REPRO_NONCE=manual-test python3 poc/cve-2026-160105.py --target http://127.0.0.1:28360
# 一体化抓包 + nonce 绑定 + 校验：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160105.py --project "$PWD" \
  --target http://127.0.0.1:28360 --cve CVE-2026-160105 \
  --capture-filter "tcp port 28360 or tcp port 28377" --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

CVE-2026-154829（扩展候选，OAuth 回调开放重定向泄露 JWT）：

```bash
REPRO_NONCE=manual-test python3 poc/cve-2026-154829.py --target http://127.0.0.1:28360
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-154829.py --project "$PWD" \
  --target http://127.0.0.1:28360 --cve CVE-2026-154829 \
  --capture-filter "tcp port 28360 or tcp port 28377 or tcp port 28390" --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

## 已知现象与边界

- CVE-2026-160105：需要 `SERVER_URL` 未配置且存在目标邮箱账号（本实验首注册用户 `victim@example.test` 为管理员）。
  真实攻击还依赖诱导受害者点击重置链接；本实验用镜像内 SMTP sink 捕获邮件并解析其中指向 `attacker.example`
  的链接、重放 token 完成等价验证。
- CVE-2026-154829：需要受害者账号已绑定 OAuth（本实验用 `state=<victim token>` 走正常绑定流程）并点击攻击者
  构造的 `/api/oauth?...&redirect=http://attacker.example/` 链接；`attacker.example` 不解析，泄露点由回调 302 的
  `Location` 头与 token 重放证明。OAuth 提供方为镜像内置 mock 网关，未对接真实 GitHub。
- 未在修复版 1.43.7 镜像上实测；已核对 `@waline/vercel@1.43.7` 源码（`SERVER_URL_REQUIRED`、`validateRedirect`）。
- `any` 接口抓包在 28390 端口会同时记录回环视图与 docker 网桥视图（同一请求出现两份、带重传标记），属抓包方式
  所致；CVE-2026-154829 的 204 帧因此包含两视图。
- 未测试 MySQL/Mongo/PostgreSQL 等其他存储后端（镜像固定 SQLite）；未测试其他 OAuth provider。

## 交付文件清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1）：镜像 digest、外部 tar 校验和、两条 CVE 条目、nonce、PCAP 绑定、瘦身审计 |
| `REPORT-CVE-2026-160105.md` | 种子复现报告（PASS：Host 头污染重置邮件链接泄露 token） |
| `REPORT-CVE-2026-154829.md` | 扩展候选复现报告（PASS：OAuth 回调开放重定向泄露管理员 JWT） |
| `poc/cve-2026-160105.py` | 种子 PoC（自包含，末行 `REPRO_VERDICT`） |
| `poc/cve-2026-154829.py` | 候选 PoC（自包含，末行 `REPRO_VERDICT`） |
| `evidence/CVE-2026-160105.pcap` | 116 帧真实抓包（any，filter 28360/28377） |
| `evidence/CVE-2026-154829.pcap` | 204 帧真实抓包（any，filter 28360/28377/28390） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | PCAP 校验和与抓包溯源 |
| `docs/CVE-2026-160105-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索与复现结果 |
| `README.md` | 本文件 |

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160105 | PASS | 116 | evidence/CVE-2026-160105.pcap | poc/cve-2026-160105.py | REPORT-CVE-2026-160105.md | Host: attacker.example 使重置邮件链接变为 http://attacker.example/ui/profile?token=<leaked JWT>（对照正常 Host 链接为 http://127.0.0.1:28360/ui/profile?token=<...>）；用泄露 token 重放 GET /api/user?email=victim@example.test 返回 200 且 email=victim@example.test, type=administrator；无 token/伪造 token 均 401；mail seq 3->4 |
| CVE-2026-154829 | PASS | 204 | evidence/CVE-2026-154829.pcap | poc/cve-2026-154829.py | REPORT-CVE-2026-154829.md | GET /api/oauth?type=github&redirect=http://attacker.example/ 经 mock OAuth 回调后响应 302 Location http://attacker.example/?token=<victim JWT>（对照相对 redirect 最终 Location 为同源 /ui/profile?token=<...>）；用泄露 token 重放 GET /api/user?email=victim@example.test 返回 200 且 email=victim@example.test, type=administrator；无 token/伪造 token 均 401 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
