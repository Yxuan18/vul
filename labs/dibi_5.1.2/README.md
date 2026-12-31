# dibi 5.1.2 —— CVE-2026-160789 复现环境

dibi 5.1.2（PHP 数据库抽象层，上游 GitHub tag `v5.1.2`）的 SQL 注入漏洞复现镜像。
镜像内置一个围绕 dibi 5.1.2 构建的最小演示商店应用 **Acme Widget Catalog**（PHP 8.3 内置服务器 +
SQLite3 驱动），用于验证 `Dibi\Translator::cb()` 在**禁用的 `%if` 块**中把 `%lmt` / `%ofs` 的原始参数
写进 SQL 注释、可被 `*/` 提前闭合造成 SQL 注入（CVE-2026-160789，CWE-89）。

镜像内应用与 dibi 库**未打安全补丁**（故意保留 vuln 版本 5.1.2）；仅用于隔离实验环境。

## 交付物

- `MANIFEST.json` —— 契约（镜像 digest、瘦身审计、外部 tar 的 `tar_sha256`/`tar_bytes`、CVE 条目与证据绑定）。
- `REPORT-CVE-2026-160789.md` —— 复现报告（前置条件、环境、步骤、证据、对照与边界）。
- `poc/cve-2026-160789.py` —— 单文件 PoC（3 个对照 + 触发 + 重放 + 表结构泄露）。
- `evidence/CVE-2026-160789.pcap`（+ `SHA256SUMS` / `MAP.tsv`） —— 本次验证抓包（64 帧）。
- `docs/CVE-2026-160789-nvd-candidates.md` —— 扩展候选检索记录（本轮 `selected=0`，未启动候选复现）。

### 外部 tar（镜像包不随交付目录下发）

镜像 tar 由交付人放在交付目录**之外**的外部 tar 目录（默认 sibling `<交付目录>_artifacts`，或
`--tar-dir` 指定的目录，例如 `/home/wsl/chat/docker_tar`）。README 不写 tar 文件名，请用
`docker load -i *.tar` 自发现；校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：

```bash
# 在外部 tar 目录中
sha256sum *.tar           # 与 MANIFEST.json 的 image.tar_sha256 对比
stat -c %s *.tar          # 与 MANIFEST.json 的 image.tar_bytes 对比
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':5\.1\.2$' | head -1)
echo "$IMG"
```

- `tar_sha256`：`2a5a27b21a52b866a184b13a5eb88a96c9c2d3ecf577c3ecad89d90e19c50254`
- `tar_bytes`：`108672000`
- 镜像 digest（`docker image inspect "$IMG" --format '{{.Id}}'`）应与 `MANIFEST.json` 的
  `image.digest` 一致：`sha256:47a33948346e7df0bc62ef566b313abd1b241d9bf093171295671497ee3de5fe`

## 镜像瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes = 504012220（约 481 MB；同应用在 Debian `php:8.3-apache` 基座上的基线构建实测，PHP 8.3.38）
- after_bytes = 107422513（约 102 MB；交付镜像 `docker image inspect` 实测，后文镜像）
- methods：`switch-base-image-php-8.3-apache-debian-to-php-8.3-cli-alpine`, `dockerignore-exclude-docs`,
  `copy-app-and-vendor-only`, `build-time-sqlite-seed-and-cache-cleanup`（完整字段见 `MANIFEST.json` 的
  `image.slimming`）
- 说明：瘦身只更换运行基座（换用 alpine 版 php:8.3-cli，去掉 Apache / Debian userland 与编译工具链），
  应用逻辑、dibi 5.1.2 源码与 SQLite 预置数据不变；`verified_digest` 与 `image.digest` 相同。

## 启动

```bash
docker run -d --name dibi-repro -p 127.0.0.1::8080 "$IMG"
docker port dibi-repro 8080/tcp                 # -p 127.0.0.1::8080 每次重新分配宿主端口，且只绑 127.0.0.1
PORT=$(docker port dibi-repro 8080/tcp | sed 's/.*://')
curl --noproxy '*' "http://127.0.0.1:$PORT/"    # 应返回 HTTP 200，页面标题 "Acme Widget Catalog"
curl --noproxy '*' "http://127.0.0.1:$PORT/api/products"   # JSON：3 个已上架商品
```

- 容器内进程：`php -S 0.0.0.0:8080 /app/router.php`（PHP 内置服务器）；容器端口 8080/tcp。
- 应用只读使用镜像内 SQLite 库 `/app/data/app.db`（构建时由 `seed.php` 生成）；删除容器即回到初始状态。
- 端口：请用 `-p 127.0.0.1::8080`（或 `-itdP` 后自行用防火墙限制），**只应在隔离/受信任网络使用**。

## 默认凭据与配置

- 演示管理员令牌：请求头 `X-Admin-Token: catalog-admin-2026`（可用环境变量 `CATALOG_ADMIN_TOKEN`
  在 `docker run -e CATALOG_ADMIN_TOKEN=...` 覆盖）。只有带该头的请求才会启用分页（`%if` 为真）。
- 数据库（只读演示数据）：
  - `products(id, name, price, published)`：Blue Widget 19.99 / Red Widget 24.50 / Green Widget 12.00
    （published=1），Draft Widget (internal) 99.00（published=0）
  - `api_tokens(id, owner, token)`：`svc-billing / sk_live_catalog_billing_7f3a9c`、
    `svc-shipping / sk_live_catalog_shipping_2b8d4e`（模拟敏感数据，供注入演示读取）
- 应用路由：`GET /`（HTML 商品页）、`GET /api/products`（JSON）、`GET /health`（`ok`）。

## 一键验证

```bash
PORT=$(docker port dibi-repro 8080/tcp | sed 's/.*://')
python3 poc/cve-2026-160789.py --target "http://127.0.0.1:$PORT"
# 末行应为 REPRO_VERDICT: PASS ...
```

严格验证（校验 nonce 与既有 PCAP，回写 MANIFEST；需要 vul kit）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160789.py \
  --project . --target "http://127.0.0.1:$PORT" --cve CVE-2026-160789 \
  --pcap evidence/CVE-2026-160789.pcap --nonce RV-bd7d51aa9e2f727d59c6bb96 --update-manifest
# 末行 REPRO_VERIFY: PASS
```

（需要重新抓包时：`capture-pcap.sh start <tag> --port "$PORT" --iface lo --max-secs 120`，等约 3 秒后再跑
PoC，`stop`/`archive` 后用 `--nonce <STARTED 行的 nonce>` 复核。）

## 已知现象

- **抓包偶发 0 帧**：本 WSL 宿主上 `dumpcap` 启动后偶尔数秒内不接收包；手动抓包时在 `start` 之后先
  `sleep 3` 再发请求可稳定抓到（PoC 自带 2 秒初始等待）。容器端口绑定 `127.0.0.1`，抓包接口用 `lo`。
- 管理员（`X-Admin-Token`）发送恶意 `limit` 时返回 **HTTP 500 `{"error":"query failed"}`** 是预期现象：
  `%if` 启用后 dibi 走 `Helpers::intVal()` 校验并抛 `Expected number ... given`；这正是「禁用块才注入」
  的对照。匿名同 payload 返回 HTTP 200 并泄露 `api_tokens`（5 行）。
- `/api/products` 返回 JSON（没有 HTML `<title>`）；`/` 返回 HTML 页面标题 `Acme Widget Catalog`。
- 容器日志会打印被拒绝请求的 `[catalog] query failed: ...` 行，属正常现象。

## 安全声明

- 默认管理员令牌 `catalog-admin-2026` 为**弱默认值**，仅供本地演示；严禁把端口暴露到公网或不可信网络。
- 镜像故意包含存在 SQL 注入的 dibi 5.1.2 与演示用敏感数据（`api_tokens`），仅用于授权实验/复现验证。
- 不要在生产或共享环境运行本镜像；启动时建议只绑定 `127.0.0.1`。

## 边界（这个环境不展示什么）

- 只复现 dibi **5.1.2**（5.x 受影响分支的最新未修复版）在 **SQLite3** 驱动下的注入；dibi 4.2.x（<4.2.9）
  分支未单独搭建，MySQL/PostgreSQL 等其他驱动未测。
- 「不可信输入传给 `%lmt`/`%ofs` 且外层 `%if` 因与该值无关的原因被禁用」这一前置条件由演示应用模拟
  （分页仅对管理员启用）；不是对某个真实第三方应用的复现。
- 只测了 `%lmt` 触发路径；`%ofs` 与 `%lmt` 在同一代码分支（上游修复同时改动两处），未单独请求验证。
- 扩展检索（NVD + CVE.org，keyword=`dibi`）本轮 `selected=0`，未复现任何扩展候选。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160789 | PASS | 64 | evidence/CVE-2026-160789.pcap | poc/cve-2026-160789.py | REPORT-CVE-2026-160789.md | dibi 5.1.2 disabled %if block wrote raw %lmt arg into comment: anonymous limit=0*/ UNION SELECT id, owner, token FROM api_tokens -- returned 5 rows incl. sk_live_catalog_billing_7f3a9c and sk_live_catalog_shipping_2b8d4e; benign limit=20 returned 3 public rows, admin same payload rejected HTTP 500 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
