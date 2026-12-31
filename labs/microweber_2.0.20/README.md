# Microweber CMS 2.0.20 漏洞复现环境（CVE-2026-65691）

本目录是 **Microweber CMS 2.0.20**（上游 tag `v2.0.20`）的可复现 Docker 环境与漏洞复现交付。
每条漏洞的结论见对应的 `REPORT-CVE-<id>.md`；本 README 只做使用说明与索引。

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 tag/digest、外部 tar 的 `tar_sha256`/`tar_bytes`、瘦身审计、CVE 条目）
- `poc/cve-2026-65691.py` —— 单文件 PoC（仅标准库，`python3` 直接运行）
- `evidence/CVE-2026-65691.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 抓包证据
- `REPORT-CVE-2026-65691.md` —— 复现报告
- `docs/` —— 扩展候选文档（若有）

## 获取镜像（外部 tar）

镜像 tar **不随本目录交付**，由交付人放在外部 tar 目录（本流水线为 `/home/wsl/chat/docker_tar`，
默认回退为 sibling `microweber_2.0.20_artifacts/`）。校验和以 `MANIFEST.json` 的
`image.tar_sha256` / `image.tar_bytes` 为准（不要依赖 `.tar.sha256` 伴生文件）。

```bash
# 在外部 tar 目录里按 MANIFEST 的 sha256/字节数找到对应 tar 并导入
sha256sum *.tar            # 与 MANIFEST.json 的 image.tar_sha256 对比
docker load -i <匹配的tar文件>
docker images | grep -i microweber      # 得到镜像名（tag 为 2.0.20）
```

- 镜像 tag：`microweber:2.0.20`
- 镜像 digest（ID）：`sha256:4a65aee55a60de7a3048954bd32095b12d21d5264888485963ce0faf3ba7c57a`

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（多阶段重建，允许破坏性优化）
- `before_bytes`：1099909313（1.10 GB，`php:8.2-apache` 单阶段基线）
- `after_bytes`：690001176（690 MB）
- methods：`multi-stage-build, debian-trixie-slim-runtime-base, php-runtime-only-copy-with-ldd-libs,
  apt-no-install-recommends, same-layer-cleanup, drop-docs-man-locale, copy-chown-no-extra-layer, composer-no-dev`
- `verified_digest` = 最终镜像 digest（瘦身后重新验证）

## 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -i 'microweber:2.0.20' | head -1)
docker run -itdP --name mw-repro "$IMG"
docker port mw-repro 80/tcp            # -P 每次重新分配随机宿主端口，必须现查
PORT=$(docker port mw-repro 80/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/"   # 期望 200
```

- 容器单容器全栈：Apache 2.4 + PHP 8.2（mod_php）+ SQLite，**无需外部数据库**。
- 首次启动 entrypoint 以 `www-data` 运行
  `php artisan microweber:install --db-driver=sqlite --db-name=/var/www/html/storage/database.sqlite --username=admin --password=AdminLab2026 --template=default --language=en_US`
  自动安装（约 40–90 秒；日志出现 `==> Microweber installed, admin users: 1` 即完成）。
  `docker logs -f <容器>` 可看进度；`GET /` 返回 200 且 `<title>Microweber</title>` 即就绪。
- 不需要任何挂载；数据（SQLite 库）在容器内 `/var/www/html/storage/database.sqlite`，
  删容器即重建为干净安装态。

## 默认凭据

- 后台账号：`admin` / `AdminLab2026`（首次启动 CLI 安装时创建，非随机）。
- 数据库：SQLite 文件 `/var/www/html/storage/database.sqlite`（无账号口令）。
- 可用环境变量覆盖的情形：无（安装参数固定在 entrypoint；如需改动，在容器内重新运行
  `php artisan microweber:install ...` 或改 entrypoint）。

## 一键验证

```bash
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/"               # 200
curl --noproxy '*' -sS "http://127.0.0.1:$PORT/api/this_function_is_not_exposed_zz"            # 403 文本
# 复现整条链（写库/建管理员/登录后台）：
#   bash $KIT/scripts/repro-verify.sh poc/cve-2026-65691.py --target http://127.0.0.1:$PORT \
#       --cve CVE-2026-65691 --capture-port $PORT --project . --update-manifest
```

## 已知现象

- 首次请求较慢、安装期间 `/` 可能返回 500 或安装向导页，属正常；等 entrypoint 安装完成即可。
- 首页标题固定为 `Microweber`；默认安装未导入演示内容，首页只有骨架/默认模板内容，属正常。
- 演示模板包 `microweber-templates/big-free` 被移除（上游 v16.8 的 dist 链接 404，只剩 133MB 的
  18.6–18.8），不影响应用与漏洞复现。
- `userfiles/install_log.txt` 在安装后会被清理；安装失败时保留以供排查。
- 后台路径默认为 `/admin`；未登录访问返回 302 → `/admin/login`。

## 安全声明

- 默认管理员口令弱（`AdminLab2026`），且镜像自带安装后后台可登录；**严禁暴露到公网或不可信网络**，
  仅用于本地隔离实验。`docker run -P` 会把容器端口发布到宿主机所有接口，请自行限制绑定
  （如 `-p 127.0.0.1:<port>:80`）。
- 本镜像仅用于漏洞复现/教学，不要用于生产。

## 边界（本环境不展示什么）

- 本环境是 **repro 最小复现镜像**，不是 Microweber 官方生产部署；未包含 MySQL/PostgreSQL 后端
  （用 Microweber 默认 SQLite），未配置 HTTPS/多语言/缓存等生产项。
- 漏洞影响面：`/api/{all}` 对**已加载**类的任意方法调用（`DatabaseManager` 读写库、创建管理员、
  `OptionManager::save` 等）；未验证其它已加载类，也未在 2.0.21 修复版上做反向对照。
- 本环境不证明公告中「RCE」字样的更强主张（例如直接命令执行）；实测为未认证数据库读写 +
  管理员账号创建 + 后台登录。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-65691 | PASS | 278 | evidence/CVE-2026-65691.pcap | poc/cve-2026-65691.py | REPORT-CVE-2026-65691.md | unauth POST /api/MicroweberPackages/Database/DatabaseManager/get leaked admin bcrypt hash; OptionManager::save persisted poc_option_RV_e810e99a20b07e313406a7cc; DatabaseManager::save created admin pocadmin-RV-e810e99a20b07e313406a7cc (id=2); /api/user/login -> 'You are logged in' is_admin=1; GET /admin=200 (controls: unexposed fn 403, unknown method 403, no-session /admin 302) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
