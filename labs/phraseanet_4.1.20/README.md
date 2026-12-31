# Phraseanet 4.1.20 —— CVE-2026-147485 漏洞复现环境

本目录是对 Alchemy Phraseanet 4.1.20 漏洞 **CVE-2026-147485**
（V3 subdefs_service_callback 认证后路径穿越任意文件写 → 远程代码执行）的最小可复现环境。

- 结论与证据：见 `REPORT-CVE-2026-147485.md`
- PoC：`poc/cve-2026-147485.py`
- 抓包：`evidence/CVE-2026-147485.pcap`
- 交付契约：`MANIFEST.json`

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-147485 | PASS | 98 | evidence/CVE-2026-147485.pcap | poc/cve-2026-147485.py | REPORT-CVE-2026-147485.md | authenticated OAuth2 user POSTed file_info[filename]=../www/api.php to /api/v3/subdefs_service_callback/ and overwrote www/api.php; GET /api.php?m=RV-1c96d88ec8d418cb22dc88f9 executed as RCE host=144175d144fa uid=uid=1000(app) gid=1000(app) groups=1000(app) nonce=RV-1c96d; controls: unauthenticated callback HTTP 401, plain filename stayed in logs/ (GET /ctrl-RV-1c96d88ec8d418cb22dc88f9.txt HTTP 404); original api.php restored afterwards |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像与外部 tar

镜像 tar 不放在本交付目录内，由交付人在外部目录提供（默认 sibling 目录
`../phraseanet_4.1.20_artifacts/`，或本流水线统一的外部 tar 目录 `/home/wsl/chat/docker_tar/`）。
校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准，不依赖伴生
`.tar.sha256` 文件。

导入镜像：

```bash
cd <tar 所在目录>
sha256sum *.tar            # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker load -i *.tar       # 载入镜像
docker images              # 自发现镜像名：仓库名 phraseanet、tag 4.1.20（载入名可能带命名空间前缀）
```

## 启动

```bash
IMAGE=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'phraseanet:4.1.20' | head -1)
docker run -d --name phraseanet-lab -p 127.0.0.1:28088:80 "$IMAGE"
# 等 5–10 秒（MariaDB / PHP-FPM / nginx 依次启动）
curl --noproxy '*' http://127.0.0.1:28088/api/    # 期望 200，JSON 含 "type":"phraseanet"
```

- 若改用 `-P`：端口由 Docker 每次随机分配，需用 `docker port phraseanet-lab` 查映射后的端口；
  `-P` 绑定到宿主所有接口，不适合不可信网络。
- 建议只用 `-p 127.0.0.1:<port>:80`，同样适用于 `repro-verify.sh --target http://127.0.0.1:<port>`。
- 容器名 / 镜像名均为本实验独占，用完后 `docker rm -f phraseanet-lab` 清理即可（无持久卷）。
- 镜像启动入口（entrypoint）会：初始化/启动 MariaDB（127.0.0.1:3306）→ 启动 php-fpm
  （127.0.0.1:9000）→ 前台 nginx（80）。无 Elasticsearch、RabbitMQ、worker、scheduler。

## 默认凭据（仅实验环境使用）

| 用途 | 值 |
|---|---|
| Phraseanet 管理员（uid=1） | `admin@phraseanet.local` / `PhraseaNet-Lab-2026!` |
| API 应用 `lab-client`（web 类型，password grant 开启） | `client_id=oDPw2Kl6hRbiHgvOD0dnDfBbtveJiSxc`，`client_secret=7AgMbKRAWePth1YGYOB35JhQbFDBKvCe` |
| CLI 开发者令牌 | `sRyqI4Kk3R3bT6n10xP9pLyqd9CriHBk`（也可 `GET/POST access_token=` 传递；PoC 未直接使用） |
| MariaDB（127.0.0.1:3306） | 用户 `phrasea` / 口令 `phrasea`；库 `ab_phraseanet`（appbox）、`db_phraseanet`（databox） |

PoC 支持环境变量覆盖：`PHRASEANET_CLIENT_ID`、`PHRASEANET_CLIENT_SECRET`、
`PHRASEANET_USER`、`PHRASEANET_PASSWORD`、`PHRASEANET_TOKEN`（直传 access_token 时跳过 password grant）。

## 一键验证

```bash
python3 poc/cve-2026-147485.py --target http://127.0.0.1:28088
```

末行应为 `REPRO_VERDICT: PASS ...`（说明：基线 → 未认证回调 401 → OAuth2 password grant 取令牌 →
普通文件名对照 200/404 → `file_info[filename]=../www/api.php` 触发 200 → `GET /api.php?m=<nonce>`
以 `uid=1000(app)` 执行 → 自动写回原 `api.php` 并确认 `/api/` 恢复 200）。

或者用流水线验证器（自动抓包、nonce 绑定、回写 MANIFEST）：

```bash
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-147485.py --project . \
     --target http://127.0.0.1:28088 --cve CVE-2026-147485 \
     --capture-port 28088 --update-manifest --force
```

## 非直觉的坑

- **漏洞端点默认不注册**：`POST /api/v3/subdefs_service_callback/` 只在
  `registry.api-clients.api-subdef_service: true` 时注册（上游默认 `false`）。本镜像的
  `config/configuration.yml` 已置为 `true`；若自行重置配置，需要重新打开才能访问该路由
  （否则返回 404 而非 401）。
- **认证头语法**：OAuth2 令牌头为 `Authorization: OAuth <access_token>`（前缀是 `OAuth `，
  不是 `Bearer `）；也支持请求参数 `access_token=<token>`（`api-auth-token-header-only=false`）。
- **password grant 需要应用开关**：API 应用创建时须 `--password_oauth2_gt=true`（本镜像预置的
  `lab-client` 已开启）；令牌端点 `POST /api/oauthv2/token`。
- **`/api/` 的 nginx 重写**：nginx 把 `/api/...` 重写到 `/api.php/...`；直接访问 `/api` 会 301/404，
  请用带斜杠的 `/api/`。
- **PoC 会临时覆盖 `www/api.php`**：payload 内嵌原始 `api.php`（base64），运行末尾会自适应恢复
  （`GET /api.php?restore=1`）；若中途强杀进程，重新 `docker rm -f` 起新容器即可恢复初始状态。
- **`repro-verify` 抓包偶发截断**：自动化抓包偶尔只抓到请求前半段（如 60+ 帧即在触发 POST 处结束）；
  若发现 pcap 里没有后续 `GET /api.php?m=...`，重跑一次 `repro-verify.sh --update-manifest --force`
  即可（本次交付的 pcap 为完整 98 帧 / 9 个 HTTP 请求）。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身，重建后已重新验证）
- before_bytes：`1382374837`（初版全量镜像）→ after_bytes：`1174707162`
- 方法：apt 使用 `--no-install-recommends`；同一层内 purge 构建依赖并清理 apt 列表/文档/locale；
  MariaDB `innodb_log_file_size=8M`、`innodb_buffer_pool_size=64M`；移除未用的 MariaDB 工具；
  删除 Phraseanet `tests/`、docs/locale 等非运行文件；无 `VOLUME` 声明（避免匿名卷）。
- `verified_digest` 与镜像 digest 一致（见 `MANIFEST.json`）；瘦身后的镜像已重新跑
  `repro-verify` 并写入本次 98 帧 pcap。

## 安全声明

- 镜像内为**弱默认口令**（见上表），且包含可通过路径穿越被覆盖的 `www/api.php`。
  **严禁将本容器暴露到公网或不可信网络**；只在本机/隔离实验网络使用（推荐 `-p 127.0.0.1:端口:80`）。
- 本环境用于漏洞验证与教学，不含任何持久化后门；PoC 运行结束会恢复原始 `api.php`。

## 这个环境不展示什么（边界）

- **只证明了 Phraseanet 4.1.20 受影响**；未构建 4.1.21（PR #4629 / PHRAS-4171 修复）对照镜像，
  因此不能从本交付物得出「4.1.21 修复有效」的结论（修复内容引用上游发布说明与 PR）。
- 漏洞要求 `registry.api-clients.api-subdef_service: true`（非默认配置）与一个有效 OAuth2 令牌；
  不覆盖「默认配置且无令牌」的场景（该端点默认未注册，见上）。
- 未部署 Elasticsearch / RabbitMQ / worker / scheduler，未构建前端 `www/assets`；
  只验证了 V3 callback 端点本身，不覆盖真实 subdef 生成链路与媒体处理。
- 目标是单容器（nginx + php-fpm + MariaDB），不是官方多容器 compose 拓扑；PHP 7.0.33 + MariaDB 10.1
  与官方 4.1.20 镜像版本一致，`V3SubdefsServiceController.php` 与上游 4.1.20 逐字节一致。
- 公告 179 的 CVSS 3.1 向量写 `PR:N`（9.8），但公告描述与实测都表明**需要认证**（无令牌返回 401）。
