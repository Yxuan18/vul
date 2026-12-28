# case_auto_hub（commit 561ea0f）—— CVE-2026-160158 复现镜像与交付

本目录是交付根目录：一个基于 **case_auto_hub** 受影响 commit
`561ea0f9fbed47108ba7191e799085cd81ed495f` 构建的复现镜像（`role=repro`，单应用容器 + 外部
MySQL 8.0 / Redis 7），以及 CVE-2026-160158（CWE-320/321：`config.py` 中
`BaseConfig.SECRET_KEY = "HARD TO GUESS"` 硬编码 JWT HS256 签名密钥，攻击者可用该密钥伪造
管理员 JWT 访问受保护接口）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar sha256/字节数、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160158.md`
- PoC：`poc/cve-2026-160158.py`；证据：`evidence/CVE-2026-160158.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`case_auto_hub:561ea0f_w044`；digest：
  `sha256:62f730a51976a6aa245dade4f866734a93f5985b1a07d841d484c5f166d562cd`
  （`docker image inspect case_auto_hub:561ea0f_w044 --format '{{.Id}}'` 应一致）
- 来源：GitHub `Caoyongqi912/case_auto_hub` commit
  `561ea0f9fbed47108ba7191e799085cd81ed495f` 原样源码，运行在 `python:3.12-slim` 上，
  依赖按仓库 `requirment.txt` 安装（mitmproxy 三件套因 requirements 内部 typing-extensions 冲突而单独
  以 `--no-deps` 安装；另补 `PyYAML==6.0.2`——应用 `interfaceController.py` 顶层 `import yaml` 但
  requirements 未列出）。`config.py` 未改动。
- 交付 tar：放在交付目录之外的外部 tar 目录（本机 `/home/wsl/chat/docker_tar/case_auto_hub_561ea0f_w044.tar`，
  `*.tar` 自发现）；**sha256/字节数以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**，交付目录内
  不含任何 `*.tar`。
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=852978557`（naive 全量构建镜像）→
    `after_bytes=686269170`（本交付镜像）
  - `methods`：multi-stage-rebuild-python3.12-slim-from-full-build、
    copy-site-packages-only-drop-pip-cache-and-build-layers、
    drop-tests-chrome-extension-and-markdown-docs、strip-__pycache__-from-source-and-site-packages
  - 瘦身后已在本镜像上重新跑过完整 PoC 验证（`verified_digest` 即本镜像 digest）

## 导入镜像

```bash
# 在外部 tar 目录（放 tar 的位置）
sha256sum *.tar    # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^case_auto_hub:561ea0f_w044$'
docker image inspect case_auto_hub:561ea0f_w044 --format '{{.Id}}'   # 应为 sha256:62f730a5...（见上）
```

## 启动

应用需要 MySQL 8.0 与 Redis 7（`DockerConfig` 通过环境变量读取连接信息）；三个容器放同一 docker 网络即可：

```bash
docker network create cah_w044_net

docker run -d --name mysql_w044 --network cah_w044_net \
  -e MYSQL_ROOT_PASSWORD=sdkjfhsdkjhfsdkhfksd -e MYSQL_DATABASE=autoHub mysql:8.0

docker run -d --name redis_w044 --network cah_w044_net redis:7-alpine

docker run -d --name app_w044 --network cah_w044_net -P \
  -e ENV=docker -e MYSQL_HOST=mysql_w044 -e MYSQL_PORT=3306 \
  -e MYSQL_PASSWORD=sdkjfhsdkjhfsdkhfksd -e MYSQL_DB=autoHub \
  -e REDIS_HOST=redis_w044 -e REDIS_PORT=6379 case_auto_hub:561ea0f_w044

docker port app_w044 5050/tcp      # `-P` 每次重新分配宿主端口，必须现查
curl --noproxy '*' http://127.0.0.1:<宿主端口>/openapi.json   # 应 200（首次启动约 10-20 秒）
```

- 凭据：MySQL root 口令 `sdkjfhsdkjhfsdkhfksd`、库 `autoHub`（应用启动时自动建表）。
- 复现用的测试用户（复现时以 SQL 灌入 `user` 表；上游 `script/initSQL.sql` 只内置 admin，明文口令未知）：
  `admin`（id=1，isAdmin=1）与 `seeduser`（id=2，isAdmin=0，口令 `SeedPass!2026`）。
  SQL 在构建归档（兄弟目录 `case_auto_hub_561ea0f_build/work/seed_users.sql`）。
- 一键验证：`python3 poc/cve-2026-160158.py --target http://127.0.0.1:<宿主端口>`，末行应
  `REPRO_VERDICT: PASS ...`（7 项断言全过）；`GET /docs` 为 Swagger UI。

## 已知现象（不是坏的）

- 启动日志有 `未配置 oracle client` 告警（可选 Oracle 客户端未安装，与本次漏洞无关）。
- FastAPI 导入路由时打印若干 `Duplicate Operation ID execute_case_api_...` UserWarning（上游路由定义重复）。
- 应用启动时若 MySQL 尚未就绪，`create_table` 会报错但被 `init_db()` 捕获，应用仍监听；待 MySQL 就绪后
  重启应用容器或重新访问即可建表。
- `redis` 用于应用启动握手/worker pool；`WORKER_POOL=False`/`APS=False` 时不会启动后台任务。
- 首次启动导入较重（locust/mitmproxy/pandas 等依赖），约 10-20 秒才可访问。

## 安全声明

- 复现环境使用弱/硬编码口令（MySQL `sdkjfhsdkjhfsdkhfksd`、测试用户 `SeedPass!2026`、应用源码硬编码
  JWT 密钥 `HARD TO GUESS`），**严禁暴露公网或不可信网络**；实验端口只绑 `127.0.0.1`。
- 本镜像仅用于漏洞复现与验证。

## 边界

- 只验证了 `/user/*` 相关受保护接口（`/user/query`、`/user/currentUser`、`/user/login`）与 JWT 验签
  路径；其他业务功能未逐一测试。
- 未扩张：已达 08:10 停派截止（种子完成已过停派截止）；`docs/` 无候选文档。
- 具体边界详见 `REPORT-CVE-2026-160158.md` §7。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160158 | PASS | 67 | evidence/CVE-2026-160158.pcap | poc/cve-2026-160158.py | REPORT-CVE-2026-160158.md | hard-coded JWT key 'HARD TO GUESS' forged HS256 admin token -> GET /user/query HTTP 200 (users admin+seeduser listed), /user/currentUser=admin; controls: no-auth 401, wrong-key 401, non-admin forged 401, normal login ok |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
