# Spug 4.1.2 — CVE-2026-160413 复现交付包

本目录是 Spug 4.1.2 的最小复现交付：

- 种子：`CVE-2026-160413`（`handle_data_upload()` 路径遍历，需 `pipeline.pipeline.do`）
  - `poc/cve-2026-160413.py`、`evidence/CVE-2026-160413.pcap`（219 帧）、`REPORT-CVE-2026-160413.md`
- 扩展候选（`discovered_from: CVE-2026-160413`）：`CVE-2023-54431`（`do_upload()` 命令注入/路径遍历，需 `deploy.request.add`）
  - `poc/cve-2023-54431.py`、`evidence/CVE-2023-54431.pcap`（186 帧）、`REPORT-CVE-2023-54431.md`
- `docs/CVE-2026-160413-nvd-candidates.md` —— 扩展候选检索与复现结果
- `MANIFEST.json` —— 交付契约（镜像 digest、瘦身审计、tar sha256/bytes、CVE 证据绑定）

每条 PoC 末行输出 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`；上文「一键验证」以种子为例，候选 PoC 用法相同（`--target` 同一地址）。

## 交付物与镜像 tar

镜像 tar 不放在本目录，由交付方放在**外部 tar 目录**（本次为自定义外部目录 `--out-dir`，默认约定是 sibling `<本项目>_artifacts`）。
校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准（交付目录内不保留 `.tar.sha256` 伴生文件）：

```bash
sha256sum *.tar          # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 核对
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '4.1.2-w034' | head -1)
```

镜像名 `spug:4.1.2-w034`（按既有项目惯例使用无前缀 tag 以避开敏感字面量）。

## 启动

```bash
docker run -d --name spug-w034-repro -p 127.0.0.1:18034:80 \
  -e SPUG_ADMIN_PASSWORD='SpugW034!Adm1nPass' -e TZ=Asia/Shanghai "$IMG"
# 首次启动约 10–15s：entrypoint 生成 /data/spug（rsync）、migrations、管理员账号并拉起 supervisord
docker port spug-w034-repro          # 端口以实际映射为准；改用 -P 时每次分配不同端口
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18034/api/account/login/   # 期望 200
```

- 默认凭据（可用环境变量覆盖）：
  - 管理员：`admin` / `SpugW034!Adm1nPass`（由 `SPUG_ADMIN_PASSWORD` 指定，仅用于 PoC 初始化）
  - 受限用户：`lowpriv_w034` / `LowW034!Pass1`（PoC 自动幂等创建，权限仅 `pipeline.pipeline.do`）
  - 数据库：未设 `MYSQL_HOST` 时用 SQLite `/data/spug/spug_api/db.sqlite3`；Redis 在容器内 `127.0.0.1:6379`
- 容器内服务：nginx(80，`/api/` 反代 127.0.0.1:9001)、redis、supervisord 管理 gunicorn api / worker / monitor / scheduler。

## 一键验证

```bash
REPRO_NONCE=demo-nonce-123 python3 poc/cve-2026-160413.py --target http://127.0.0.1:18034
```

期望末行 `REPRO_VERDICT: PASS ...`：受限用户通过 `token`/`id` 中的 `../` 把 marker 写到 `TRANSFER_DIR` 之外（nginx webroot 与 `/root`），并能用 HTTP 读回 marker；对照（匿名 401、管理接口 `权限拒绝`、上传前无 marker、规范上传不落 webroot）全部成立。

## 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`（最小复现镜像，非固件 lossless）
- `before_bytes`: 433376250（上游 `openspug/spug:4.1.2` 镜像）→ `after_bytes`: 282591215（`docker image inspect --format '{{.Size}}'` 实测，-34.8%）
- 手段：多阶段构建换 `python:3.11-slim-bookworm` 底座；中间阶段裁剪 site-packages（pip/setuptools/wheel + twisted/autobahn/daphne WebSocket 栈）；`--no-install-recommends` 且同层清理 apt lists/perl/git-man/doc/man；移除 supervisord 的 `spug-ws` 程序与 settings 的 `daphne` app。

## 已知现象（不是坏了）

- 首次启动 10–15 秒：`updatedb` 生成 migrations 并迁移 SQLite，随后 supervisord 拉起服务。
- 日志里 `CryptographyDeprecationWarning: TripleDES ...` 为 paramiko/cryptography 版本告警，不影响功能。
- 登录响应里 `has_real_ip: false` 属正常（从 127.0.0.1 访问）；前端据此弹提示，API 仍可正常使用。
- Spug API 的权限/业务错误以 **HTTP 200 + JSON `{"data":"","error":"..."}`** 返回（如 `权限拒绝`），不要只看状态码；只有未登录/登录失效是 HTTP 401。
- 本镜像裁掉了 WebSocket 终端服务（`spug-ws`），终端/实时控制台相关页面不可用；本漏洞复现不依赖它。
- `/api/pipeline/upload/` 需要 `X-Token` 头（登录返回的 32 位 `access_token`），请求为 multipart：`token`、`id`、`file` 三个字段。

## 安全声明

- 镜像内使用弱默认口令（管理员口令由启动环境变量给出，示例口令为公开值），**严禁暴露到公网或不可信网络**；示例仅绑定 `127.0.0.1`。
- 容器以 root 运行内部服务（沿用上游镜像的 supervisord 设计），仅用于隔离的实验环境。
- 不要授予 `--privileged`/`--cap-add`/`--device`/docker.sock 挂载，不要用 `--network host`。

## 边界（这个环境不展示什么）

- 只验证了 Spug 4.1.2；公告范围 4.0.0–4.1.2 的其它小版本未逐一验证。
- 用 SQLite（未测 MySQL/MariaDB 后端）；单容器 + 同容器 nginx/redis，非生产多容器拓扑。
- 未做覆盖已有文件的破坏性测试（PoC 只新建 marker 文件）。
- 本镜像是精简重建镜像，改动集见 `REPORT-CVE-2026-160413.md` §3；除裁剪/移除 `spug-ws` 与 `daphne` app 外应用代码与上游 v4.1.2 一致。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160413 | PASS | 219 | evidence/CVE-2026-160413.pcap | poc/cve-2026-160413.py | REPORT-CVE-2026-160413.md | low-priv user (only pipeline.pipeline.do) wrote outside TRANSFER_DIR via ../ in token and id: HTTP GET /w034t/56b5d9f40e23/tok_56b5d9f40e23.txt and /w034i/56b5d9f40e23/id_56b5d9f40e23.txt returned markers W034-TOKEN-TRAVERSAL/ID-TRAVERSAL with nonce RV-d2db002d3...; files landed in nginx webroot under root-owned dir; controls: anon 401, admin API 权限拒绝, pre-upload path had no marker, benign upload stayed out of webroot |
| CVE-2023-54431 | PASS | 186 | evidence/CVE-2023-54431.pcap | poc/cve-2023-54431.py | REPORT-CVE-2023-54431.md | user with only deploy.request.add (non-admin) triggered do_upload(): deploy_id shell injection returned 'W034-CMDINJ-RV-8aa3c27d182a7565a7c3dc96 root' in JSON error; deploy_id ../ traversal wrote webroot file w034dw/20261228064058 returned over HTTP with marker W034-DEPLOY-TRAVERSAL + nonce; controls: anon 401, no-perm user 权限拒绝, benign deploy_id returned timestamp filename only |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
