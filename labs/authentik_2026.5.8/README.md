# authentik 2026.5.8 —— 漏洞复现交付（repro 镜像 + PoC + 证据）

本交付物针对 authentik 2026.5.8（受影响版本；公告修复版本 2026.5.9 与 2026.8.7），复现 1 条种子 CVE
（`CVE-2026-160086`）与 1 条同产品扩展候选 CVE（`CVE-2026-160087`，见
`docs/CVE-2026-160086-nvd-candidates.md`）。逐条结论与证据见 `REPORT-CVE-*.md` 与 `MANIFEST.json`；
状态表见本文件末尾（由 `status.sh --write-readme` 生成，不要手改该区块）。

## 1. 镜像与交付 tar

- 镜像：`authentik:2026.5.8`（本地另有一个带内部前缀的同 digest 标签，交付文档不写该前缀）
- digest：`sha256:d76b74e1cd40c5bec2e389229de97f40928cbe3fb86dd5204e0c59f521c94e8d`
- 外部 tar：**不在**本交付目录内，位于外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar/`；默认约定是
  sibling `<项目>_artifacts/`）。请在外部 tar 目录里用 `*.tar` 自发现（本包为 `authentik_2026.5.8.tar`，
  唯一 sha256 与 `MANIFEST.json` 的 `image.tar_sha256` 匹配），校验以 `MANIFEST.json` 的
  `image.tar_sha256` 与 `image.tar_bytes` 为准；不要依赖 `.tar.sha256` 伴生文件。

```bash
# 1) 导入镜像
docker load -i <外部 tar 目录里的 *.tar>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':2026.5.8$' | head -1)
echo "$IMG"

# 2) 启动（推荐只绑定本机回环；首次启动约 2 分钟）
docker run -d --name ak-repro -p 127.0.0.1:18080:8080 -p 127.0.0.1:19000:9000 "$IMG"
docker port ak-repro        # 若用 -P，端口每次重新分配，必须现查

# 3) 一键验证（等日志出现 ready 后）
docker logs -f ak-repro     # "[ak-repro] ready: forward-auth gateway on container port 8080"
curl --noproxy '*' -o /dev/null -w '%{http_code} %{redirect_url}\n' http://127.0.0.1:18080/private.txt
# 期望 302 -> /outpost.goauthentik.io/start?...（受保护资源被 forward-auth 拦截）
```

端口说明：

- 容器 `8080/tcp` = **nginx forward-auth 网关**（种子 CVE-2026-160086 的攻击面，官方 nginx forward-auth
  片段 + 受保护上游应用）
- 容器 `9000/tcp` = **authentik 服务器本身**（Go 路由 + embedded proxy outpost + Django/API/OAuth2
  端点/UI；扩展候选 CVE-2026-160087 的攻击面）
- 9443 未 `EXPOSE`（未在复现中使用）

## 2. 默认凭据（镜像内已 seed）

- authentik 管理员：`akadmin` / `ak-repro-admin-password`（`AUTHENTIK_BOOTSTRAP_PASSWORD`）
- authentik API bootstrap token：`ak-repro-bootstrap-token-0001`（`AUTHENTIK_BOOTSTRAP_TOKEN`，PoC 用它
  读公开的 provider `client_id` 并观察用户状态）
- PostgreSQL（内嵌，仅监听 127.0.0.1:5432，`trust` 认证）：角色/库 `authentik`（superuser，口令
  `authentik`），数据目录 `/pgdata`
- authentik `AUTHENTIK_SECRET_KEY` 为镜像内固定的复现用值（见 Dockerfile）
- 受保护上游应用（127.0.0.1:8002，容器内）：`/srv/app/private.txt`（含
  `AK-REPRO-SECRET-DOC-2026-5-8 ...` 的受保护内容）、`/srv/app/index.html`；无自身认证，完全信任网关

## 3. 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- before: **1598844651** 字节（完整 all-in-one 镜像 `authentik:2026.5.8-full`）
- after: **1012095635** 字节（节省约 587MB，约 36.7%，单层扁平镜像）
- methods：`flatten-single-layer`, `drop-geoip-databases`, `drop-web-frontend-dist`,
  `drop-rust-worker-binary`, `drop-msgraph-sdk`, `drop-tests-docs-apt-caches`
- 说明：本镜像是**复现用重建镜像**（非固件镜像），允许删除未用文件；`docker export | docker import`
  扁平为单层后已重新跑全部 CVE 的 `repro-verify.sh`，`verified_on` 与 `slimming.verified_digest` 均为
  上述 digest。裁剪只删除运行时未用内容（GeoIP、前端静态包 `/web/dist`、Rust worker 二进制、测试、文档、
  apt 缓存、启动时不 import 的 `msgraph` SDK）；**保留**了启动时会被 import 的 `boto3/botocore`
  （S3 file backend）与 `googleapiclient`（endpoint gdtc stage），删除它们会导致 Django 启动失败。

## 4. 镜像内容与相对上游的改动

上游 compose 是三容器（`postgresql` + `server` + `worker`，镜像 `ghcr.io/goauthentik/server:2026.5.8`）；
本镜像把所需部分合入一个容器，离线可运行：

1. **内嵌 PostgreSQL 17**（Debian 包）：首次启动 `initdb` 到 `/pgdata`（`-A trust`，仅监听
   `127.0.0.1:5432`），入口脚本建角色/库 `authentik`。
2. **`ak server`**（`/lifecycle/ak server`）：Go `authentik-server`（9000 HTTP / 9443 HTTPS：web 路由 +
   **embedded proxy outpost**）+ 由它拉起的 Django gunicorn（unix socket；启动时自动
   `migrate_schemas` + 系统迁移 + `startup` 信号创建 embedded outpost）。
3. **不运行 worker 容器**（`ak worker`）。因此 provider / outpost 的配置变更不会经 dramatiq 任务 +
   websocket 推给 Go outpost；入口脚本 `/opt/ak-repro/setup_provider.py` 在创建/更新配置后向
   `authentik-server` 发 `SIGUSR1`（上游 `configureRefreshSignal` 重载钩子）触发 outpost 重新拉取
   provider 配置。
4. **nginx 网关**（`/etc/nginx/ak-repro-nginx.conf`，监听 8080）：按官方 `_nginx_standalone.md`
   forward-auth 片段配置（`location /` 含 `auth_request /outpost.goauthentik.io/auth/nginx`、
   `error_page 401 = @goauthentik_proxy_signin`；`location /outpost.goauthentik.io` 反代到
   127.0.0.1:9000 并设置 `proxy_set_header X-Original-URL $scheme://$http_host$request_uri`），
   把 `/` 代理到受保护上游应用 `127.0.0.1:8002`。
5. **受保护上游应用**（`/opt/ak-repro/upstream.py`，127.0.0.1:8002）：极简静态文件服务 + `PUT/POST`
   写入；路径按典型 Web 应用方式解析（percent-decode + `posixpath.normpath`）。自身不做认证。
6. **首次启动自动配置**（`/opt/ak-repro/setup_provider.py`，幂等）：
   - 种子 CVE-2026-160086：flow `repro-provider-authorization` / `repro-provider-invalidation`；
     proxy provider `repro-forward-auth`（`mode=forward_single`、`external_host=http://127.0.0.1`）；
     application `repro-app`；embedded outpost 的 `providers=[repro-forward-auth]`、
     `config.authentik_host=http://127.0.0.1:9000`
   - 扩展候选 CVE-2026-160087：OAuthSource `repro-fed-idp`（`provider_type=openidconnect`，
     `oidc_jwks` = `/opt/ak-repro/fed-jwks.json` 的固定测试公钥 JWK，`kid=repro-fed-key-1`，
     `alg=RS256`）；ScopeMapping `repro scope openid/profile/email`；OAuth2Provider
     `repro-federation`（`grant_types=["client_credentials"]`、`jwt_federation_sources=[repro-fed-idp]`、
     默认自签证书签名）；Application `repro-fed-app`
   - 注意 `external_host` 用**不带端口**的 `http://127.0.0.1`：官方 nginx 片段用
     `proxy_set_header Host $host` 发送不带端口的主机名，而 outpost 按 Host 精确匹配 provider 的
     `external_host` host。
7. 裁剪内容见 §3。

## 5. 已知现象

- **首次启动慢**：约 90–150 秒（`initdb` → Django 迁移 → 创建 provider/outpost 配置 → 启动 nginx），
  期间 `GET http://127.0.0.1:<8080 端口>/...` 会 502/连接拒绝；等容器日志出现
  `[ak-repro] ready: forward-auth gateway on container port 8080` 即就绪。
- **无 worker**：Blueprint / 周期任务不执行；本轮两条 CVE 的复现都不依赖 worker。若你要在容器里做别的
  操作（如触发 blueprint 应用），需要另行运行 worker。
- **登录 UI 不可用**：瘦身删除了 `/web/dist`（前端静态资源），因此浏览器打开 authentik 登录页时静态资源
  404；API `/api/v3/...`、OAuth2 端点 `/application/o/...` 与 `/outpost.goauthentik.io/...` 正常。
  本交付的两条 PoC 都不需要 UI/浏览器。
- **未走完真实登录**：镜像内没有可用的认证 flow（只有 `repro-provider-authorization/invalidation`
  等最小 flow），因此不能在本环境里以普通用户浏览器登录；forward-auth 的「已登录放行」路径未验证。
- **GeoIP 数据库已删除**：事件里 GeoIP 字段为空（日志会有 `Failed to load MMDB database` 警告，
  属预期，不影响功能）。
- **`authentik-server` 首次调用 outpost 配置时可能先记一条 403**（embedded outpost 的 service account
  token 尚未创建完），随后自动重试成功；属正常启动时序。
- **PoC 写入的测试文件**：种子 PoC 会在上游应用写入 `anon-write-<nonce>.txt`；候选 PoC 会在 DB 里
  创建 `victim-<nonce>` / `attacker-new-<nonce>` 用户并把 `victim-<nonce>` 转成 service account——都只
  发生在容器内一次性数据里，重建容器即清除。

## 6. 这个环境不展示什么（边界）

- 这是 **repro** 镜像，不是完整生产部署：单容器内嵌 PostgreSQL；无 worker；无真实联邦 IdP（source 的
  JWKS 静态写入了测试公钥，私钥内嵌在候选 PoC 中，仅用于复现）；无 TLS（HTTP only）。
- 所有结论都基于 2026.5.8（受影响版本）；**未**在修复版本 2026.5.9 / 2026.8.7 上回归（差异为源码对比，
  见各报告 §5.1）。
- 种子 CVE-2026-160086 只验证了 `forward_single` + nginx forward-auth 模式（公告：只有该集成受影响）；
  未测 proxy / forward_domain / traefik / caddy / envoy 模式。
- 候选 CVE-2026-160087 只验证了 `client_credentials` JWT-bearer 断言路径；未测 token-exchange grant。
- 未做并发/性能/多用户压力测试；未测试 nginx 配置了 `X-Forwarded-Host` 时的行为。

## 7. 快速复跑（全部 CVE）

```bash
# 逐个 PoC（容器已启动；8080->18080，9000->19000）
REPRO_NONCE=RV-demo0001 python3 poc/cve-2026-160086.py --target http://127.0.0.1:18080
REPRO_NONCE=RV-demo0002 python3 poc/cve-2026-160087.py --target http://127.0.0.1:19000

# 严格验证（抓包 + nonce 绑定；例子）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160086.py --target http://127.0.0.1:18080 \
    --cve CVE-2026-160086 --capture-port 18080 --update-manifest --project .
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160087.py --target http://127.0.0.1:19000 \
    --cve CVE-2026-160087 --capture-port 19000 --update-manifest --project .

# 结构门禁
bash "$KIT/scripts/delivery-check.sh" . --tar-dir /home/wsl/chat/docker_tar
```

## 8. 安全声明（务必阅读）

- 默认口令很弱（`akadmin`/`ak-repro-admin-password`、bootstrap token 固定、DB `authentik`/`authentik`、
  `-A trust`）——**仅限隔离实验环境**。
- 严禁暴露到公网或不可信网络；用 `-p 127.0.0.1:<端口>:...` 只绑本机；`-P` 会发布到宿主所有接口。
- 镜像内包含复现用测试私钥（候选 PoC 中）与内置的对外 HTTP(S) 客户端行为（启动时会尝试访问
  goauthentik.io 的更新/统计检查，已用 `AUTHENTIK_DISABLE_UPDATE_CHECK` /
  `AUTHENTIK_DISABLE_STARTUP_ANALYTICS` 关闭）。
- 容器以 root 运行（需要启动 postgres/nginx 并 `setpriv` 切到 authentik 用户）；不要在多租户宿主上
  运行不可信变体。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160086 | PASS | 94 | evidence/CVE-2026-160086.pcap | poc/cve-2026-160086.py | REPORT-CVE-2026-160086.md | anonymous GET /outpost.goauthentik.io/..%2fprivate.txt -> 200 with protected content 'AK-REPRO-SECRET-DOC-2026-5-8'; anonymous PUT via traversal -> 201 and readback matches 'written by anonymous attacker (nonce=RV-'; control GET/PUT on the normal path -> 302 signin (nonce=RV-f89c6c95b231e48e57349e47) |
| CVE-2026-160087 | PASS | 108 | evidence/CVE-2026-160087.pcap | poc/cve-2026-160087.py | REPORT-CVE-2026-160087.md | client_credentials JWT from federated source key for preferred_username=victim-rv-7a10b4b41cd899218f7fbf0c -> HTTP 200 access_token; userinfo preferred_username=victim-rv-7a10b4b41cd899218f7fbf0c sub==victim_uid; victim account flipped internal->service_account (path goauthentik.io/sources/repro-fed-idp, generated=True, name/email overwritten by attacker claims); controls: corrupted-signature JWT -> 400 invalid_grant, new username -> normal generated service account, victim stays internal (nonce=RV-7a10b4b41cd899218f7fbf0c) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
