# Dify-Plus 1.17.1-plus.1 漏洞复现交付（CVE-2026-162881）

Dify-Plus 1.17.1-plus.1（上游 tag `1.17.1-plus.1`，commit `13fe2d97ab4b4f0b13a06b2b9bb05139e41eeff5`，2026-10-07）
的 DingTalk 登录实现 `DingTalkService.auto_create_user()` 按钉钉资料邮箱匹配已有本地账号并直接
`AccountService.login()`，未校验钉钉身份与本地账号的绑定关系；未认证的
`GET /console/api/ding-talk/login?code=<钉钉授权码>` 即可取得邮箱相同的已有账号（含 setup 创建的超管
`admin@example.com`）的 Console 会话令牌（CVE-2026-162881）。

本交付包含该漏洞的复现镜像（API 源码镜像 + 离线 mock 钉钉）、PoC、抓包与报告。未改动的上游源码与
构建材料在交付前已归档到兄弟目录 `<项目>_build/`。

## 1. 交付物

| 项 | 值 |
|---|---|
| 镜像（本地名） | `dify-plus:1.17.1-plus.1`（同镜像亦打配置前缀标签；本文件不写该前缀字面量） |
| 镜像 digest | `sha256:e77df87bf62647fb7fc650f533b199b0fe2e007c45f13f2e4d46206f6e13f100` |
| 镜像角色 / 体积 | `repro` / 2,510,431,453 字节（约 2.34 GiB） |
| 外部 tar | 位于交付目录**之外**的外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar`），按 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 校验 |
| tar sha256 | `2fb7d20b48ffe228d07b2c4685f802704dddc6cc9aa5932194417ad5093686d2` |
| tar 字节数 | `2557518848` |
| 漏洞 | CVE-2026-162881（CVSS 7.5 HIGH，CWE-287） |
| 复现结论 | PASS（详见 `REPORT-CVE-2026-162881.md`） |

外部 tar 的获取与导入（tar 按约定不放进本交付目录；在 tar 目录内执行，文件名以自发现方式给出）：

```bash
sha256sum *dify-plus_1.17.1-plus.1.tar    # 应为上面的 tar_sha256（字节数可用 stat -c%s 核对 tar_bytes）
docker load -i *dify-plus_1.17.1-plus.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.17.1-plus.1$' | head -1)
```

镜像内只含 Dify-Plus API（Python 3.12 venv + 该 tag 的 `api/` 源码 + `/opt/repro` 下的 mock 钉钉与
启动脚本）。数据库与 Redis 不在 tar 内：用任意 PostgreSQL 16 与 Redis 7 官方镜像即可（见 §3）。

## 2. 镜像瘦身审计

| 字段 | 值 |
|---|---|
| profile | `repro-rebuild` |
| before_bytes | `4887416298`（首版可用镜像：单阶段 runtime + `chown -R /app` 复制了整份 2.4 GB venv 成第二层） |
| after_bytes | `2510431453`（最终镜像实测 `docker image inspect --format '{{.Size}}'`） |
| methods | `multi-stage-build`, `copy-chown-avoid-chown-layer`, `slim-base-python3.12-slim-bookworm`, `apt-no-install-recommends`, `dockerignore-exclude-tests`, `uv-sync-no-dev-clean-cache`, `no-nodejs-no-fonts` |
| verified_digest | `sha256:e77df87bf62647fb7fc650f533b199b0fe2e007c45f13f2e4d46206f6e13f100` |

瘦身后已重新跑 `repro-verify.sh`（`REPRO_VERIFY: PASS`，nonce 与 PCAP 均为最终镜像上的运行），
`slim-audit.sh` 写入的 `verified_digest` 与 `image.digest` 相同。

## 3. 启动与使用

依赖：Docker；PostgreSQL 16（`postgres:16-alpine` 即可）与 Redis 7（`redis:7-alpine` 即可）。
所有端口只绑 `127.0.0.1`，容器放同一个用户自定义网络。

```bash
docker network create w048-dify-net
# 数据库 / Redis（本地已有对应镜像；未固定镜像名，按需替换）
docker run -d --name w048-dify-db   --network w048-dify-net -e POSTGRES_USER=dify -e POSTGRES_PASSWORD=dify123456 -e POSTGRES_DB=dify postgres:16-alpine
docker run -d --name w048-dify-redis --network w048-dify-net redis:7-alpine

# 离线 mock 钉钉（同镜像，root 启动以绑 443；网络别名让 api.dingtalk.com / oapi.dingtalk.com 解析到它）
docker run -d --name w048-dify-mock --network w048-dify-net \
  --network-alias api.dingtalk.com --network-alias oapi.dingtalk.com \
  --user 0:0 --entrypoint python3 -e MOCK_ADMIN_EMAIL=admin@example.com \
  "$IMG" /opt/repro/dingtalk_mock.py

# API（entrypoint 自动跑 flask db upgrade + flask extend_db upgrade，再起 gunicorn :5001）
docker run -d --name w048-dify-api --network w048-dify-net \
  -p 127.0.0.1:15181:5001 --env-file api.env "$IMG"
docker port w048-dify-api      # 查看实际宿主端口（-P 每次重新分配端口，不要写死）
```

`api.env`（最小环境变量，可保存为文件）：

```ini
SECRET_KEY=w048reprodifyplussecretkey123456
DB_TYPE=postgresql
DB_USERNAME=dify
DB_PASSWORD=dify123456
DB_HOST=w048-dify-db
DB_PORT=5432
DB_DATABASE=dify
REDIS_HOST=w048-dify-redis
REDIS_PORT=6379
REDIS_PASSWORD=
REDIS_DB=0
CELERY_BROKER_URL=redis://w048-dify-redis:6379/1
STORAGE_TYPE=opendal
OPENDAL_SCHEME=fs
OPENDAL_FS_ROOT=storage
CONSOLE_API_URL=http://127.0.0.1:15181
CONSOLE_WEB_URL=http://127.0.0.1:3000
SERVICE_API_URL=http://127.0.0.1:15181
APP_WEB_URL=http://127.0.0.1:3000
FILES_URL=http://127.0.0.1:15181
DEPLOYMENT_EDITION=COMMUNITY
DEPLOY_ENV=PRODUCTION
RUN_MIGRATIONS=true
REQUESTS_CA_BUNDLE=/opt/repro/certs/ca.pem
SSL_CERT_FILE=/opt/repro/certs/ca.pem
MARKETPLACE_ENABLED=false
LOG_LEVEL=INFO
```

等 `GET http://127.0.0.1:15181/health` 返回 200（首次启动要跑两条迁移链，约 10–30 秒）。

### 环境初始化（仅全新数据库需要，一次性）

1) 创建超管（setup）：`admin@example.com` / `W048AdminPass1`

```bash
curl -s -X POST -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","name":"admin","password":"W048AdminPass1","language":"en-US"}' \
  http://127.0.0.1:15181/console/api/setup     # 期望 HTTP 201 {"result":"success"}
```

2) 启用钉钉登录集成（等价于管理员在控制台「系统集成 → 钉钉」保存配置，调用同一个
`SystemIntegrationManageService.set_config`；AppKey/AppSecret 是 mock 值）：

```bash
docker cp docker/repro/enable_dingtalk.py w048-dify-api:/opt/repro/enable_dingtalk.py
docker exec -u dify -w /app/api -e PYTHONPATH=/app/api w048-dify-api \
  /app/api/.venv/bin/python /opt/repro/enable_dingtalk.py
# 期望打印 dingtalk integration enabled: {'status': True, 'app_key': 'w048-mock-app-key'}
```

### 一键验证

```bash
python3 poc/cve-2026-162881.py --target http://127.0.0.1:15181
# 期望末行：REPRO_VERDICT: PASS ...
```

带抓包的完整复验命令见 `REPORT-CVE-2026-162881.md` §4（`capture-pcap.sh` + `repro-verify.sh`）。

## 4. 默认凭据

| 用途 | 值 |
|---|---|
| Dify 控制台超管（setup 创建） | `admin@example.com` / `W048AdminPass1` |
| PostgreSQL | 用户 `dify` / 口令 `dify123456` / 库 `dify` |
| Redis | 无口令（`REDIS_PASSWORD=`） |
| mock 钉钉 AppKey / AppSecret | `w048-mock-app-key` / `w048-mock-app-secret` |
| mock 钉钉授权码（PoC 用） | `w048-dingtalk-code`（其他 code 一律被拒） |
| mock 钉钉返回的成员邮箱 | `admin@example.com`（`MOCK_ADMIN_EMAIL` 可覆盖） |
| `SECRET_KEY` | `w048reprodifyplussecretkey123456`（32 字节） |

## 5. 已知现象与非直觉的坑

- **`SECRET_KEY` 不能超过 56 字节**：`SystemIntegrationExtend.decodeSecret()` 用 Blowfish-CBC 解密
  `app_secret`，key 直接取 `SECRET_KEY.encode()`；超过 56 字节会 `ValueError`，钉钉回调报 500。
  本环境的 `SECRET_KEY` 故意为 32 字节；换 key 请保持在该长度内（并重新跑 enable_dingtalk.py
  让 app_secret 以新 key 重新加密）。
- 首次启动迁移链较长（上游 217 个版本 + fork 26 个版本），`/health` 在此之前不响应属正常。
- API 自己是 `1.17.1-plus.1`（不是公告里的 1.21.1 系列；见 §7）。
- `CONSOLE_WEB_URL` 指向 `http://127.0.0.1:3000`，本环境**没有**部署 Web 前端，登录成功后的 `302`
  跳转目标不可达是预期现象；PoC 只看 302 + `Set-Cookie`，不跟随跳转。
- mock 钉钉只应答 5 个端点（`oauth2/accessToken`、`oauth2/userAccessToken`、`topapi/v2/user/getuserinfo`、
  `topapi/v2/user/get`、`topapi/user/getbyunionid`、`v1.0/contact/users/me`），其余路径返回 404 JSON。
- `run-app.sh` 在此项目未使用（多服务编排），按 §3 的顺序手工起容器。

## 6. 安全声明

默认口令（`admin@example.com` / `W048AdminPass1`、DB `dify`/`dify123456`）是**弱口令**，仅用于隔离复现。
容器发布端口时只绑 `127.0.0.1`，**严禁暴露公网或不可信网络**；mock 钉钉的 CA 私钥也在镜像内（仅测试用途）。

## 7. 这个环境不展示什么（边界）

- 不模拟真实钉钉租户：`api.dingtalk.com` / `oapi.dingtalk.com` 由离线 mock 应答，返回固定成员邮箱
  `admin@example.com`。真实攻击前提（攻击者是钉钉企业目录成员，其钉钉资料邮箱/企业邮箱接口返回邮箱/
  拼音回退邮箱与目标本地账号一致）来自公告与源码推导，未在真实钉钉上验证。
- 未测 `email_api`（第三方企业邮箱查询）分支、未测 `pypinyin` 拼音回退分支、未测
  `/console/api/ding-talk/third-party/login` 入口（都走同一个 `auto_create_user()` 邮箱匹配）。
- 未部署 Web 前端 / nginx，未验证浏览器流程。
- **版本边界**：公告与队列写「Dify-Plus < 1.21.1-plus.2」。实测修复提交
  `4253761dcd8e0769214c31054150d01723321aa5`（2026-10-11）已包含在 tag `1.21.1-plus.1`（2026-12-30）
  与 `1.21.1-plus.2` 中（这两版的 DingTalk 回调已改为带签名 state / 显式账号绑定的
  `DingTalkAuthService`，不再走邮箱匹配的 `auto_create_user()`）。最后一个仍受影响的发布 tag 是
  `1.17.1-plus.1`，也与 CVE 条目 remediation 链接的源码版本一致，故本环境选用该版本。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162881 | PASS | 50 | evidence/CVE-2026-162881.pcap | poc/cve-2026-162881.py | REPORT-CVE-2026-162881.md | unauthenticated GET /console/api/ding-talk/login?code=w048-dingtalk-code -> HTTP 302 with access_token/refresh_token/csrf_token cookies; replaying the token reads /console/api/account/profile as id=6cfdf7bf-ebc3-47af-aca4-2af2ddc1be95 email=admin@example.com (setup super admin) and admin-only /console/api/system-manage-extend/integration/dingtalk HTTP 200; controls: no-cookie profile HTTP 401, invalid auth code HTTP 400 without cookies |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
