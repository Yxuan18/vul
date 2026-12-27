# Ryot v10.7.0 —— CVE-2026-160231 漏洞复现环境（repro 镜像）

单容器复现镜像：Ryot 官方 v10.7.0 应用（Rust GraphQL 后端 + React 前端 + Caddy 网关）
+ 内嵌 PostgreSQL 15 + 仅回环的 Pro key 校验桩。用于复现 **CVE-2026-160231**（公共 profile /
共享 access link 会话被当作 owner 会话 → GraphQL 读取集成凭据、通知目的地与 access link，
并签发直接 owner 会话的 API token）。

- 漏洞结论与证据见 `REPORT-CVE-2026-160231.md`
- 交付契约见 `MANIFEST.json`（镜像 digest、tar 校验和、nonce、PCAP 校验和、瘦身审计）
- PoC：`poc/cve-2026-160231.py`；抓包证据：`evidence/CVE-2026-160231.pcap`
- 扩展检索候选文档：`docs/CVE-2026-160231-nvd-candidates.md`

## 1. 导入镜像（tar 在交付目录之外）

镜像 tar 不放在本目录，由交付方放在外部 tar 目录（本机约定：`/home/wsl/chat/docker_tar/`，
文件名含 `10.7.0_night020`）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` /
`image.tar_bytes` 为准：

```bash
cd /path/to/tar-dir
sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
stat -c '%s' *.tar       # 与 MANIFEST.json 的 image.tar_bytes 比对
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':10.7.0-night020$' | head -1)
echo "$IMG"
```

## 2. 启动

```bash
# 推荐：端口只绑宿主机回环
docker run -d --name ryot-repro -p 127.0.0.1:38020:8000 "$IMG"

# 也可以 -P 随机映射（每次重建端口都变，用 docker port ryot-repro 现查）
docker run -d --name ryot-repro -P "$IMG" && docker port ryot-repro

# 等就绪：首次启动约 15–40 秒（PostgreSQL initdb + sea-orm 迁移 + 前后端启动）
for i in $(seq 1 45); do
  [ "$(curl -s -m 3 --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:38020/health)" = 200 ] && break
  sleep 2
done
curl -s --noproxy '*' http://127.0.0.1:38020/health
```

注意：**访问宿主机映射端口一律加 `--noproxy '*'`**，否则会被本机全局代理劫持卡住。

容器内布局：Caddy 网关 `:8000`（宿主机映射端口）→ 前端 `127.0.0.1:3000`、后端
`127.0.0.1:5000`（GraphQL：`/backend/graphql`，是前端等价入口；容器内后端直连为
`/graphql`）；PostgreSQL 15 只听 `127.0.0.1:5432`；Pro key 校验桩只听 `127.0.0.1:5099`。

一键验证：

```bash
curl -s --noproxy '*' http://127.0.0.1:38020/health | head -c 200     # 200 + 配置 JSON（敏感项已打码）
curl -s --noproxy '*' -L http://127.0.0.1:38020/ | grep -o '<title>[^<]*'  # Authentication | Ryot
curl -s --noproxy '*' -H 'Content-Type: application/json' \
  -d '{"query":"{ coreDetails { version signupAllowed isServerKeyValidated } }"}' \
  http://127.0.0.1:38020/backend/graphql
# -> {"version":"v10.7.0","signupAllowed":true,"isServerKeyValidated":true}
```

## 3. 镜像瘦身审计

- `profile`: `repro-rebuild`（允许重建瘦身）
- `before_bytes`: 685009933（上游 `ghcr.io/ignisda/ryot:v10.7.0`）
- `after_bytes`: 602580702（本镜像，`docker image inspect --format '{{.Size}}'`）
- 方法：多阶段重建到 `debian:bookworm-slim` 底座并只拷贝运行期文件；剔除仅构建期使用的
  `node_modules` 包（@babel 插件/预设、esbuild、workbox、terser、caniuse-lite 等约 119 MB）；
  不拷 npm/yarn/corepack；删 libLLVM-14（PG 运行时 `jit=off`）、libz3、perl 解释器（改用
  `/usr/lib/postgresql/15/bin/psql`）、docs/man/locale/i18n；`apt --no-install-recommends`
  同层清理；修正上游式 `chown -R` 造成的整层复制（改用 `COPY --chown` + 显式 `ln -s`）。
  为单容器自包含，额外内嵌了 PostgreSQL 15（+44 MB）和 Pro 校验桩（<1 KB），仍显著小于上游镜像。
- 已知取舍：移除 `node_modules` 中仅构建期包后，前端 SSR 页面（`/auth` 等）正常渲染；
  若使用未测试到的、需要构建期包在运行期动态加载的前端页面，可能出现 500（本环境未观察到）。

## 4. 默认凭据与预置数据

| 项 | 值 | 说明 |
|---|---|---|
| 应用账号 | 无预置账号 | `users.allow_registration=true`（默认），可自行 `registerUser` 注册 |
| 管理员访问令牌 | `lab-admin-access-token-night020`（env `SERVER_ADMIN_ACCESS_TOKEN`） | 仅用于管理类操作，PoC 不需要 |
| Pro key（校验桩） | `lab-pro-key-night020`（env `SERVER_PRO_KEY`） | 校验 URL 指向容器内 `http://127.0.0.1:5099/verify`，桩返回 `{"valid":true}` |
| PostgreSQL | 用户 `postgres`，库 `ryot`，trust 认证（仅 127.0.0.1） | `DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/ryot` |

镜像默认环境变量（可用 `docker run -e` 覆盖）：

| 变量 | 默认值 | 用途 |
|---|---|---|
| `DATABASE_URL` | 见上 | 元数据库 |
| `SERVER_ADMIN_ACCESS_TOKEN` | `lab-admin-access-token-night020` | 管理令牌 |
| `SERVER_PRO_KEY` | `lab-pro-key-night020` | Pro key（桩校验通过） |
| `SERVER_PRO_KEY_VERIFICATION_URL` | `http://127.0.0.1:5099/verify` | 校验桩地址（回环） |
| `SERVER_DISABLE_BACKGROUND_JOBS` | `true` | 离线实验室关闭后台作业（避免启动时向 GitHub 下载动作库而 panic）；不影响漏洞路径 |
| `DISABLE_TELEMETRY` | `true` | 关闭遥测 |
| `SERVER_BACKEND_HOST` | `127.0.0.1` | 后端只监听回环 |
| `API_URL` | `http://127.0.0.1:8000/backend` | 前端 SSR 访问网关的地址 |

### 为什么需要 Pro 校验桩（非直觉的坑）

共享链接 / 公共 profile 是 Ryot 的 **Pro 功能**：`createAccessLink` 会先检查
`is_server_key_validated`，免费实例调用会返回 `This feature is only available on the Pro version`。
本镜像把 `SERVER_PRO_KEY_VERIFICATION_URL` 指向容器内回环桩（返回 `{"valid":true}`），
使得 owner 能通过正常 GraphQL `createAccessLink` 创建共享链接，等价于真实的 Pro 实例。
该桩**只监听 127.0.0.1**，不改变任何鉴权逻辑。

## 5. 复现步骤（摘要）

```bash
# 起环境后，在交付目录执行（验证器自动带 nonce、抓 38020 端口、归档 evidence/ 并回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160231.py \
  --target http://127.0.0.1:38020 --cve CVE-2026-160231 \
  --capture-port 38020 --update-manifest
```

PoC 先在公开 API 上建一个 owner 账号并配置 Radarr 集成密钥、通知平台（Pushbullet token、
Telegram chat id）与两条 access link（公开 profile 可编辑 + 只读）；随后以匿名攻击者身份
`processAccessLink(username=<owner>)` 取得共享会话，读取上述私有数据、用 `generateAuthToken`
签发直接 owner 会话并用它撤销链接。详见 `REPORT-CVE-2026-160231.md`。

## 6. 已知现象

- 首 10–40 秒 `/health` 可能返回 500/502（后端迁移中，Caddy 健康模板取不到后端），属正常；
- 容器日志里 `[frontend] ... connection refused` 的 502 报错只出现在启动阶段；
- 前端 UI 访问 `/` 会 302 到 `/auth`；自动化验证请跟随重定向或用 `/auth`；
- 通知平台“测试发送”会外连真实服务，离线环境不可用（PoC 不涉及）；
- 每个 PoC 运行都会在数据库里留下随机命名的测试账号/链接（不影响后续运行）。

## 7. 安全声明

- 镜像内为**弱默认口令/测试凭据**（数据库 trust、实验室 admin token、Pro 校验桩），
  **严禁暴露到公网或不可信网络**；实验端口请只绑定 `127.0.0.1`；
- 本镜像仅用于授权环境下的漏洞复现与研究，不含真实凭据/密钥，所有“泄露”数据均为本轮随机生成；
- 不提供任何绕过授权探测的能力；对非自有实例请勿使用。

## 8. 本环境不展示什么（边界）

- 不模拟真实 Pro 校验服务（本地桩直接返回 valid）；
- 关闭了后台作业（真实实例会跑定时任务）；
- 数据库为 PostgreSQL 15（上游官方 compose 示例为 18-alpine）；
- 未在修复版 v10.7.1 上做动态对照（本镜像只含 v10.7.0）；
- 未覆盖 OIDC/2FA/Admin 用户分支与浏览器 UI 交互路径。

## 9. 漏洞状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160231 | PASS | 259 | evidence/CVE-2026-160231.pcap | poc/cve-2026-160231.py | REPORT-CVE-2026-160231.md | public-profile shared session (processAccessLink username -> userDetails.accessLinkId=acl_Z4QPbjFJ7ZY5) read owner radarrApiKey via userIntegrations (RADARR-SECRET-RV82804c156d) and notification descriptions via userNotificationPlatforms (2 platforms) and all link ids via userAccessLinks (2 links); generateAuthToken minted a direct owner session (accessLinkId=null) that revoked the public link; controls: anon/bogus token -> NO_USER_ID, read-only link cannot mint |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
