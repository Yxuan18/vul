# kener 4.3.1 —— CVE-2026-160206 复现环境

最小复现镜像（`role=repro`）：从上游 GitHub tag `v4.3.1` 源码重建的 **Kener 4.3.1**（状态页应用，
SvelteKit + Node.js 24 + SQLite），未修改任何业务代码。漏洞在 dashboard API `POST /manage/api`
的 `action=manualUpdate`：只要调用者持有 `users.write`（内置 `editor` 角色天然持有），就能改**任意
用户**（含 owner）的密码或角色，从而接管 owner 账号、或把 editor 自己提权为 `admin`。详见
`REPORT-CVE-2026-160206.md`；扩展检索候选文档：`docs/CVE-2026-160206-nvd-candidates.md`
（`selected=0`，本轮无扩展复现项）。

## 镜像与 tar

- 镜像：`kener:4.3.1-night011`（digest `sha256:275ad2cd104e1c6993df7dd7d820de67b297b0b1b5467d4756a37eb071e253ed`，
  545026776 字节）；容器内已内嵌回环（127.0.0.1:6379）`redis-server` 替代上游 compose 的独立 redis，
  SQLite 数据库位于容器内 `/app/database/kener.sqlite.db`
- 外部 tar：交付在交付目录之外的 `/home/wsl/chat/docker_tar/`（文件名以 `*.tar` 自发现；
  `sha256` / 字节数以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）
- 校验与导入：

```bash
# 在外部 tar 目录自发现并比对 MANIFEST 的 tar_sha256 / tar_bytes
sha256sum /home/wsl/chat/docker_tar/*kener*night011*.tar
docker load -i /home/wsl/chat/docker_tar/*kener*night011*.tar
docker images | grep kener          # 应见 kener:4.3.1-night011（digest 同上）
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：1044692897（单镜像 `builder` 目标：node:24-bookworm-slim + apt 编译工具链 +
  完整源码树 + 含 devDependencies 的 node_modules + 构建产物）
- after_bytes：545026776（多阶段 final：node:24-bookworm-slim 运行时 + `npm prune --omit=dev`
  的生产依赖 + 仅运行期必需文件（`build/`、`migrations/`、`seeds/`、运行时 TS 数据文件、locales、
  package.json）+ 从官方 redis 镜像拷入 redis-server 与 libssl/libcrypto）
- methods：`multi-stage-build`、`slim-runtime-base`、`prune-dev-dependencies`、
  `minimal-runtime-assets`、`embedded-redis-binary`、`copy-chown-no-extra-layer`
- 瘦身基于同一构建上下文，最终镜像上重新运行 `repro-verify.sh`，`slimming.verified_digest` = 镜像 digest

## 启动

```bash
# 固定宿主端口（只绑 127.0.0.1）：
docker run -d --name kener-night011 -p 127.0.0.1:56087:3000 \
  -e KENER_SECRET_KEY=kener-repro-2026-160206-secret \
  -e ORIGIN=http://127.0.0.1:56087 -e PORT=3000 \
  kener:4.3.1-night011
docker port kener-night011

# 或者随机端口（-P 每次重新分配宿主端口，必须现查）：
docker run -itdP --name kener-night011 kener:4.3.1-night011
docker port kener-night011 3000/tcp
```

- 容器内 3000 = Kener HTTP；`PORT`、`KENER_SECRET_KEY`、`ORIGIN`、`DATABASE_URL`（默认
  `sqlite://./database/kener.sqlite.db`）可用环境变量覆盖；`REDIS_URL` 默认指向内嵌回环 redis
  （设 `KENER_SKIP_EMBEDDED_REDIS=1` 可禁用，改为外部 redis）
- 首次启动时应用自动执行 migrations + seeds（约数秒）；就绪后
  `GET /healthcheck` 返回 `{"status":"ok","db":true,"redis":true}`
- 运行用户 `node`（非 root）；无需任何特权：不使用 `--privileged` / `--cap-add` / `--device` /
  `--network host`
- **`-P` 会把端口发布到宿主所有接口**：本镜像仅为漏洞复现用途，默认口令弱，严禁暴露到公网或不可信
  网络；本地复现请用 `-p 127.0.0.1:<端口>:3000`

## 默认凭据与预置账号

镜像本身不含账号（首次启动 user 表为空）。PoC 会自动、幂等地经应用 HTTP API 预置以下账号：
首次 signup 创建 owner，owner 通过 `createNewUser` 创建 editor/member，再用实例密钥
（默认 `KENER_SECRET_KEY=kener-repro-2026-160206-secret`，与启动命令一致）按应用 HS256 规则
构造邀请 token 完成 `accept-invitation` 设置密码：

| 账号 | 密码 | 角色 | 说明 |
|---|---|---|---|
| `owner@kener.local` | `OwnerPass123` | `admin`（`is_owner=YES`） | 被接管目标（首用户） |
| `editor@kener.local` | `EditorPass123` | `editor` | 攻击者：持有 `users.write`、缺 `api_keys.delete` |
| `member@kener.local` | `MemberPass123` | `member` | 对照组：只读权限 |

- 若自行用 `KENER_SECRET_KEY` 以外的密钥启动容器，运行 PoC 时把同一密钥通过
  `--secret` 或环境变量 `KENER_SECRET_KEY` 传入（仅预置邀请 token 时使用）
- PoC 结束时会把 owner 密码与 editor 角色恢复为基线，可重复运行

## 一键验证

```bash
cd /home/wsl/chat/kener_4.3.1
KIT=/home/wsl/yixuan_skills/vul/kit
P=$(docker port kener-night011 3000/tcp | head -1 | sed 's/.*://')

# 1) 服务身份与健康
curl -s --noproxy '*' http://127.0.0.1:$P/healthcheck     # {"status":"ok","db":true,"redis":true}

# 2) 直接跑 PoC（幂等预置账号 → 对照组 → 触发 → 接管验证 → 恢复基线）
KENER_SECRET_KEY=kener-repro-2026-160206-secret \
  python3 poc/cve-2026-160206.py --target http://127.0.0.1:$P
# 末行应见：REPRO_VERDICT: PASS ...

# 3) 严格验证（抓包 + nonce 绑定 + 回写 MANIFEST；--force 覆盖旧 pcap）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160206.py \
    --target http://127.0.0.1:$P --cve CVE-2026-160206 \
    --capture-port $P --update-manifest --report REPORT-CVE-2026-160206.md
```

PoC 判定点（全部通过才 PASS）：
- 对照：无会话 `manualUpdate` → 401；`member` 角色 → 403；editor 删 API key（admin-only）→ 403；
  editor 删 owner 的 admin 角色 → 500 `Owner must retain the admin role`
- 触发 1：editor `manualUpdate` 改 owner 密码 → 200；用新密码登录 owner → 302 + `kener-user`
  会话（JWT `is_owner=YES`、`role_ids=["admin"]`）；owner 会话 `getAllSiteData` → 200；
  owner 会话 `is_active=0` → 500 `Owner account cannot be deactivated`；原 owner 密码 → 401
- 触发 2：editor `manualUpdate` 自升 `["admin"]` → 200；admin-only `deleteApiKey` 由 403 变 200

## 已知现象

- 本机 `capture-pcap.sh start` 后立刻发请求可能抓到 0 帧（dumpcap 启动竞态）；PoC 首个动作是
  `/healthcheck` 轮询，正常能覆盖到后续请求；手工抓包建议 start 后等 1 秒。本次已抓到 377 帧
- 无 SMTP 时 `createNewUser` 在插入用户记录后发邀请邮件会失败，API 返回 500；PoC 容忍该 500，
  以 `getUsers` 确认用户已创建，再用邀请 token 完成激活（邀请链路不是漏洞步骤）
- API 路由把所有 controller 异常统一包成 HTTP 500 `{"error": "..."}`（如 owner 保护错误），
  这是应用封装方式，不代表服务崩溃；判定看 body 的 error 文本
- 首次启动后 migrations/seeds 异步执行，可能需要几秒才可注册/登录；PoC 会先轮询
  `/healthcheck` 的 `db:true`
- 容器内 SQLite 在 `/app/database`（容器可写层）；重建容器即回到空库（PoC 会重新预置）

## 本环境不展示什么（边界）

- 只证明 **Kener 4.3.1** 存在该授权缺陷；未搭建 4.3.2 修复版做回归对照（修复点见
  Report §8 的 commit `1d7f361e`）
- 未覆盖 Postgres/MySQL 后端、OIDC 账号、`updateType="is_active"` 对非 owner 的越权、
  邮件/订阅等其它路径
- 内嵌回环 redis-server 是复现便利，不是上游部署方式差异；内嵌 redis 只监听 127.0.0.1
- 扩展检索（NVD/CVE.org，关键词 `kener`）本轮 `selected=0`，本项目只有种子一条 CVE
- `error` 分支统一 500、邀请邮件 500 属于本环境/上游的已知现象，不当作漏洞证据

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160206 | PASS | 377 | evidence/CVE-2026-160206.pcap | poc/cve-2026-160206.py | REPORT-CVE-2026-160206.md | Kener 4.3.1 CVE-2026-160206: editor role (users.write, non-owner) manualUpdate changed owner@kener.local password -> HTTP 200; login as owner with attacker password -> 302 kener-user session (is_owner=YES, admin) and owner-deactivation guard fired; editor self role [editor]->[admin] -> HTTP 200 and admin-only deleteApiKey went 403 -> 200 success; controls: unauth 401, member 403, owner role guard 500, old owner password 401 after takeover |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
