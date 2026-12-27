# rustguac 1.15.4 —— CVE-2026-160239 / CVE-2026-160240 复现环境

最小复现镜像（`role=repro`）：从上游 GitHub tag `v1.15.4` 源码多阶段重建的 **rustguac 1.15.4**
（Rust/axum 的 Apache Guacamole 替代网关），未修改任何业务代码。本镜像用于复现同批修复
（commit `c735e69ccff45baa58e5dd65a15de48da5a7591b`，v1.15.5）的两个授权缺陷：

- **CVE-2026-160239**（种子，GHSA-mf47-q9jh-vrpw）：`POST /api/me/tokens` 的 `create_my_token`
  仅在请求带 `max_role` 时校验 cap；受限（`max_role=poweruser`）个人 API 令牌省略
  `max_role`/`expires_at` 即可为所属 admin 用户签发无上限、永不过期的全权令牌。
  详见 `REPORT-CVE-2026-160239.md`。
- **CVE-2026-160240**（扩展候选，GHSA-w68p-gcpw-5hmm）：`POST /api/admin/user-tokens` 的
  `admin_create_user_token` 只检查调用者持有 `admin.users`，不检查新令牌承载的权限是否都是
  调用者持有的权限；仅持 `admin.users` 的受限调用者可给管理员账号签发无上限全权令牌。
  详见 `REPORT-CVE-2026-160240.md`；扩展候选文档 `docs/CVE-2026-160239-nvd-candidates.md`。

## 镜像与 tar

- 镜像：`rustguac:1.15.4-day027`（digest
  `sha256:dde00af4214f4eef0c5f40b5f2c13aba3761b13fe317bffbd05058675369d37a`，150005089 字节）
- 外部 tar：交付在交付目录之外的 `/home/wsl/chat/docker_tar/`（文件名以 `*.tar` 自发现；
  `sha256` / 字节数以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）
- 校验与导入：

```bash
# 在外部 tar 目录自发现并比对 MANIFEST 的 tar_sha256 / tar_bytes
sha256sum /home/wsl/chat/docker_tar/*rustguac*day027*.tar
docker load -i /home/wsl/chat/docker_tar/*rustguac*day027*.tar
docker images | grep rustguac          # 应见 rustguac:1.15.4-day027
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：1654710169（单阶段基线 `Dockerfile.before`：`rust:1-bookworm` 完整工具链
  （1.58GB 基础）+ 应用文件作为运行时）
- after_bytes：150005089（多阶段 final：`debian:bookworm-slim` 运行时 + 仅 rustguac 二进制、
  `static/`、构建期预置 SQLite 数据库与 config.toml）
- methods：`multi-stage-build`、`slim-runtime-base`、`rust-toolchain-stage-discarded`、
  `minimal-runtime-no-guacd-chromium`、`copy-chown-no-extra-layer`、`seeded-sqlite-db-at-build`
- 瘦身基于同一构建上下文与业务代码；最终镜像上重新运行两个 CVE 的 `repro-verify.sh`，
  `slimming.verified_digest` = 镜像 digest（与 `cves[].verified_on` 一致）

## 启动

```bash
# 固定/随机宿主端口（只绑 127.0.0.1）：
docker run -d --name rustguac-day027 -p 127.0.0.1::8089 rustguac:1.15.4-day027
docker port rustguac-day027 8089/tcp    # 形如 127.0.0.1:<宿主端口>

# 或者 -P 随机端口（每次重建都会变，必须 docker port 现查）：
docker run -itdP --name rustguac-day027 rustguac:1.15.4-day027
docker port rustguac-day027 8089/tcp
```

- 容器内 8089 = rustguac 纯 HTTP（配置无 `[tls]`）；`/opt/rustguac/config.toml` 已固定
  `listen_addr=0.0.0.0:8089`、`db_path=/opt/rustguac/data/rustguac.db`（无环境变量依赖）
- 运行用户 `rustguac`（非 root）；无需任何特权：不使用 `--privileged` / `--cap-add` / `--device` /
  `--network host`；监听容器内 8089，由端口映射暴露
- **`-P` 会把端口发布到宿主所有接口**：本镜像仅为漏洞复现用途，预置夹具凭据为固定实验值，
  严禁暴露到公网或不可信网络；本地复现请用 `-p 127.0.0.1:<端口>:8089`

## 默认凭据与预置夹具

镜像构建期在 SQLite `/opt/rustguac/data/rustguac.db` 预置了固定实验夹具（非漏洞步骤）：

| 对象 | 说明 |
|---|---|
| 用户 `admin@rustguac.lab` | role `admin`（被签发全权令牌的 owner） |
| 个人 API 令牌 `capped-poweruser` | 属于上述用户的受限令牌：`max_role=poweruser`、`expires_at=2030-01-01T00:00:00Z`（保留 `tokens.self`，种子 PoC 使用） |
| 个人 API 令牌 `capped-viewer` | `max_role=viewer`、`expires_at=2030-01-01T00:00:00Z`（对照组：无 `tokens.self`） |
| 自定义角色 `useradmin` | 仅 `admin.users` 权限 |
| admin API key `lab-useradmin` | 绑定角色 `useradmin`（CVE-2026-160240 的受限调用者） |
| admin API key `day027-admin` | 构建期 `--if-none` 创建的完整管理员 key（明文未保留，本环境不使用） |

这些令牌/key 的明文是固定实验夹具（各自内嵌在对应 PoC 中），不是真实秘密；PoC 不打印完整明文。
容器可写层可随意实验，重建容器即回到仅含上述夹具的干净数据库。

## 一键验证

```bash
cd /home/wsl/chat/rustguac_1.15.4
KIT=/home/wsl/yixuan_skills/vul/kit
docker rm -f rustguac-day027 2>/dev/null
docker run -d --name rustguac-day027 -p 127.0.0.1::8089 rustguac:1.15.4-day027
P=$(docker port rustguac-day027 8089/tcp | head -1 | sed 's/.*://')

# 0) 服务身份与健康
curl -s --noproxy '*' http://127.0.0.1:$P/api/health        # {"status":"ok"}
curl -s --noproxy '*' http://127.0.0.1:$P/ | grep -o '<title>[^<]*</title>'   # <title>rustguac</title>
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:$P/api/users  # 401

# 1) 种子 CVE-2026-160239
python3 poc/cve-2026-160239.py --target http://127.0.0.1:$P
# 末行应见：REPRO_VERDICT: PASS ...

# 2) 扩展候选 CVE-2026-160240
python3 poc/cve-2026-160240.py --target http://127.0.0.1:$P
# 末行应见：REPRO_VERDICT: PASS ...
```

严格验证（抓包 + nonce 绑定 + 回写 MANIFEST；本机 dumpcap 启动后立即请求可能抓到 0 帧，
`capture-pcap.sh start` 后先等约 1.5 秒再跑 PoC）：

```bash
# CVE-2026-160239（已归档 evidence/CVE-2026-160239.pcap，nonce=RV-10d1d37177d2ab1b84873e0c）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160239.py \
    --target http://127.0.0.1:$P --cve CVE-2026-160239 \
    --nonce RV-10d1d37177d2ab1b84873e0c --pcap evidence/CVE-2026-160239.pcap \
    --update-manifest --report REPORT-CVE-2026-160239.md
# 末行应见：REPRO_VERIFY: PASS

# CVE-2026-160240（已归档 evidence/CVE-2026-160240.pcap，nonce=RV-ad48efb10df0bf24ede8c7ee）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160240.py \
    --target http://127.0.0.1:$P --cve CVE-2026-160240 \
    --nonce RV-ad48efb10df0bf24ede8c7ee --pcap evidence/CVE-2026-160240.pcap \
    --update-manifest --report REPORT-CVE-2026-160240.md
# 末行应见：REPRO_VERIFY: PASS
```

PoC 判定点（全部通过才 PASS）：

- CVE-2026-160239：对照——匿名 `GET /api/users` 401；`max_role=poweruser` 受限令牌 `/api/me`
  `role=poweruser`、`GET /api/users` 403；`max_role=viewer` 受限令牌 `POST /api/me/tokens` 403。
  触发——受限令牌 `POST /api/me/tokens`（仅 `name`）→ 200 且新令牌 `max_role=null`、
  `expires_at=null`；新令牌 `/api/me` `role=admin`、`GET /api/users` 200（列出 admin 用户）、
  `GET /api/admin/user-tokens` 200。
- CVE-2026-160240：对照——匿名 `/api/admin/admin-audit` 401；受限 key（仅 `admin.users`）在
  `/api/admin/admin-audit`、`/api/system/status`、`POST /api/users`(role=admin) 均 403。触发——
  受限 key `POST /api/admin/user-tokens`（目标 `admin@rustguac.lab`，省略 `max_role`/`expires_at`）
  → 200 无上限令牌；新令牌 `/api/me` `role=admin`、审计/系统状态 200、`POST /api/users` 创建
  admin 角色用户 201，审计日志记为 `actor=admin@rustguac.lab`、`action=user.create`。

## 已知现象

- 本机 `capture-pcap.sh start` 后立刻发请求容易抓到 0 帧（dumpcap 启动竞态，`Packets captured: 0`）；
  本次两个 PCAP 均在 `start` 后等约 1.5 秒再跑 PoC、`stop` 前等 1 秒后归档成功（94 / 126 帧）
- 本镜像未包含 guacd / Chromium / Xvnc：启动日志会出现 `guacenc not found, so MP4 downloads of
  recordings are off`，这是省去会话组件后的正常现象，不影响 HTTP API 与两个漏洞路径
- 未配置 Vault 与 OIDC：`/api/auth/status` 返回 `oidc_enabled=false`、`vault_configured=false`；
  Connections/会话类页面不可用，属于预期
- SQLite 位于容器可写层 `/opt/rustguac/data/rustguac.db`（构建期已预置夹具）；实验产生的额外
  令牌/用户只在容器内，重建容器即重置
- 运行两个 PoC 后再次用同一 nonce 重跑时，令牌名冲突会由 PoC 自动追加 `-2` 处理，不影响判定

## 本环境不展示什么（边界）

- 只证明 **rustguac 1.15.4** 存在两个授权缺陷；未搭建 1.15.5 修复版容器做差分回归
- 未走 OIDC 真实登录流程：用户、受限个人令牌与受限 admin API key 由构建期 SQLite 夹具等价替代
- 未覆盖 guacd 会话（SSH/RDP/VNC/SPICE/web/VDI）、TLS、Vault、VDI 等无关功能
- 两个漏洞都要求攻击者已持有某种受限凭据（受限个人令牌 / 仅 `admin.users` 的调用者），不是未授权
  远程利用
- 扩展检索（NVD/CVE.org，关键词 `rustguac`，通道 `api+cveorg`）命中 2 条、候选 1 条、已选并复现
  1 条（CVE-2026-160240）；无其他 rustguac 同产品候选

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160239 | PASS | 94 | evidence/CVE-2026-160239.pcap | poc/cve-2026-160239.py | REPORT-CVE-2026-160239.md | rustguac 1.15.4 CVE-2026-160239: capped poweruser token POST /api/me/tokens (no max_role/expires_at) -> 200 rgu_ token with max_role=null, expires_at=null; new token /api/me role=admin, GET /api/users 200 (lists admin@rustguac.lab), GET /api/admin/user-tokens 200; controls: unauth /api/users 401, capped /api/users 403, capped /api/me role=poweruser, viewer-capped POST /api/me/tokens 403; nonce=RV-10d1d37177d2ab1b84873e0c |
| CVE-2026-160240 | PASS | 126 | evidence/CVE-2026-160240.pcap | poc/cve-2026-160240.py | REPORT-CVE-2026-160240.md | rustguac 1.15.4 CVE-2026-160240: admin API key with only admin.users called POST /api/admin/user-tokens for admin@rustguac.lab -> 200 uncapped rgu_ token (max_role=null, expires_at=null); new token /api/me role=admin, GET /api/admin/admin-audit and /api/system/status 200, POST /api/users role=admin 201 with audit actor=admin@rustguac.lab; controls: unauth 401, restricted key /api/me perms=[admin.users], admin-audit 403, system/status 403, POST /api/users role=admin 403; nonce=RV-ad48efb10df0bf24ede8c7ee |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
