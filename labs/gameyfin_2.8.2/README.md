# Gameyfin 2.8.2 漏洞复现交付（CVE-2026-163629）

可复现环境与证据包：Gameyfin 2.8.2（受影响版本，2.8.3 修复）SSO 账号关联认证缺陷（CWE-287）。
环境镜像内置本地 mock OIDC IdP 测试夹具，无需外网、无需真实身份系统。

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 digest、外部 tar 校验和、CVE 条目与证据绑定）。
- `REPORT-CVE-2026-163629.md` —— 复现报告（结论、前置条件、步骤、证据、对照、边界）。
- `poc/cve-2026-163629.py` —— 单文件 PoC（仅标准库；`--target http://host:port`；末行 `REPRO_VERDICT:`）。
- `evidence/CVE-2026-163629.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 真实抓包证据。
- 外部 tar：不在本目录内，放在外部 tar 目录（默认 sibling `<项目目录>_artifacts`，本次交付位于
  `docker_tar/` 目录），文件名为 `gameyfin_2.8.2_w027.tar`；校验和以 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes` 为准（不要依赖 `.tar.sha256` 伴生文件）。

## 导入与启动

```bash
# 1) 导入外部 tar（自发现，避免硬编码文件名）
docker load -i /path/to/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':2.8.2$' | head -1)
docker image inspect "$IMG" --format '{{.Id}}'    # 与 MANIFEST image.digest 一致

# 2) 启动（发布应用 8080 与 mock IdP 8089；不发布 8089 也能复现，见“已知现象”）
docker run -d --name gameyfin-repro -p 127.0.0.1:8080:8080 -p 127.0.0.1:8089:8089 "$IMG"

# 3) 就绪检查（约 15–40 秒；302 表示就绪）
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/loginredirect
```

- 用 `-P` 时每次都是随机宿主端口，必须 `docker port gameyfin-repro` 现查映射。
- 每次重新 `docker run` 会恢复到初始夹具状态；PoC 运行一次后容器状态被改变，重跑请重建容器。

## 夹具与凭据（仅用于本复现环境，均为测试口令）

| 项 | 值 |
|---|---|
| 本地 superadmin | `gf-superadmin` / `SuperAdmin#Fixture1`（`superadmin@example.test`） |
| 低权限本地账号（攻击者） | `user1` / `UserOne#Fixture1`（`attacker@example.test`，`ROLE_USER`） |
| mock OIDC IdP | `http://127.0.0.1:8089`（镜像内 `/opt/mockidp`，端口 8089） |
| IdP 测试身份（管理员） | `preferred_username=admin`、`sub=sso-admin-001`、`email=admin@example.test`、`roles=["GAMEYFIN_ADMIN"]` |
| OIDC client | `client_id=gameyfin`，`client_secret=gameyfin-secret`（`sso.oidc.*` 已写入镜像数据库） |
| APP_KEY | 镜像内 `ENV APP_KEY`（fixture 密钥，与烘焙的加密配置匹配，勿用于生产） |
| 数据库 | 镜像内 H2 文件 `/opt/gameyfin/db/gameyfin_db.mv.db`（默认引擎） |

## 一键验证

```bash
# 起容器后（见上），跑 PoC（会修改目标状态：改名 + 绑定 SSO）
REPRO_NONCE=dev-nonce python3 poc/cve-2026-163629.py --target http://127.0.0.1:8080

# 或用 kit 验证器：自动抓包 + nonce 绑定 + 回写 MANIFEST（需重建容器后再跑）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-163629.py \
    --project . --target http://127.0.0.1:8080 --cve CVE-2026-163629 \
    --capture-port 8080 --update-manifest
```

PoC 成功时末行 `REPRO_VERDICT: PASS <证据>` 且退出码 0；共 18 项断言（含 4 项提权前对照）。

## 环境说明

- 基座 `eclipse-temurin:25-jre`（Java 25.0.5.1），应用文件取自上游官方镜像
  `ghcr.io/gameyfin/gameyfin:2.8.2`（只保留 `application.jar` 与 `lib/`，`app.aot` 已剔除）。
- 镜像瘦身审计（见 `MANIFEST.json` 的 `image.slimming`）：`profile=repro-rebuild`，
  `before_bytes=722433321`（上游镜像）→ `after_bytes=486813940`（本镜像，约 -235 MB / -32.6%），
  methods：多阶段从上游重建、剔除 225 MB JVM AOT 缓存、换 slim 基座 eclipse-temurin:25-jre、只拷运行时文件。
- 预置的数据库状态：setup 已完成（存在 superadmin），低权限用户 `user1` 已通过邀请创建，
  `sso.oidc.enabled=true` 且 `sso.oidc.match-existing-users-by` 保持默认 `username`（漏洞所需）。
- 应用 actuator 端口 8081 未发布（不需要）。

## 已知现象

- **首次启动需要 15–40 秒**（Liquibase 迁移 + Vaadin/Hilla 初始化）；期间 `/loginredirect` 可能连接失败或 502。
- 登录后若以管理员身份访问会跳到 `/setup/plugins`（插件开户向导待完成）——这是上游正常行为，不影响复现。
- 应用启动日志会尝试访问官方插件市场 URL（无外网时失败并告警，不影响功能）。
- **未发布 8089（mock IdP）时**：PoC 在 `GET /oauth2/authorization/oidc` 得到 IdP 授权地址后无法从测试主机直连
  IdP，会自动改用 mock IdP 的确定性授权码 `c1.<base64url(nonce)>` 直接回调 Gameyfin；服务端仍走完整
  `/token` 交换、id_token（RS256）验签与 `/userinfo` 拉取。实测两种路径都 PASS（报告 §4 步骤 6）。
- 一次 PoC 运行后 `user1` 已改名为 `admin` 且密码被上游 SSO 同步逻辑重新哈希，重跑 PoC 会登录失败——
  这是夹具状态被消耗，重建容器即可。

## 安全声明

- 镜像内的全部口令、`APP_KEY`、OIDC client_secret 都是**测试夹具**，不是安全配置；
  严禁把该环境暴露到公网或不可信网络（应用默认无 TLS、无速率限制）。
- 容器只监听宿主机回环（示例命令用 `-p 127.0.0.1:...`）；若需要跨机访问请自行评估隔离。
- 复现仅用于授权测试与漏洞验证；不要在未授权系统上执行 PoC。

## 这个环境不展示什么（边界）

- IdP 是本地 mock（单身份、无 TLS、不校验 PKCE `code_verifier`），不是 Keycloak/Authentik 等真实 IdP；
  漏洞点在 Gameyfin 的账号关联与角色覆盖逻辑，与 IdP 实现无关。
- 只含 2.8.2（受影响）；没有 2.8.3 修复版本镜像，因此不提供补丁前后 A/B 对照（修复依据见报告 §5.3）。
- 未覆盖 `match-existing-users-by=email` 变体、多实例/多会话边界。
- 镜像为最小复现环境（repro），不模拟媒体库、插件市场、下载等其它功能。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163629 | PASS | 238 | evidence/CVE-2026-163629.pcap | poc/cve-2026-163629.py | REPORT-CVE-2026-163629.md | Gameyfin 2.8.2 SSO 账号关联提权：低权限 user1 (id=2) 本地登录后经 UserEndpoint.updateUser 改名 admin，管理员 OIDC 首登(SsoAuthenticationSuccessHandler 按 username 匹配)把 admin 身份/ROLE_ADMIN 绑定到 id=2；攻击者原会话 ConfigEndpoint.getAll 403->200、UserEndpoint.getAllUsers 200 泄露 superadmin@example.test 等全部用户，原个人 API 令牌 /v1/me permissions 8->17 项且含 games:write/tasks:read，/v1/users 从无 email 变为返回邮箱与角色 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
