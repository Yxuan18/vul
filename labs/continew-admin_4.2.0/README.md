# ContiNew Admin 4.2.0 复现环境（CVE-2026-162568）

本目录是 CVE-2026-162568（ContiNew Admin ≤ 4.2.0 用户接口缺失数据范围校验，跨部门越权读改/禁用用户）的
漏洞复现交付。环境为一次性 Docker 组合：ContiNew Admin 4.2.0 后端（fat jar，prod profile）+ MySQL 8.0 + Redis 7。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest、外部 tar 的 sha256/字节数、CVE 条目、瘦身审计）
- `poc/cve-2026-162568.py` —— 单文件 PoC（仅标准库，可直接 `python3` 运行）
- `REPORT-CVE-2026-162568.md` —— 复现报告（结论、环境、步骤、对照与边界）
- `evidence/CVE-2026-162568.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 抓包证据与索引
- `docs/` —— 扩展检索候选文档（如有）

## 镜像与外部 tar 的获取、导入与校验

镜像 tar **不在本交付目录内**，由交付方放在外部 tar 目录（默认兄弟目录 `<项目>_artifacts/`，或交付时指定的目录）。
校验和以 `MANIFEST.json` 的 `image.tar_sha256`（64 位 hex）与 `image.tar_bytes` 为准（不依赖 `.tar.sha256` 伴生文件）。

```bash
# 在外部 tar 目录中按 MANIFEST 的 sha256/bytes 找到并校验 tar（自行定位 *.tar，不写固定文件名）
ls -l *.tar
sha256sum *.tar
# 与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 比对后导入：
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep ':4.2.0$'
```

导入后用 `docker image inspect <镜像> --format '{{.Id}}'` 得到的镜像 ID 应等于 `MANIFEST.json` 的 `image.digest`
（`sha256:0d9f232d4f0a60a887dc03a0a1c71e1e03985f80437d41935f6003d0c1dc282b`）。

镜像瘦身审计摘要（详见 `MANIFEST.json` 的 `image.slimming`）：

- profile：`repro-rebuild`
- before_bytes：`697219623`（用完整 JDK/Maven 镜像作运行时的未瘦身基线）
- after_bytes：`375540591`（改用 `eclipse-temurin:17-jre-alpine` 仅 JRE 运行时）
- methods：`multi-stage-base-swap`、`maven-jdk-baseline-to-jre-alpine-runtime`、`no-build-tools-in-image`

## 启动环境

镜像只包含 ContiNew Admin 后端（端口 18000，prod profile），需要 MySQL 8.0 与 Redis 7。完整命令（含各环境变量占位）见
`REPORT-CVE-2026-162568.md` §3；最小步骤：

```bash
docker network create repro-net
# MySQL 8.0：库名 continew_admin，lower_case_table_names=1，utf8mb4
docker run -d --name repro-mysql --network repro-net -e MYSQL_ROOT_PASSWORD=<db-password> \
  -e MYSQL_DATABASE=continew_admin mysql:8.0 \
  --character-set-server=utf8mb4 --collation-server=utf8mb4_general_ci --lower_case_table_names=1 \
  --default-authentication-plugin=mysql_native_password
# Redis 7：带密码
docker run -d --name repro-redis --network repro-net redis:7-alpine redis-server --requirepass <redis-password>
# 应用镜像（tag 形如 continew-admin:4.2.0；宿主机端口 -P 每次重新分配，用 docker port 现查）
docker run -d --name repro-app --network repro-net -P \
  -e PROFILES_ACTIVE=prod -e TZ=Asia/Shanghai \
  -e DB_HOST=repro-mysql -e DB_PORT=3306 -e DB_USER=root -e DB_PWD=<db-password> -e DB_NAME=continew_admin \
  -e REDIS_HOST=repro-redis -e REDIS_PORT=6379 -e REDIS_PWD=<redis-password> -e REDIS_DB=0 \
  -e ACCESS_TOKEN_JWT_SECRET='<32+ chars>' -e REFRESH_TOKEN_SECRET='<32+ chars different>' \
  -e FIELD_ENCRYPT_PASSWORD='<16-char AES key>' -e FIELD_ENCRYPT_PUBLIC_KEY='<RSA public key>' \
  -e FIELD_ENCRYPT_PRIVATE_KEY='<RSA private key>' \
  -e JUSTAUTH_ENABLED=true -e SNAILJOB_ENABLED=false \
  -e SCHEDULE_PASSWORD=dummy -e SCHEDULE_TOKEN=dummy -e SCHEDULE_HOST=127.0.0.1 \
  <continew-admin:4.2.0 镜像>
docker port repro-app 18000   # 取宿主端口（-P 每次重新分配）
```

> 注意：`-P` 会把端口发布到宿主所有接口（上游 docker-compose 默认 18000:18000 同样如此）。**默认口令弱，严禁暴露公网或不可信网络**；
> 验证时建议改为 `-p 127.0.0.1:<port>:18000`。本复现验证时使用 `127.0.0.1:28046->18000`。

首次启动由 Liquibase 自动建表并写入种子数据（约 14 个用户、5 个角色、20+ 部门与菜单权限），等待日志出现
`Started ContiNewAdminApplication`。

## 默认凭据（种子数据）

- 超级管理员：`admin / admin123`
- 普通用户（角色 `tester`，数据范围=测试部）：`test / test123`
- 其他种子用户（如 `Charles`、`Kils`）与 `test` 使用同一口令 `test123`
- 数据库：库名 `continew_admin`，账号/口令由启动时的 `MYSQL_ROOT_PASSWORD` / `DB_PWD` 环境变量决定（本次复现的取值见报告 §3）
- Redis：口令由 `REDIS_PWD` 决定

## 一键验证方式

复现前先按报告 §2 关闭登录图形验证码（应用自带配置项，仅便于脚本化登录）：

```bash
# 关闭登录验证码
docker exec repro-mysql mysql -uroot -p<db-password> -e \
  "UPDATE continew_admin.sys_option SET value='0' WHERE code='LOGIN_CAPTCHA_ENABLED';"
docker exec repro-redis redis-cli -a <redis-password> --no-auth-warning DEL OPTION:LOGIN_CAPTCHA_ENABLED
```

然后运行 PoC（PoC 内嵌本次复现实例的登录 RSA 公钥模数，见报告 §3；换环境需对应调整）：

```bash
python3 poc/cve-2026-162568.py --target http://127.0.0.1:<宿主端口>
# 末行应输出: REPRO_VERDICT: PASS ...
```

期望观察（对照 → 触发）：

- `GET /system/user?page=1&size=100`（以 `test` 登录）只返回测试部用户（`total=1`，仅 `test`）——数据范围在列表接口生效；
- `GET /system/user/547889293968801823` 返回研发一组用户 `Charles` 的详情——越权读取；
- `PUT /system/user/547889293968801823` 改部门/角色、`PUT /system/user/547889293968801827` 禁用 `Kils`——越权写；
- `admin` 回读可见变更已生效（`updateUserString="测试员"`）。

或直接一键（等价于报告 §4，自动抓包 + nonce 校验 + 更新 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-162568.py --target http://127.0.0.1:<宿主端口> \
  --cve CVE-2026-162568 --capture-port <宿主端口> --project . --update-manifest
```

## 已知现象（不是镜像坏了）

- **`JUSTAUTH_ENABLED=true` 是启动必需**：v4.2.0 在 `JUSTAUTH_ENABLED=false` 时 `SocialLoginHandler` 依赖的
  `AuthRequestFactory` bean 不存在，应用会 `APPLICATION FAILED TO START`。因此启动时传 `JUSTAUTH_ENABLED=true`
  （不配置任何第三方 client-id/secret，第三方登录实际不可用）。
- **`SCHEDULE_PASSWORD` / `SCHEDULE_TOKEN` 必须给占位值**：生产 profile 的占位符解析需要它们；`SNAILJOB_ENABLED=false`
  时不连接调度服务，调度相关接口返回「未启用」提示。
- **登录默认需要图形验证码**：种子数据 `sys_option.LOGIN_CAPTCHA_ENABLED` 默认 `1`；脚本化复现需先按上文改为 `0` 并清理
  Redis 缓存键 `OPTION:LOGIN_CAPTCHA_ENABLED`（否则旧缓存生效）。
- **登录密码必须 RSA 加密**：登录请求的 `password` 是 `continew-starter.encrypt.field.public-key`（即
  `FIELD_ENCRYPT_PUBLIC_KEY`）加密后的 Base64；明文会报「密码解密失败」。
- 首次启动较慢（Liquibase 建表 + 种子数据）。

## 本环境不展示什么（边界）

- 只验证了受影响版本 v4.2.0（上游最新 release tag）；没有验证修复后的行为（修复提交在后续分支）。
- 只验证了账号密码（ACCOUNT）登录后 `system:user:get` / `system:user:update` 权限路径；未测多租户头（`X-Tenant-Id`）、
  非 ACCOUNT 登录、前端页面与其他接口。
- 未部署调度服务（snail-job）与前端；登录验证码在复现时被关闭。
- 复现过程会修改种子用户 `Charles`（部门/角色）与 `Kils`（禁用）的状态；PoC 重跑时会先复位再触发。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162568 | PASS | 186 | evidence/CVE-2026-162568.pcap | poc/cve-2026-162568.py | REPORT-CVE-2026-162568.md | attacker test (data scope 测试部) GET /system/user page total=1 (only 测试部); GET /system/user/547889293968801823 leaked Charles(研发一组) dept/roles/description; PUT changed Charles dept->UI部&role->普通用户 and disabled Kils(status=2); admin read-back confirms deptId/role/status changed and updateUserString=测试员; controls: unauth 401, non-existent id returns no data, scoped list excludes targets |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
