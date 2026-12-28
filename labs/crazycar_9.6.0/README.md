# TastSong CrazyCar 9.6.0 — CVE-2026-160167 复现（repro）

TastSong CrazyCar 的 CrazyCarServer（Spring Boot，Java 17）在 `CrazyCarServer/src/main/java/com/tastsong/crazycar/utils/Util.java:24` 硬编码 HMAC JWT 密钥（`jwtKey`）。`config/TokenFilter.java` 对 `/v2/*` 只调用 `Util.isLegalToken()`（只验签名与时间窗口，无服务端会话/撤销校验），多个控制器通过 `Util.getUidByToken(token)` 把令牌里的 `uid` 当作身份。任何拿到公开源码的人都能用该密钥离线伪造任意 `uid` 的 HS256 JWT，绕过 `/v2/*` 鉴权并冒充任意用户（如 `/v2/UserInfo/ModifyPassword` 直接改密码 → 账户接管）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160167.md`
- PoC：`poc/cve-2026-160167.py`
- 证据：`evidence/CVE-2026-160167.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-160167-nvd-candidates.md`

## 镜像与环境

- 镜像：`crazycar:9.6.0-w029`
  - digest：`sha256:6ecfa52d82c713148dbaac73657b04dc5410f33bfe33e03c5e08fa5055d8b153`
  - 体积：瘦身后 495,972,211 字节（基线 1,278,407,935 字节；profile `repro-rebuild`）
  - 外部 tar：`/home/wsl/chat/docker_tar/crazycar_9.6.0_w029.tar`（sha256 `7f6726e3d63c499f2e92ed38aad57664447a28246782c72329170ed38f2d5909`，501,651,456 字节）
  - 命名说明：镜像 tag 采用无前缀的既有项目惯例并带唯一后缀 `-w029`（交付文本内不出现脱敏字面量）
  - 瘦身审计：`slimming.profile=repro-rebuild`，before 1,278,407,935 → after 495,972,211 字节；methods：multi-stage-build、slim-base（JRE17 jammy 替代 maven+JDK17）、mariadb-server-core 替代 mariadb-server、apt --no-install-recommends + 同层清 lists、运行层不带源码树与 ~/.m2、去掉 JDK/maven 构建工具
- 镜像内组成（单容器多进程，基于上游 tag `v9.6.0`，commit `9e477b717a880f3e238ee41054e67622e521e881`，应用源码未改动）：
  - `/opt/app/crazy_car.jar`：上游 `CrazyCarServer` 源码用 Maven 编译的 Spring Boot 可执行 jar（56.6 MB，Java 17）
  - `/opt/app/data.sql`：上游 `src/main/resources/data.sql` 原样；构建期已导入镜像内 MariaDB 数据目录
  - `/usr/local/bin/entrypoint.sh`：先起 MariaDB（127.0.0.1:3306，库 `crazy_car`），再以默认 `dev` profile 启动应用（容器内 8081，context-path `/CrazyCarSpringBootServer`）
  - 数据库凭据与上游 `application-dev.properties` 一致：root / `1647283556`（仅容器内 127.0.0.1:3306 可达）
- 从 tar 恢复：`docker load -i /home/wsl/chat/docker_tar/crazycar_9.6.0_w029.tar`（`*.tar` 放在外部 `docker_tar/` 目录，不在交付目录内）
- 启动（宿主端口只绑 `127.0.0.1`；非 `--network host`、无特权、无 docker.sock）：

```bash
docker run -d --name crazycar-w029-repro -p 127.0.0.1::8081 crazycar:9.6.0-w029
docker port crazycar-w029-repro        # 8081/tcp -> 127.0.0.1:<随机宿主端口>（-P 每次重新分配端口）
```

- 就绪：启动约 10–15 秒（MariaDB ~2s，Spring Boot `Started CrazyCarApplication` 约 13s）；轮询 `http://127.0.0.1:<端口>/CrazyCarSpringBootServer/v1/TestJWT` 出现 HTTP 400 即就绪
- 一键验证：`GET /CrazyCarSpringBootServer/v1/TestJWT`（不带 `authorization` 头）→ HTTP 400 `{"success":false,"code":500,"msg":"请求异常",...}`；`GET /` → HTTP 404（Tomcat 默认页）

## 复现（PoC）

```bash
PORT=$(docker port crazycar-w029-repro 8081/tcp | sed 's/.*://')
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-160167.py \
     --project . --target "http://127.0.0.1:${PORT}" --cve CVE-2026-160167 \
     --capture-port "${PORT}" --update-manifest
# → REPRO_VERIFY: PASS
```

PoC 所有请求都带 `X-Repro-Nonce` 头（抓包与本次运行绑定）；每次执行通过 `/v1/Register` 用 nonce 派生唯一用户名新建 victim / attacker 两个普通账户，不依赖种子数据。

| 步骤 | 请求 | 实测 |
|---|---|---|
| 对照 | `POST /v2/UserInfo/GetUser`，无 `authorization` 头 | HTTP 405，`code 203 Missing Token` |
| 对照 | 同上，令牌用错误密钥签名 | HTTP 405，`code 204 Token Fail` |
| 对照 | 同上，攻击者合法登录令牌查询自己 uid | HTTP 200，返回攻击者账户 |
| 触发 | 硬编码密钥伪造受害者 uid 令牌，查询受害者 uid | HTTP 200，返回受害者 `user_name` |
| 触发 | 伪造令牌 `POST /v2/UserInfo/ModifyPassword` | HTTP 200，`success:true`（改写受害者密码） |
| 触发 | 用攻击者设定的新密码 `POST /v1/Login` | HTTP 200，返回受害者 uid 与合法 token |
| 对照 | 受害者原密码 `POST /v1/Login` | HTTP 200，`code 423` 被拒 |

## 已知现象

- 启动日志有 `SLF4J: Class path contains multiple SLF4J bindings`（依赖里同时带 logback 与 slf4j-simple；上游依赖组合自带，无害）。
- 根路径 `/` 为 404；应用所有接口都在 `/CrazyCarSpringBootServer/` 下。
- `/v1/Login` 失败也返回 HTTP 200，业务错误在 body 的 `success/code` 字段（如 423）。
- 容器内 `mysql`/MariaDB 为 10.6（替代上游 MySQL 8），同一份 `data.sql` 导入正常。

## 安全提示

容器仅供本机复现：数据库口令、上游种子数据里的后台账号（`admin_users`：`admin` / `123456`）均为弱默认值；端口必须绑定 `127.0.0.1`，严禁暴露到公网或不可信网络。

## 边界（如实）

- 只动态验证了 HTTP `/v2/*` 路径上的伪造令牌（经 TokenFilter / `getUidByToken`）；WebSocket、KCP 通道里同样调用 `Util.isLegalToken` 的路径未单独动态验证。
- `verify-image.sh` 未使用（它以 `docker run -P` 发布到所有接口）；实测验证在只绑 `127.0.0.1` 的容器上进行（见上）。
- 扩展检索（NVD + CVE.org，keyword=`crazycar`）：`NVD_SEARCH: OK found=1 selected=0 channel=api+cveorg`，无候选可复现，详见 `docs/CVE-2026-160167-nvd-candidates.md`。
- 基线镜像 `crazycar:9.6.0-w029-before` 仅用于瘦身前后体积测量，不交付。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160167 | PASS | 87 | evidence/CVE-2026-160167.pcap | poc/cve-2026-160167.py | REPORT-CVE-2026-160167.md | hardcoded HS256 key accepted by /v2/* TokenFilter: forged token(uid=5000001) -> GetUser 200 victim data + ModifyPassword 200 -> /v1/Login victim uid=5000001 with attacker-chosen password succeeds; controls: no-token 405/203, wrong-key 405/204, legit-token 200 own account, old password 423 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
