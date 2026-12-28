# gothinkster spring-boot-realworld-example-app（commit ee17e31）—— 复现镜像 + CVE-2026-160153 复现交付

本目录是交付根目录：一个 gothinkster **spring-boot-realworld-example-app**（commit `ee17e31`，
滚动发布仓库）通用复现镜像（`role=repro`），以及 CVE-2026-160153（`src/main/resources/application.properties:9`
硬编码 `jwt.secret` 作为 HS512 签名密钥 → 可离线伪造服务端接受的 JWT）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160153.md`
- PoC：`poc/cve-2026-160153.py`；证据：`evidence/CVE-2026-160153.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160153-nvd-candidates.md`（命中 1、候选 0、已选 0，无新增候选可复现）

## 镜像

- 交付镜像 tag：`spring-boot-realworld-example-app:ee17e31-w024`
  - digest：`sha256:824980512b870f1eeb01bc9617219f5358df4e8ff23eda10bed98122c6d512b1`
  - 大小：217,938,704 bytes（瘦身前 472,993,397 bytes，`repro-rebuild`）
- 命名说明：镜像 tag 按既有项目惯例使用**无命名空间前缀**的 `应用:版本-w024`（代码提交短哈希 `ee17e31` +
  本 worker 唯一后缀 `w024`），不使用配置里的镜像前缀；镜像名本身不含私有命名空间。
- 交付 tar：放在项目目录**之外**的 `/home/wsl/chat/docker_tar/`（外部 tar 目录），校验和以 `MANIFEST.json`
  的 `image.tar_sha256`（`4d5dcfbccc8a7d0e6d87b6003b69bfb666c141e05b6304597541f6b64be735a9`）/
  `image.tar_bytes`（220,633,600）为准；交付目录内不含任何 tar。
- 构建：多阶段构建 —— 用 `eclipse-temurin:11-jdk-jammy` 跑 `jlink` 裁剪出最小 Java 11 运行时
  （21 个模块：Spring Boot 2.6 + sqlite-jdbc 所需），运行阶段用 `ubuntu:22.04` 最小底座只拷贝 jlink 运行时与
  `bootJar`；剔除完整 JDK、Gradle 包装器与源码树。
- 应用为上游 commit `ee17e31aafe733d98c4853c8b9a74d7f2f6c924a` 原样源码 `./gradlew bootJar` 构建
  （Gradle 7.4 + JDK 11，依赖来自 Maven Central）；`application.properties`、`db/migration/V1__create_tables.sql`
  均未修改。
- 构建文件与源码分析材料已归档到兄弟目录 `spring-boot-realworld-example-app_ee17e31_build/`（不在交付目录内）。

## 导入镜像

```bash
# tar 在外部目录（如 /home/wsl/chat/docker_tar/），不在本交付目录内；用 * 自发现具体文件名
docker load -i /path/to/*_w024.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':ee17e31-w024$' | head -1)
echo "$IMG"          # spring-boot-realworld-example-app:ee17e31-w024
sha256sum /path/to/*_w024.tar   # 与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 对照
```

## 启动

```bash
docker run -d --name rw-ee17-w024 \
  -p 127.0.0.1:18024:8080 \
  spring-boot-realworld-example-app:ee17e31-w024
# 就绪约 10–12 秒（Spring Boot 启动 + Flyway 建表）
for i in $(seq 1 45); do
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18024/tags
  sleep 1
done
docker port rw-ee17-w024
```

- 端口只绑 `127.0.0.1`（上面写法）；如用 `docker run -P`，每次重建都会随机分配宿主端口，必须
  `docker port <容器名>` 现查，且 `-P` 会发布到宿主所有接口（安全提示见下）。
- 容器内：`:8080` Spring Boot 2.6.3 / Tomcat 9.0.56 内嵌 HTTP；SQLite 数据库文件 `dev.db` 在工作目录 `/app`
  下（首次启动由 Flyway 8.0.5 执行 `V1__create_tables.sql` 建表）；**无需外部数据库或任何环境变量**。
- 可选环境变量：`JWT_SESSIONTIME`（覆盖 `jwt.sessionTime`，默认 86400 秒）、`JWT_SECRET`（覆盖硬编码
  `jwt.secret`——设为强随机值可缓解本漏洞，但镜像默认不设、保持漏洞态）；`-e SPRING_DATASOURCE_URL=...` 可换库。

## 配置与凭据（实验数据，仅本地复现）

- 镜像内 `src/main/resources/application.properties`（打包进 `app.jar`）为上游原文件，关键值：
  `jwt.secret=nRvyYC4soFxBdZ-F-5Nnzz5USXstR1YylsTd-mA0aKtI9HUlriGrtkf-TiuDapkLiUCogO3JOK7kwZisrHp6wA`
  （HS512 签名密钥，即 CVE-2026-160153 的漏洞点）、`jwt.sessionTime=86400`、
  `spring.datasource.url=jdbc:sqlite:dev.db`。
- **没有预置管理员或默认口令**：应用只有普通注册/登录接口（`POST /users`、`POST /users/login`），
  用户自行注册。PoC 运行会在库里注册普通实验账号 `w024-cve160153` / `w024-cve160153@example.local` /
  口令 `LabPassw0rd-160153-W024`（仅本地实验数据）。
- 日志里的 `Using generated security password: ...` 是 Spring Boot 自动配置的默认内存用户（未被业务使用，
  业务鉴权走 `JwtTokenFilter` + `UserRepository`），可忽略。
- 数据不持久化：重启容器即重新生成 `dev.db`（空库）。

## 一键验证

```bash
curl -s --noproxy '*' http://127.0.0.1:18024/tags          # 期望 HTTP 200 {"tags":[]}
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18024/user   # 期望 401
# 完整漏洞复现（需要 dumpcap；会抓包并校验 nonce）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160153.py \
  --target http://127.0.0.1:18024 --cve CVE-2026-160153 --capture-port 18024 --update-manifest
```

## 已知现象

- 首次启动约 10–12 秒（Flyway 建表 + DGS GraphQL schema 装配），期间 `/tags` 可能连接失败，属正常。
- 服务同时暴露 GraphQL 端点 `/graphql`（permitAll）与 GraphiQL 页面 `/graphiql`（上游自带的 `dgs-framework`
  调试界面）；本交付的 PoC 只用 REST 端点，GraphQL 未在其上验证。
- 注册/建文等响应为 RealWorld 风格 JSON（`{"user":...}` / `{"article":...}`），不暴露用户 id。
- 在容器内建的文章/用户仅存在于 `dev.db`，容器删除即丢失。

## 这个环境不展示什么（边界）

- **不展示跨用户冒充**：RealWorld API 不返回任何用户的 id（UUIDv4），攻击者只能解出自己合法 token 的 `sub`；
  PoC 伪造的是自己账号的 `sub`，证明的是「硬编码密钥可离线铸造服务端接受的 HS512 JWT（含任意长度 `exp`）」。
- 未验证 GraphQL 端点的利用（同一 `JwtService`，预计同样受影响）。
- 未验证 commit `ee17e31` 之后上游是否修复（仓库为滚动发布；当前 HEAD 即该 commit）。
- 未等待合法 token 自然过期（86400s）；用「伪造 exp=+365 天被接受」+「服务端签发 token 可用公开硬编码密钥
  本地验签通过」共同证明密钥可被离线用于铸造令牌。
- 仅包含 commit `ee17e31` 这一个版本的本镜像，不覆盖其它 tag/commit。

## 安全声明

- 这是**漏洞复现用实验镜像**，默认配置包含公开的硬编码 JWT 签名密钥，任何人可伪造登录令牌，且服务无 TLS。
  **严禁暴露到公网或不可信网络**；仅在本机 `127.0.0.1` 或隔离实验网内使用，用完即 `docker rm -f`。
- 默认 `-p` / `-P` 会把端口发布到宿主接口；请显式绑定 `127.0.0.1:<端口>:8080`。
- 实验环境无 sudo/无需特权容器；镜像以容器默认 root 用户运行（SQLite 需要写 `/app/dev.db`），请勿挂载宿主敏感目录。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160153 | PASS | 118 | evidence/CVE-2026-160153.pcap | poc/cve-2026-160153.py | REPORT-CVE-2026-160153.md | 硬编码 jwt.secret 即服务端 HS512 签名密钥（合法 token 验签通过）；离线伪造 sub=34c70be3-1416-4e5e-ab69-28d063ceffba、exp=+365d 的 JWT 被接受：GET /user HTTP 200 email=w024-cve160153@example.local；POST /articles HTTP 200 slug=w024-forged-article-1798403735-rv-2eace28fb1218d4fcf52ad9d author=w024cve160153；对照 无凭据 401/POST 401、错密钥 401、篡改签名 401 均 401 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
