# LeoBlog（commit ba880b63）—— 复现镜像 + CVE-2026-160157 复现交付

本目录是交付根目录：一个 C-176/LeoBlog-back（commit `ba880b63b3b58c841a5da804be7c716cab1e2960`，
滚动发布仓库）的通用复现镜像（`role=repro`），以及 CVE-2026-160157
（`src/main/java/com/chen/LeoBlog/utils/JWTUtil.java:20-21` 硬编码 HMAC 密钥 → 可离线伪造任意用户 JWT）
的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160157.md`
- PoC：`poc/cve-2026-160157.py`；证据：`evidence/CVE-2026-160157.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160157-nvd-candidates.md`（关键词 `leoblog`，通道 `api+cveorg`，命中 2、候选 1、已选 0 —— 唯一条 `CVE-2023-39639` 属 `other-product`（LeoTheme leoblog CMS）已跳过，未扩张出可复现候选）

## 镜像

- 交付镜像 tag：`leoblog:ba880b6-w043`
  - digest：`sha256:a0b1fd7682eff4d91fc1eb5f62efce68fe8763e5f349ff93e5ecdc72bf96029b`
  - 大小：731,752,421 bytes（瘦身前 1,150,046,097 bytes，`repro-rebuild`）
- 命名说明：镜像 tag 按既有项目惯例使用**无命名空间前缀**的 `应用:版本-w043`（代码提交短哈希 `ba880b6` +
  本 worker 唯一后缀 `w043`），不使用配置里的镜像前缀。
- 瘦身审计摘要：`profile=repro-rebuild`，before `1,150,046,097` → after `731,752,421` bytes；methods：
  `multi-stage-jlink-build`、`jlink-minimal-jre-runtime`、`ubuntu-22.04-slim-base`、
  `drop-jdk-and-build-cache`、`drop-source-tree`、`no-dev-tools-in-runtime`。
- 交付 tar：放在项目目录**之外**的 `/home/wsl/chat/docker_tar/`（外部 tar 目录），文件名
  `leoblog_ba880b6_w043.tar`；校验和以 `MANIFEST.json` 的 `image.tar_sha256`
  （`0f4bd7290ac7f3800089226812c3afcf156386b185ddc4e760bc787749e9e58e`）/ `image.tar_bytes`（737,359,872）
  为准；交付目录内不含任何 tar。
- 构建：上游 commit 原样源码用 Maven 3.9 + JDK 17 构建 `app.jar`（仅以 `-Dlombok.version=1.18.34`
  覆盖 spring-boot 2.4.5 默认 lombok 1.18.20 以兼容 JDK 17；源码未改）；运行镜像 `ubuntu:22.04` +
  `jlink` 裁剪的 Java 17 运行时（21 个模块）+ `mariadb-server` + `redis-server` + `app.jar`。
  构建文件与源码分析材料已归档到兄弟目录 `leoblog_ba880b6_build/`（不在交付目录内）。
- 容器内组件：Spring Boot 2.4.5（内嵌 Tomcat，`:8080`）+ MariaDB（`127.0.0.1:3306`，库 `leo_blog`）+
  Redis（`127.0.0.1:6379`，无密码）。**未部署 Kafka**（应用会持续打印 Kafka 连接告警，不影响 HTTP 与鉴权）。

## 导入镜像

```bash
# tar 在外部目录（如 /home/wsl/chat/docker_tar/），不在本交付目录内
docker load -i /home/wsl/chat/docker_tar/*_w043.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':ba880b6-w043$' | head -1)
echo "$IMG"          # leoblog:ba880b6-w043
sha256sum /home/wsl/chat/docker_tar/*_w043.tar   # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name leoblog-w043 \
  -p 127.0.0.1:18043:8080 \
  leoblog:ba880b6-w043
# 就绪约 20–40 秒（MariaDB 首次初始化 + 导入 init.sql/seed.sql + Spring Boot 启动）
for i in $(seq 1 45); do
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18043/user/1001
  sleep 1
done
docker port leoblog-w043
```

- 端口只绑 `127.0.0.1`（上面写法）；如用 `docker run -P`，每次重建都会随机分配宿主端口，必须
  `docker port <容器名>` 现查，且 `-P` 会发布到宿主所有接口（安全提示见下）。
- 预置账号（仅复现环境预置，存于容器内 MariaDB `lb_user`）：`admin` / `adminpass123`（userId=1002，
  role=ROLE_ADMIN）、`victim` / `victimpass123`（userId=1001，role=ROLE_USER）。数据库账号
  `leoblog` / `leoblogpw`（仅本机新增，用于应用连接 `127.0.0.1:3306/leo_blog`）。
- 配置：镜像内 `/app/config/application.yml`（Spring Boot 外部配置，优先级高于 classpath）覆盖了上游
  仓库里缺失/占位的数据源、Redis、Kafka 地址与 `static-path`。上游 `application.yml` 只写了
  `spring.profiles.active: dev`，仓库没有可用的 datasource/redis 配置（`application-test.yml` 全是 `*`
  占位符），必须靠这份外部配置才能起来；`ai.yuapi.client.*` 为无意义占位。
- 首次启动自动：初始化 MariaDB datadir、建库 `leo_blog` 并导入上游 `init.sql` 与种子账号 `seed.sql`、
  启动 Redis。
- 一键验证：`curl -s --noproxy '*' http://127.0.0.1:18043/user/1001` 应返回 `{"code":200,...,"userName":"victim",...}`。
- 已知现象：
  - 日志里会持续出现 Kafka 消费者连接告警 `Connection to node -1 (/127.0.0.1:9092) could not be established`
    ——镜像内无 Kafka，属预期，不影响 HTTP 与鉴权。
  - 鉴权失败时服务端仍返回 **HTTP 200**，失败写在 body 的 `code=401`；这是上游 `WebUtil.responseMsg`
    的实现，不是异常。
  - `JWTUtil.secret` 硬编码在代码里，外部配置里的 `jwt.secret` 只是与源码相同的值，即使改配置也不会让
    该 static 字段变化（这正是漏洞）。镜像保持漏洞态。
- 安全声明：镜像内默认口令弱（admin/victim/数据库账号），只用于隔离复现环境；**严禁暴露公网或不可信网络**，
  只绑 `127.0.0.1` 或隔离实验网。

## 本环境不展示什么（边界）

- 伪造 JWT 仍受「该 userId 必须有一条活跃 Redis 登录记录 `user:login:<id>`」限制：从未登录的
  userId 会被拒（body `code=401`）。PoC 以「admin 已登录一次」为前置条件建立该会话，但**不使用
  admin 账号口令去做攻击请求**——攻击请求只带离线伪造的 JWT。
- 未部署 Kafka，未测聊天/动态等依赖 Kafka 的业务。
- 未测 token 刷新分支、WebSocket 鉴权、细粒度 `@PreAuthorize` 管理接口。
- 仅复现 CVE-2026-160157（`JWTUtil` 硬编码密钥）；`GET /user/{id}` 匿名返回包含明文口令的 User 实体等
  其它问题不在本 CVE 判定内。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160157 | PASS | 121 | evidence/CVE-2026-160157.pcap | poc/cve-2026-160157.py | REPORT-CVE-2026-160157.md | hard-coded JWTUtil key forges HS256 JWT sub=1002 (exp=+30d) accepted by protected GET /user/security/1002 (code=200 userId=1002 userName=admin roleId=None) and PUT /user/update writes admin nickname=w043-forged-RV-d46b1; controls no-token/garbage/wrong-key/tampered all code=401; note: forged token also requires an active Redis login session for that userId |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 参考

- 上游 issue：https://github.com/C-176/LeoBlog-back/issues/24
- NVD：https://nvd.nist.gov/vuln/detail/CVE-2026-160157
