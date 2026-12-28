# lsgwr spring-boot-online-exam v0.9 —— 复现镜像 + CVE-2026-160152 复现交付

本目录是交付根目录：一个 lsgwr **spring-boot-online-exam** v0.9（git tag `v0.9`，commit
`f8433c2d2e67e818183a84400642bda0d38086a3`）通用复现镜像（`role=repro`），以及
CVE-2026-160152（`backend/src/main/java/lsgwr/exam/utils/JwtUtils.java:26` 硬编码
`APP_SECRET = "liangshanguang"` 作为 JWT HMAC-SHA256 密钥 → 可离线伪造任意用户/管理员 JWT）的
PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160152.md`（种子）；`REPORT-CVE-2024-29466.md`（扩展候选，CVE-2024-29466 路径穿越）
- PoC：`poc/cve-2026-160152.py`、`poc/cve-2024-29466.py`；证据：`evidence/CVE-2026-160152.pcap`、`evidence/CVE-2024-29466.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160152-nvd-candidates.md`（命中 2、候选 1、已选 1：CVE-2024-29466，已复现 PASS）

## 镜像

- 交付镜像 tag：`spring-boot-online-exam:0.9-w041`
  - digest：`sha256:d707484f141c3fdbbb414a2c676b098191eee3f268004e839fe8066009a2b41b`
  - 大小：194,942,727 bytes（瘦身前 449,698,914 bytes，`repro-rebuild`）
- 命名说明：镜像 tag 按既有项目惯例使用**无命名空间前缀**的 `应用:版本-w041`（版本 `0.9` + 本 worker
  唯一后缀 `w041`），不使用配置里的镜像前缀；镜像名本身不含私有命名空间。
- 交付 tar：放在项目目录**之外**的 `/home/wsl/chat/docker_tar/`（外部 tar 目录），校验和以 `MANIFEST.json`
  的 `image.tar_sha256` / `image.tar_bytes` 为准；交付目录内不含任何 tar。
- 构建：多阶段构建 —— 用 `eclipse-temurin:11-jdk-jammy` 跑 `jlink` 裁剪 Java 11 最小运行时（21 模块），
  运行阶段用 `ubuntu:22.04` 最小底座只拷贝 jlink 运行时、上游 v0.9 后端 jar 与预置 H2 数据文件；
  剔除完整 JDK、Maven 缓存与源码树。
- 应用由上游 v0.9 `backend` 源码原样 `mvn -DskipTests package` 构建（JDK 8，依赖来自 Maven 镜像）；
  **仅追加运行依赖** `com.h2database:h2`、`javax.xml.bind:jaxb-api:2.3.1`、
  `org.glassfish.jaxb:jaxb-runtime:2.3.1`，并以 H2 文件库替换上游默认外部 MySQL；
  `JwtUtils.java`、`LoginInterceptor.java` 与全部业务代码未改动。
- 构建材料/源码分析材料已归档到兄弟目录 `spring-boot-online-exam_0.9_build/`（不在交付目录内）。

## 导入镜像

```bash
docker load -i /home/wsl/chat/docker_tar/*_w041.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.9-w041$' | head -1)
echo "$IMG"          # spring-boot-online-exam:0.9-w041
sha256sum /home/wsl/chat/docker_tar/*_w041.tar   # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name w041_exam -p 127.0.0.1:18041:9527 spring-boot-online-exam:0.9-w041
# 就绪约 12–15 秒；返回 {"code":-1,"msg":"token为null,请先登录！"} 即启动完成
for i in $(seq 1 45); do
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18041/api/user/info
  sleep 1
done
docker port w041_exam
```

- 端口只绑 `127.0.0.1`（上面写法）；如用 `docker run -P`，每次重建都会随机分配宿主端口，必须
  `docker port <容器名>` 现查，且 `-P` 会发布到宿主所有接口：**该应用使用上游公开初始数据里的弱默认口令
  （`admin/admin123`、`teacher/admin123`、`student/admin123`），严禁暴露到公网/不可信网络**。
- 容器内：`:9527` Spring Boot 2.1.4 / Tomcat 9.0.17 内嵌 HTTP；数据库为 H2 文件库
  `/app/data/exam.mv.db`（镜像内预置上游 `doc/sql/exam.sql` 的用户/角色/页面/操作数据 + 1 道实验题目）；
  **无需外部数据库或任何环境变量**。
- 数据在容器可写层内，重启同一容器数据保留；从镜像重建容器恢复到预置初始数据。

## 配置与凭据（实验数据，仅本地复现）

- 镜像内 `application.yml`（打包进 jar）为上游原文件，漏洞点为 `JwtUtils.APP_SECRET="liangshanguang"`
  （jjwt 0.7.0 按 Base64 解码成 9 字节 `9626a782c85a9e0b9a` 作 HMAC-SHA256 密钥）。
- 预置用户（来自上游 `doc/sql/exam.sql`，口令均为 `admin123` 的 Base64）：`admin`(管理员)、
  `teacher`(教师)、`student`(学生)；仅本地实验数据。
- 运行时环境变量（Dockerfile 已设）：`SPRING_DATASOURCE_URL=jdbc:h2:file:/app/data/exam;MODE=MySQL`、
  `SPRING_DATASOURCE_DRIVER_CLASS_NAME=org.h2.Driver`、`SPRING_DATASOURCE_USERNAME=sa`、
  `SPRING_JPA_HIBERNATE_DDL_AUTO=update`、`SPRING_JPA_DATABASE_PLATFORM=org.hibernate.dialect.H2Dialect`。

## 一键验证

```bash
curl -s --noproxy '*' http://127.0.0.1:18041/api/user/info            # 期望 {"code":-1,"msg":"token为null,请先登录！"}
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160152.py \
     --target http://127.0.0.1:18041 --cve CVE-2026-160152 \
     --capture-port 18041 --update-manifest --project .
```

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160152 | PASS | 73 | evidence/CVE-2026-160152.pcap | poc/cve-2026-160152.py | REPORT-CVE-2026-160152.md | 硬编码 APP_SECRET('liangshanguang' -> Base64 解码 9 字节 HMAC key) 离线伪造 HS256 管理员 JWT(id=a1b661031adf4a8f969f1869d479fe74,username=admin) 被接受：/api/user/info code=0 username=admin email=liangshanguang2@gmail.com roleName=管理员 权限树6项；/api/user/user-info 返回 admin 邮箱/手机号；/api/exam/question/all 返回业务列表；对照 无token/错密钥均 code=-1 被拒，正常登录 token 签名密钥确认为同一硬编码密钥 |
| CVE-2024-29466 | PASS | 19 | evidence/CVE-2024-29466.pcap | poc/cve-2024-29466.py | REPORT-CVE-2024-29466.md | 低权限学生登录后：GET /api/file/download/get?filePath=/etc/passwd 返回 root:x:0:0 行（任意文件读）；POST /api/file/upload/single/model 用 filename='../../tmp/w041-trav-1798415846.txt' 穿越写入 /tmp 成功并可读回含 nonce 标记；对照 无 token 被拒 code=-1 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
