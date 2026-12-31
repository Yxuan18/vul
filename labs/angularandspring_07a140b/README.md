# Angular2Guy AngularAndSpring (commit 07a140b) CVE-2026-162191 漏洞复现交付

Angular2Guy/AngularAndSpring 在 commit `07a140bf350820164e117b3302763dd771eeb311`（受影响版本上限，rolling release）
的 Spring Boot 后端把 JWT 签名密钥写成带硬编码 fallback 字面量的占位符：

`backend/src/main/resources/application.properties:1`
```
security.jwt.token.secret-key=${JWTTOKEN_SECRET:<硬编码 base64url 字面量>}
```

未设置 `JWTTOKEN_SECRET` 环境变量时，该字面量（base64url 解码 256 字节）即 HS256 验签密钥
（`JwtTokenService.init()`）。任何能读取仓库的人都能离线签发 `auth=[{"authority":"USERS"}]`、
`sub` 任意的 bearer token，被 `JwtTokenFilter` / `JwtTokenService` 当作已认证用户接受
（CVE-2026-162191，CVSS 7.3，CWE-320 / CWE-321）。

本交付包含该种子 CVE 的最小复现镜像、PoC、抓包证据与报告。

## 1. 交付物

| 项 | 值 |
|---|---|
| 镜像（本地名） | `angularandspring:07a140b`（同镜像亦打配置前缀标签；本文件不写该前缀字面量） |
| 镜像 digest | `sha256:5573dca775ea11570418541cb742668ce579ecb6d6543a0d054df9f461977e72` |
| 镜像角色 / 体积 | `repro` / 499,304,614 字节（约 476 MiB） |
| 上游 commit | `07a140bf350820164e117b3302763dd771eeb311`（2026-04-17） |
| 外部 tar | 位于交付目录**之外**的外部 tar 目录：`/home/wsl/chat/docker_tar/angularandspring_07a140b.tar` |
| tar sha256 | `b3cb93b34131b28bcf3056eb69672bd3f42c038f6b33b43909bd99f190bec603` |
| tar 字节数 | `504375808` |

外部 tar 的获取（tar 按约定不放进本交付目录）：

```bash
sha256sum /home/wsl/chat/docker_tar/angularandspring_07a140b.tar   # 应为上面的 tar_sha256
docker load -i /home/wsl/chat/docker_tar/angularandspring_07a140b.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep 'angularandspring:07a140b'
```

## 2. 镜像瘦身审计

| 字段 | 值 |
|---|---|
| profile | `repro-rebuild` |
| before_bytes | `973103255`（基准：同一源码的单阶段朴素构建镜像 `angularandspring:07a140b-before`，JDK 25 alpine + 源码 + `~/.m2` + 可执行 jar，未清理） |
| after_bytes | `499304614`（最终镜像实测 `docker image inspect --format '{{.Size}}'`） |
| methods | `multi-stage-build`, `compile-in-jdk25-alpine-builder-drop-source-and-m2-cache`, `run-on-glibc-jre25-jammy-instead-of-jdk-in-image`, `drop-jmods-src-zip-man` |
| verified_digest | `sha256:5573dca775ea11570418541cb742668ce579ecb6d6543a0d054df9f461977e72` |

瘦身后已重新跑 `repro-verify.sh`（`REPRO_VERIFY: PASS`），`MANIFEST.json` 中 CVE 的 `verified_on`
与 `slimming.verified_digest` 均等于最终镜像 digest。

重建方式（构建上下文已归档到交付目录外的兄弟目录 `angularandspring_07a140b_work/`，含上游源码 `src/`、
`Dockerfile` 与 `Dockerfile.naive`）：

```bash
# 多阶段：JDK 25 alpine 里 ./mvnw -B -DskipTests -pl backend -am package → JRE 25 jammy 只放 jar
docker build -t angularandspring:07a140b -f angularandspring_07a140b_work/Dockerfile angularandspring_07a140b_work
```

上游自带 `Dockerfile` 运行时底座为 `eclipse-temurin:25-jdk-alpine`，但 alpine(musl) 下 netty 原生库
`netty_quiche42_linux_x86_64` 依赖 glibc 的 `ld-linux-x86-64.so.2` 无法加载，应用启动失败；
因此运行时改用 glibc 的 `eclipse-temurin:25-jre-jammy`（仅改底座，不改上游源码/业务配置）。

## 3. 启动与访问

```bash
# 伴生 Mongo（见 §5 偏差说明），自定义网络，不绑定宿主机端口
docker network create w045net
docker run -d --name w045-mongo --network w045net mongo:7

# 应用容器：只绑回环地址；不要设置 JWTTOKEN_SECRET（默认态即漏洞态）
docker run -d --name w045-app --network w045net \
  -e MONGODB_HOST=w045-mongo \
  -e SPRING_MONGODB_URI='mongodb://w045-mongo:27017/test?connectTimeoutMS=3000&socketTimeoutMS=11000&wtimeoutMS=10000&serverSelectionTimeoutMS=5000&heartbeatFrequencyMS=5000&maxLifeTimeMS=25000' \
  -p 127.0.0.1::8080 angularandspring:07a140b
PORT=$(docker port w045-app 8080/tcp | head -1 | sed 's/.*://')

curl -sS --noproxy '*' "http://127.0.0.1:$PORT/actuator/health"    # -> {"status":"UP",...}
# 约 9 秒启动完成；容器内端口 8080（Tomcat 11 / Spring Boot 4.0.0 / Java 25）
```

- 端口只用 `-p 127.0.0.1::8080` 绑定回环；**不要**使用 `-P`（会发布到宿主所有接口）。
- 不要使用 `--network host` / `--privileged`。
- 该示例默认 JWT 密钥/示例账号为公开弱配置：仅限本地实验，严禁暴露公网或不可信网络。
- 验证完成后的清理：`docker rm -f w045-app w045-mongo && docker network rm w045net`。

复现验证（抓包 + PoC + nonce 校验 + 回写 MANIFEST）：

```bash
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-162191.py \
     --target "http://127.0.0.1:$PORT" --cve CVE-2026-162191 \
     --capture-port "$PORT" --timeout 120 --update-manifest
```

PoC 也可单独运行：

```bash
REPRO_NONCE=w045-manual python3 poc/cve-2026-162191.py --target "http://127.0.0.1:$PORT"
```

## 4. 漏洞条目

| CVE | 结论 | 一句话证据 |
|---|---|---|
| CVE-2026-162191 | PASS | 用 `application.properties` 硬编码 fallback 密钥离线伪造的 HS256 token（sub=w045victim, auth=USERS）被服务端接受：`/myuser/authorize` 返回 `authorized=true`、`/myuser/refreshToken` 重新签发并回显伪造 claims、`/bitfinex/btcusd/orderbook` 越过 `hasAuthority(USERS)`（无 token / GUEST 伪造 token 为 403，错误密钥 token 为 500） |

详见 `REPORT-CVE-2026-162191.md`、`poc/cve-2026-162191.py`、`evidence/CVE-2026-162191.pcap`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162191 | PASS | 131 | evidence/CVE-2026-162191.pcap | poc/cve-2026-162191.py | REPORT-CVE-2026-162191.md | hardcoded application.properties JWT key accepted: forged HS256 token (sub=w045victim, auth=USERS) -> /myuser/authorize authorized=true; /myuser/refreshToken 200 server-signed; /bitfinex/btcusd/orderbook 403 without/with GUEST forged token but passed hasAuthority(USERS) gate with forged USERS token; wrong-key token rejected |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 5. 与上游的偏差（如实说明）

1. **Mongo URI 属性**：commit 07a140b 的 `application.properties` 仍使用 Spring Boot 4.0.0 已弃用
   （`deprecation level=error`）的 `spring.data.mongodb.uri`，Boot 4 自动配置不再绑定，默认启动会连
   `mongodb://localhost/test` 并在 `mongoTemplate` 初始化时超时退出。复现时用同网络 `mongo:7` 伴生容器，
   并传 `MONGODB_HOST=w045-mongo` 与 `SPRING_MONGODB_URI=...`。**未设置 `JWTTOKEN_SECRET`，JWT 密钥仍来自
   `application.properties` 的硬编码 fallback（PoC 用该密钥验签服务端登录 token 通过）**。
2. **authorize 头名大小写**：上游 `WebUtils.extractToken` 在小写键 `"authorization"` 上读取
   `@RequestHeader Map<String,String>`，`/myuser/authorize` 需以小写头名发送才能取到 token（HTTP 头名
   按 RFC 7230 大小写不敏感）；`/myuser/refreshToken` 与 `JwtTokenFilter` 对标准大小写均有效。
3. **交易所外网可达性**：`/bitfinex/btcusd/orderbook` 处理器会访问 `https://api.bitfinex.com`；
   本实验网络对该外网可达性不稳定（抓包当次返回 HTTP 200 真实 orderbook JSON，另一次为 30s 超时后
   HTTP 500）。两者都表示已越过 `hasAuthority(USERS)` 门槛（无 token/GUEST 恒为 403）。
4. 未测：Kafka/prod profile 登出撤回链路、前端路由守卫、PDF 报表端点。

## 6. 扩展检索

按流水线配置执行 NVD + CVE.org 关键词扩展（keyword=`angularandspring`）：仅命中种子自身
`CVE-2026-162191` 一条，`CVE.org`/NVD 均无同产品其它 CVE；`NVD_SEARCH: OK found=1 selected=0 channel=api+cveorg`，
**无扩展候选**（候选文档 `docs/CVE-2026-162191-nvd-candidates.md`）。本机 `nvd-search.sh` 不支持
`--exclude-ids-file`（argparse rc=2），未传该参数，已手动核对 `known_cves.txt` / `MANIFEST.json` /
`queue.json`，无历史 PASS 或队列种子冲突。
