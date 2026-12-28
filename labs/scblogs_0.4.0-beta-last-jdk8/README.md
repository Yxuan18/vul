# stick-i scblogs（0.4.0-beta-last-jdk8）—— 漏洞复现镜像 + CVE-2026-160154 复现交付

本目录是交付根目录：一个 **stick-i scblogs 校园博客系统**（版本 `0.4.0-beta-last-jdk8`，上游 tag
`V0.4.0-beta-last-jdk8`，commit `2e3d50692ba3d9c02d01508ade3f22c9fd180279`）的可运行复现镜像
（`role=repro`，单容器全栈：MariaDB + Redis + Nacos 2.2.3 + gateway-service + user-server +
resource-server），以及 **CVE-2026-160154**（`document/nacos_config/DEFAULT_GROUP/public-security.yaml:9`
硬编码 `security.jwt.key: "xxxx"` 作为 HS512 签名密钥 → 可离线伪造任意用户 JWT 的越权漏洞）的
PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、`tar_sha256`/`tar_bytes`、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160154.md`
- PoC：`poc/cve-2026-160154.py`；证据：`evidence/CVE-2026-160154.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160154-nvd-candidates.md`（命中 1 = 种子自身；候选 0、已选 0）

## 镜像

- 交付镜像 tag：`scblogs:0.4.0-beta-last-jdk8-w025`
  - digest：`sha256:80f7198c2b0ac39343a1bb163308049b0d668ed1fff5a4d1a1b1cf96e00b223c`
  - 大小：787,912,000 bytes（瘦身前 naive 镜像 1,272,171,983 bytes，`repro-rebuild`，见下）
- 命名说明：镜像 tag 按既有项目惯例使用**无命名空间前缀**的 `应用:版本-w025`（软件名 `scblogs` +
  上游版本 `0.4.0-beta-last-jdk8` + 本 worker 唯一后缀 `w025`），不使用配置里的镜像命名空间前缀；
  镜像名本身不含私有命名空间。
- 交付 tar：放在项目目录**之外**的 `/home/wsl/chat/docker_tar/`（外部 tar 目录），校验和以
  `MANIFEST.json` 的 `image.tar_sha256`（`0c7b150e3b5ec2ca15121d60fdb50497a8575edc68c7b648aa41f2cebd8fbea0`）/
  `image.tar_bytes`（793,708,544）为准；交付目录内不含任何 tar。
- 构建（瘦身手段，`profile=repro-rebuild`）：
  - 底座由完整 JDK 换成 `eclipse-temurin:8-jre-jammy`（只留 JRE，不装 JDK / 源码树 / maven 本地仓库）；
  - MySQL 由 `mariadb-server` 全量包换成 `mariadb-server-core-10.6` + `mariadb-client-core-10.6`
    （`--no-install-recommends`，同层清理 apt lists/caches，自建 mysql 系统用户）；
  - 多阶段构建：Nacos 2.2.3 只从官方 `nacos-server:v2.2.3` 镜像拷贝 `/home/nacos`（不带该镜像的 JDK）；
  - 数据库数据目录在构建期预初始化（导入上游 SQL 与 Nacos schema），运行时不再建库；
  - 应用为上游 tag 源码原样 `mvn package`（JDK 8）得到的 3 个 boot jar，未修改源码/配置。

## 导入镜像

```bash
# tar 在外部目录（如 /home/wsl/chat/docker_tar/），不在本交付目录内；用 * 自发现具体文件名
docker load -i /path/to/*_w025.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.4\.0-beta-last-jdk8-w025$' | head -1)
echo "$IMG"          # scblogs:0.4.0-beta-last-jdk8-w025
sha256sum /path/to/*_w025.tar   # 与 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 对照
```

## 启动

```bash
docker run -d --name scblogs-w025 --memory 2600m \
  -p 127.0.0.1:18025:80 \
  scblogs:0.4.0-beta-last-jdk8-w025
# 首次启动约 50–60 秒就绪（MariaDB 2s → Nacos 约 18s → Nacos 配置发布 → 3 个 Java 服务注册）
for i in $(seq 1 40); do
  curl -s --noproxy '*' "http://127.0.0.1:18025/user?id=1" | grep -q '"username":"stick"' && break
  sleep 3
done
curl -s --noproxy '*' "http://127.0.0.1:18025/user?id=1"
```

- 端口只绑 `127.0.0.1`（上面写法）；如用 `docker run -P`，每次重建都会随机分配宿主端口，必须
  `docker port <容器名>` 现查，且 `-P` 会发布到宿主所有接口（安全提示见下）。
- 容器内进程与端口：gateway-service `:80`（唯一对外映射）；`127.0.0.1` 上的 MariaDB `:3306`、
  Redis `:6379`、Nacos `:8848`/`:9848`、resource-server `:40000`、user-server `:40010` 均不对外。
- 启动脚本 `/usr/local/bin/entrypoint.sh` 会依次：起 MariaDB → Redis → Nacos（外部存储指向本地
  MariaDB 的 `nacos_config` 库）→ 把镜像内 `/opt/scblogs/nacos-config/*.yaml`（上游
  `document/nacos_config/DEFAULT_GROUP` 原样）逐个发布到 Nacos 并回读确认 → 启动 3 个 Java 服务。
- 内存实测约 1.7 GiB（`--memory 2600m` 足够）；建议 ≥2.5 GiB 上限。

## 默认凭据（仅本地实验）

| 组件 | 账号 / 口令 | 说明 |
|---|---|---|
| MariaDB | `root` / `root` | 监听 127.0.0.1:3306；库 `user`/`blog`/`resource`/`blink`/`comment`/`nacos_config`，数据来自上游 `create_scblogs.sql` |
| Redis | 无口令 | 监听 127.0.0.1:6379（上游 `default-redis.yaml` 默认无密码） |
| Nacos | 未开启鉴权 | 监听 127.0.0.1:8848（standalone + 外部 MariaDB） |
| 应用种子用户 | `stick` / `scblogs`、`scblogs` / `scblogs` | 上游 SQL 种子（user id=1、2，bcrypt 哈希 → 口令 `scblogs`）；用于合法登录对照组 |

以上均为**弱默认口令且未做鉴权加固**，只适用于本机回环实验。**严禁把容器端口暴露到公网或不可信网络**；
如需多人环境请自行改口令/加防火墙。不要使用 `-P`（会发布到宿主所有接口）。

## 一键验证

```bash
# 手工跑 PoC（非正式，临时 nonce）
REPRO_NONCE=RV-manual-test python3 poc/cve-2026-160154.py --target http://127.0.0.1:18025

# 正式验证（自动抓包 + nonce 绑定 + 回写 MANIFEST；需在交付目录内）
bash /path/to/vul/kit/scripts/repro-verify.sh poc/cve-2026-160154.py \
  --target http://127.0.0.1:18025 --cve CVE-2026-160154 \
  --capture-port 18025 --project "$PWD" --update-manifest
```

预期：末行 `REPRO_VERDICT: PASS ...` 且 `REPRO_VERIFY: PASS`（退出码 0）；PCAP 168 帧、含本次 nonce，
其中 frame 144 为 `PUT /user/nickname?nickname=F-...`（硬编码密钥伪造 id=2 token），frame 150 为
`200 {"code":200,"message":"success",...}`，随后 `GET /user?id=2` 返回被改后的昵称。

## 已知现象（不是镜像坏了）

- **RabbitMQ 未启动**：user-server 的 `@RabbitListener` 会持续打印
  `AmqpConnectException: Connection refused` WARN/ERROR（约每 5 秒一批）。这是上游依赖 RabbitMQ
  但本复现环境未包含它导致的，**不影响应用启动、登录、JWT 校验与 PoC 结果**。
- **启动需要 50–60 秒**：Nacos 建表/启动（~18s）+ 3 个 Spring Boot 服务注册；期间
  `docker logs` 只显示 `[entrypoint] ...` 进度与后续服务日志（entrypoint 会 `tail -F` 三个服务日志）。
- **MEM 约 1.7 GiB**：4 个 JVM（Nacos + 3 服务）+ MariaDB + Redis；已在 entrypoint 里用
  `-Xmx256m`（Java 服务）/`-Xmx512m`（Nacos）限制。
- **resource-server 的 `spring.mail.port`**：上游 `resource-server.yaml` 里该值是占位符 `xxxx`
  （非整数），Spring Boot 绑定会启动失败；entrypoint 在**发布到 Nacos 时**把这一行改成
  `port: 25`（镜像内仓库副本保持原样）。这是与 JWT 漏洞无关的启动适配；`public-security.yaml`
  等其余配置逐字节原样发布。
- **镜像内未运行的服务**：blog-service / blog-content-service / comment-service / blink-service
  （以及 RabbitMQ / ES / MinIO）未启动，相关接口不可用。
- 容器内日志在 `/var/log/scblogs/`（不进交付目录）。

## 边界：本环境不展示什么

- 只动态复现并验证了 `0.4.0-beta-last-jdk8`；`0.3.0-beta` 仅静态核对同一配置文件里也是
  `key: "xxxx"`，未单独起环境验证。
- 只证明 **gateway-service 接受硬编码密钥伪造的 JWT**，以及据此对 user-server 受保护接口
  `PUT /user/nickname` 的越权写操作（受害者 id=2 昵称被改）；未逐一测试 blog/comment/blink 等
  其他下游服务的所有受保护接口。
- 未测试 Nacos 开启鉴权、更改 `jwt.key`、或前置 Nginx/HTTPS 等生产形态；这些不是本漏洞成立的条件。
- 本环境是单容器扁平化（生产为多容器/多主机），仅用于复现漏洞机制与证据链。

## 扩展检索

按配置 `expand.*`（开启、单跳、最多 5 条、同产品、AV:N、自动复现）对种子 `CVE-2026-160154` 执行了
`nvd-search.sh`：关键词 `scblogs`（来自种子 CPE），通道 `api+cveorg`（NVD 网页搜索不可用 → 降级 NVD
API keywordSearch + CVE.org；`warnings`: 使用 CVE.org 种子详情补全 CPE、网页未解析出 CVE 链接），
命中 1（仅种子自身）、候选 0、已选 0。候选文档：`docs/CVE-2026-160154-nvd-candidates.md`。
无候选可复现。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160154 | PASS | 168 | evidence/CVE-2026-160154.pcap | poc/cve-2026-160154.py | REPORT-CVE-2026-160154.md | 硬编码 key 'xxxx' 离线伪造 HS512 id=2 token 通过网关：PUT /user/nickname 返回 code=200，受害者用户2 昵称由 '校园博客' 变为 'F-443633fb'；对照 无token/错误密钥/篡改签名/伪造user-id头 均被拒；合法登录 token 的签名密钥经核验同为硬编码 key |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
