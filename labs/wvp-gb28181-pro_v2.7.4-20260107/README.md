# wvp-GB28181-pro v2.7.4-20260107 —— CVE-2026-160127（及扩展候选）复现环境

最小复现镜像（`role=repro`）：基于上游 GitHub release `v2.7.4-20260107` 的官方构建产物
（`wvp-pro-2.7.4-01070856.jar`，sha256 `46115a234e5091a7f09b7874368d8d1915e848cb7a78fce174f90ff642e514a1`）
与仓库 tag 的 MySQL 初始化脚本 `数据库/2.7.4/初始化-mysql-2.7.4.sql` 打包的 **单容器** wvp-GB28181-pro
（GB28181 视频平台，Java 21 / Spring Boot 3.4.10），容器内自带 MySQL 8 与 Redis 7，未修改任何业务代码。

- 种子漏洞 **CVE-2026-160127**：`UserApiKeyController.add` / `userApiKeys` 缺少授权，任意已认证用户可
  为 `userId=1`(admin) 签发启用且不过期的 API Key 并读出，从而以管理员身份调用接口 → `REPORT-CVE-2026-160127.md`
- 扩展候选（NVD/CVE.org 关键词 `wvp-gb28181-pro`，`selected=1`）：
  - `CVE-2026-3966`（PASS，云端录像下载 SSRF）→ `REPORT-CVE-2026-3966.md`
  - 候选文档：`docs/CVE-2026-160127-nvd-candidates.md`

## 镜像与 tar

- 镜像：`wvp-gb28181-pro:2.7.4-20260107-night012`（digest
  `sha256:f19b5828977cab2ede27392b5b264375b88935beceae305b4fb175c7ccd0697c`，917,314,591 字节）
  - 底座 Debian bookworm + MySQL 8.0（`mysqld`）+ `redis-server`（来自 redis:7-bookworm 二进制）+
    Eclipse Temurin 21 JRE（来自 eclipse-temurin:21-jre-jammy）+ 官方 release jar 与 SQL
  - MySQL 数据目录 `/data/mysql`，Redis 目录 `/data/redis`，应用 `/opt/wvp`（配置
    `/opt/wvp/config/application.yml`，SQL `/opt/wvp/sql/{init.sql,seed.sql}`）
- 外部 tar：交付在交付目录之外的 `/home/wsl/chat/docker_tar/`（文件名以 `*.tar` 自发现；
  `sha256` / 字节数以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准；本次
  `tar_sha256=299b050b55ddd2916e61ebf4104fe31ea4813691dfb77e7c264dca9f9ca0aa83`，
  `tar_bytes=922808832`）
- 校验与导入：

```bash
sha256sum /home/wsl/chat/docker_tar/*wvp*night012*.tar
docker load -i /home/wsl/chat/docker_tar/*wvp*night012*.tar
docker images | grep wvp-gb28181-pro     # 应见 wvp-gb28181-pro:2.7.4-20260107-night012（digest 同上）
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：1077535888（`night012-before` 朴素镜像：MySQL 8 底座 + **完整 JDK 21**（eclipse-temurin:21-jdk-jammy）+
  前端 `static` 资源 18MB + wvp jar + SQL）
- after_bytes：917314591（最终镜像：同底座 + **仅 JRE 21**（eclipse-temurin:21-jre-jammy 的 `/opt/java/openjdk`，
  COPY 单层）+ 只拷 `redis-server` 二进制 + 不打包前端静态资源（漏洞复现只用 API）+ 单层 chown）
- methods：`jre-runtime-instead-of-jdk`、`multi-stage-copy`、`drop-frontend-static-assets`、`single-layer-chown`
- 瘦身基于同一构建上下文（`wvp-gb28181-pro_v2.7.4-20260107_build/`），最终镜像上重新运行 `repro-verify.sh`，
  `slimming.verified_digest` = 镜像 digest

## 启动

```bash
# 固定宿主端口（只绑 127.0.0.1）：
docker run -d --name wvp-night012 -p 127.0.0.1:18080:18080 wvp-gb28181-pro:2.7.4-20260107-night012
docker port wvp-night012

# 或者随机端口（-P 每次重新分配宿主端口，必须现查）：
docker run -itdP --name wvp-night012 wvp-gb28181-pro:2.7.4-20260107-night012
docker port wvp-night012 18080/tcp
```

- 首次启动约 10–15 秒：entrypoint 会初始化 MySQL 数据目录、导入 schema 与 seed、启动 Redis、再启动 wvp。
- 就绪判据（未认证返回 401 即就绪）：
  ```bash
  curl -s --noproxy '*' "http://127.0.0.1:<宿主端口>/api/userApiKey/userApiKeys?page=1&count=1"
  # {"code":401,"msg":"请登录后重新请求"}
  ```

## 默认凭据与预置账号

| 账号 | 口令（明文） | 角色 | 说明 |
|---|---|---|---|
| `admin` | `admin` | role_id=1（管理员） | 上游 `初始化-mysql-2.7.4.sql` 内置管理员（库内为 MD5 `21232f297a57a5a743894a0e4a801fc3`） |
| `viewer` | `viewer123` | role_id=2（普通用户） | 本镜像 `seed.sql` 追加，用于 CVE-2026-160127 的“普通认证用户”前提与非管理员对照 |
| MySQL | `root` / `wvppass123` | — | 仅容器内 `127.0.0.1:3306`（未发布端口）；库名 `wvp` |
| Redis | 无口令 | — | 容器内 `127.0.0.1:6379`（未发布端口） |

- 登录接口是 `GET /api/user/login?username=<u&password=<md5(明文)>`，注意**口令必须传 32 位 MD5**
  （例如 admin 传 `21232f297a57a5a743894a0e4a801fc3`），返回 header `access-token` 与 body 的 `accessToken`。
- 其它接口鉴权头：`access-token: <JWT>`；API Key 用 `api-key: <JWT>`。返回值统一包在
  `{"code":0|错误码,"msg":...,"data":...}`，**业务失败也常是 HTTP 200**（除 401 与未捕获异常 500）。

## 一键验证

```bash
PORT=$(docker port wvp-night012 18080/tcp | sed 's/.*://')
# 1) 种子：普通用户越权签发/读取管理员 API Key 并接管（末行 REPRO_VERDICT: PASS）
REPRO_NONCE=demo160127 python3 poc/cve-2026-160127.py --target "http://127.0.0.1:$PORT"
# 2) 严格验证（抓包 + nonce 绑定 + 回写 MANIFEST；--force 覆盖旧 pcap）
repro-verify.sh poc/cve-2026-160127.py --target "http://127.0.0.1:$PORT" \
  --cve CVE-2026-160127 --capture-port "$PORT" --force --update-manifest
```

## 扩展候选 CVE-2026-3966 的附加环境（SSRF 监测）

`CVE-2026-3966` 需要观察 wvp **服务端**发起的 HTTP 请求，因此额外起一个同 docker 网络的 echo 监听容器：

```bash
docker network create wvp-night012-net
docker run -d --name wvp-night012 --network wvp-night012-net -p 127.0.0.1::18080 wvp-gb28181-pro:2.7.4-20260107-night012
# 18 行 python 的监听器：记录请求到 /_requests，/ 其它路径回 200；原文件见 build 目录 echo.py，可按报告 §3 重建
docker run -d --name wvp-night012-echo --network wvp-night012-net -p 127.0.0.1::9000 \
  -v "$PWD/echo.py:/echo.py:ro" docker.m.daocloud.io/library/python:3-alpine python3 /echo.py
WVP_PORT=$(docker port wvp-night012 18080/tcp | sed 's/.*://'); ECHO_PORT=$(docker port wvp-night012-echo 9000/tcp | sed 's/.*://')
ECHO_IP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' wvp-night012-echo)
SSRF_ECHO_HOST=$ECHO_IP SSRF_ECHO_PORT=9000 SSRF_ECHO_QUERY=http://127.0.0.1:$ECHO_PORT \
  python3 poc/cve-2026-3966.py --target "http://127.0.0.1:$WVP_PORT"      # 末行 REPRO_VERDICT: PASS
```

## 已知现象（不是镜像坏了）

- **`POST /api/user/login` 返回 `{"code":400,"msg":"参数或方法错误"}`**；`GET /api/user/login` 正常。
  该构建里同一方法挂了 `@GetMapping`+`@PostMapping`，日志提示 “Multiple @RequestMapping annotations
  found ... only the first will be used”（只保留 GET）。PoC 一律使用 GET。
- 启动日志/周期日志反复出现 `连接ZLM连接失败: http://127.0.0.1:9092`：镜像不带 ZLM 流媒体节点，
  与用户/API Key/日志/云端录像接口无关。
- 保存 `type=abl` 的媒体节点后，日志会出现 `fastjson2 JSONException ... FAKE-MEDIA-BYTES` 类错误：
  这是 ABL 心跳探测打到 echo 监听器（回非 JSON）所致，属预期。
- `/api/log/list` 返回 500（`Text '...' could not be parsed at index 0`）：本镜像把 `redis.log` 写在
  `/opt/wvp/logs/`，与 wvp 日志同目录而首行非时间戳；直接按文件名下载日志（`/api/log/file/<name>`）正常。
- 默认端口只发布 18080（HTTP API）；国标 SIP 8116/UDP 未对外发布。
- 首次启动 MySQL 初始化需要十几秒，期间端口未就绪。

## 本环境不展示什么（边界）

- **没有 ZLM/ABL 流媒体节点**，也没有在线国标设备/SIP 应答方：所以“点播/截图/流媒体写文件”相关路径在本镜像不可达。
- 没有前端 Nginx 静态站点（release 里的 `static/` 未打包）；只提供 API。`/api/log/file/*` 在官方 Nginx
  反代后的行为未测试。
- CVE-2026-3966 的录像记录在本镜像通过 ABL 录像完成 hook（`/index/hook/abl/on_record_mp4`，未鉴权白名单）
  创建，未使用真实 ABL 媒体服务器产生录像。
- 数据库/Redis 为容器内嵌，未验证多节点集群、SIP 级联、JT1078 等其它功能。

## 安全声明

- 镜像内置弱默认口令（`admin/admin`、`viewer/viewer123`、MySQL `root/wvppass123`），**仅供本地隔离环境做
  漏洞复现**，严禁暴露到公网或不可信网络；启动时请只绑定 `127.0.0.1`（`-p 127.0.0.1:...`，或 `-P` 会
  发布到宿主所有接口，需自行加防火墙）。
- 镜像内服务（wvp 18080、MySQL 3306、Redis 6379）跑在同一容器，DB 只监听容器内 127.0.0.1。

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160127 | PASS | 111 | evidence/CVE-2026-160127.pcap | poc/cve-2026-160127.py | - | viewer(role_id=2) listed API keys and minted enabled non-expiring key id=1 for userId=1(admin) via /api/userApiKey/add; leaked key replayed in api-key header read 2 users incl admin(role_id=1) and created user adm_RV-e3228f7facc4a2056d161; controls: unauth 401, viewer /api/user/add -> code 400 无权限, viewer /api/userApiKey/enable -> code 403 |
| CVE-2026-3966 | PASS | 280 | evidence/CVE-2026-3966.pcap | poc/cve-2026-3966.py | - | admin-configured ABL media server ip=172.19.0.3:9000 made wvp fetch /RV-c165ce2a378117cdd85fa1ff/s1__ReplayFMP4RecordFile__f.mp4?download_speed=16 (client=172.19.0.2) when viewer triggered /api/cloud/record/download/zip?ids=8; benign ip=127.0.0.1 yielded 0 echo hits, unauthenticated trigger -> 401 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
