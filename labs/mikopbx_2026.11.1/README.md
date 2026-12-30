# MikoPBX 2026.11.1 —— 漏洞复现交付（CVE-2026-160790）

最小复现镜像（`role=repro`）：基于官方 MikoPBX 2026.11.1 Docker 发行版（`mikopbx/mikopbx:2026.11.1-amd64`，
2026-12-16 构建；Asterisk 22.12.0 / PHP 8.4.28 / Phalcon 5 / nginx 1.31.11+lua / redis）。
镜像内保留官方默认初始化流程与默认配置（未改动漏洞相关的任何 nginx 配置或数据库）：
容器启动时生成 `/cf/conf/mikopbx.db`、`/storage/usbdisk1/mikopbx/media/...`、nginx 虚拟主机配置。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160790 | PASS | 276 | evidence/CVE-2026-160790.pcap | poc/cve-2026-160790.py | REPORT-CVE-2026-160790.md | 未认证 GET /pbxcore/api/cdr/v2/playback?view=<gsub 重组> 读得 /etc/passwd(86B) 与 /cf/conf/mikopbx.db(667648B, SQLite magic SQLite format 3)；对照：朴素..穿越/直连.db/前缀外均被444拒绝 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 漏洞条目

| CVE | 简述 | 报告 |
|---|---|---|
| CVE-2026-160790（种子） | 未认证 `/pbxcore/api/cdr/v2/playback` 路径穿越（nginx Lua 在校验后用 `string.gsub(path,$document_root,"")` 删掉 document root，重组 `..` 与 `.db` 扩展名）→ 读 `/etc/passwd` 与 `/cf/conf/mikopbx.db` | `REPORT-CVE-2026-160790.md` |

扩展检索记录：`docs/CVE-2026-160790-nvd-candidates.md`（NVD 不可达，通道 `cveorg`，关键词 `mikopbx`，
命中 5 / 候选 4 / 已选 0；候选均为 version-mismatch 或 other-product，本轮未复现任何候选）。

## 镜像与 tar

- 镜像：`mikopbx:2026.11.1`（digest `sha256:91bc3e2d66be62a5eb5dbc7726527c9908c29d29ec03cf59dc51fff84997aacf`，
  391,597,980 字节）
- 外部 tar：位于交付目录之外的 `/home/wsl/chat/docker_tar/`（按 `*.tar` 自发现，不写文件名；sha256 /
  字节数以 `MANIFEST.json` 的 `tar_sha256`（`42edde936debb963382c795194fe3dcac9f14d9be92ce8b501d077b015dedb69`）
  / `tar_bytes`（398,849,536）为准，可用 `sha256sum /home/wsl/chat/docker_tar/*.tar` 对比）
- 导入与启动：

```bash
docker load -i <外部 tar 目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':2026.11.1$' | head -1)

# 启动（-P 随机宿主端口，每次重建都会重新分配，务必 docker port 现查）
docker run -itdP --name mikopbx-repro "$IMG"
docker port mikopbx-repro          # 80/tcp 与 443/tcp -> 宿主端口
docker logs -f mikopbx-repro       # 约 50s 后出现 "All services are fully loaded" 横幅
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:<宿主 80 端口>/"   # 200
```

- 启动约 50 秒（`ContainerEntrypoint.php` 依次初始化 DB、redis、beanstalkd、fail2ban、Asterisk 配置、
  nginx、monit）。启动完成前端口无响应属正常现象。
- 默认网页凭据：`admin` / `admin`（官方默认；可用环境变量按官方文档覆盖，本复现未使用凭据）。
- 一键验证（PoC 自带 4 个对照 + 2 个触发，不依赖抓包）：

```bash
REPRO_NONCE=manual python3 poc/cve-2026-160790.py --target "http://127.0.0.1:<宿主 80 端口>"
```

预期输出 6 行 `[PASS]`，末行 `REPRO_VERDICT: PASS ...`；关键看
“触发：gsub 重组穿越读 /etc/passwd: HTTP 200 ... first='root:x:0:0:...'” 与
“触发：gsub 重组 .db 扩展名读 /cf/conf/mikopbx.db: HTTP 200 ... magic=b'SQLite format 3\x00'”。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：`417312387`（官方 `mikopbx/mikopbx:2026.11.1-amd64` 解压后镜像大小）
- after_bytes：`391597980`（交付镜像，`docker image inspect` 实测）
- methods：`multi-stage-flatten-official-rootfs`、`scratch-single-layer-copy`、
  `drop-docs-locales-console-tools`、`drop-debug-extension-sanitizer-libs`
- 做法：多阶段构建 `FROM 官方镜像 AS base` 删除非运行时内容后 `FROM scratch` + `COPY --from=base / /`
  扁平化为单层；删除项仅限文档/locale/console 工具/调试扩展/编译器运行时库（terminfo、mc、hwdata、
  keymaps、consolefonts、consoletrans、unimaps、nano、wordlists、zoneinfo/right|posix、lib64/locale、
  texi2any、7z/7zz/mc/htop/rsync、xdebug.so、libasan/libtsan/libisl/libbfd、www 下 `*.md/*.map`）。
  应用二进制、`/usr/www`、nginx 配置（含漏洞 location）与默认 DB 均未改动。
- 瘦身后已重新做 `verify-image`（PASS）与 `repro-verify`（PASS），`slimming.verified_digest` 与
  `image.digest` 相同。

## 已知现象

- 首次启动约 50 秒才有 HTTP 响应；此前 `curl` 得到连接失败。
- 启动日志里 `VOLUME PERMISSION ISSUES DETECTED ... /storage (Data storage) - directory does not exist`
  是官方默认镜像在无挂载卷时的正常提示，不影响启动（容器内会自建 `/storage`）。
- 正常启动横幅会打印默认凭据 `admin` / `admin`（官方行为）。
- 被 nginx `return 444` 拒绝的请求（朴素 `..`、直连 `.db`、前缀外路径）客户端看到的是
  “连接被关闭、无响应”，不是 HTTP 4xx，这是官方配置里的 `return 444` 行为。
- `view` 参数里必须含 `/`，否则 `set_by_lua $filename` 会在 `string.find(path,"/")` 对 nil 做算术报 500
  （与本漏洞无关的官方行为）。

## 安全声明

- 本镜像为漏洞复现用途：默认网页口令弱（`admin`/`admin`），且存在未认证任意文件读取（`/etc/passwd`、
  `/cf/conf/mikopbx.db` 等）。`docker run -P` 会把 80/443 发布到宿主**所有接口**；严禁暴露到公网或
  不可信网络，仅在本机/隔离实验网使用，实验结束 `docker rm -f mikopbx-repro` 并删除导入的镜像/ tar。
- 容器内数据均为镜像自带默认测试数据（默认 DB、默认提示音），不含任何真实凭据。

## 这个环境不展示什么（边界）

- 只在 2026.11.1 上验证；未建立上游修复版（2026-12-23 commit `8ff1d52a1d`）对照镜像。
- 认证门槛：该 location 配置了 `session_check_required=1`，但 `unified-security.lua` 只在
  `firewall_enabled and not whitelisted` 时要求 JWT。默认 Docker 安装的 Redis 白名单包含
  `127.0.0.1`、`::1`、docker 桥接网段（`172.17.0.0/16`）；本环境只能从 172.17.0.1（被白名单覆盖）
  访问端口，**未实测非白名单源 IP 的情形**（按代码应被 403 拒绝）。即本环境展示的是“本机/同一网段
  白名单内的未认证读取”。
- 未验证 HTTPS 443 入口（配置理论上与 80 等价，本轮未测）。
- 未测试 `token` 模式的 `/pbxcore/api/v3/cdr:*` 接口，也未测试 S3/自定义存储配置。
- 本镜像为官方 Docker 发行版的重建瘦身版（`role=repro`），不是固件/整机仿真镜像。
