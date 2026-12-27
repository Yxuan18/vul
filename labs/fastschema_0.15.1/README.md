# FastSchema 0.15.1 漏洞复现交付

本目录是交付根目录：一个 FastSchema **0.15.1**（Go BaaS，官方 release 静态二进制）的单容器
漏洞复现镜像（`role=repro`），以及种子 `CVE-2026-160098` 与 4 条同产品关键词扩展候选
（`CVE-2026-160097`、`CVE-2026-72584`、`CVE-2026-72583`、`CVE-2026-72582`）的 PoC、
抓包证据与复现报告（5 条均 PASS）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、瘦身审计、5 条 CVE 条目、nonce、PCAP 绑定）
- 复现报告：`REPORT-CVE-2026-160098.md`、`REPORT-CVE-2026-160097.md`、`REPORT-CVE-2026-72583.md`、
  `REPORT-CVE-2026-72584.md`、`REPORT-CVE-2026-72582.md`
- PoC：`poc/cve-2026-160098.py`、`poc/cve-2026-160097.py`、`poc/cve-2026-72583.py`、
  `poc/cve-2026-72584.py`、`poc/cve-2026-72582.py`
- 证据：`evidence/<CVE>.pcap`（5 个）、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160098-nvd-candidates.md`；检索原始 JSON 归档在兄弟目录
  `../fastschema_0.15.1_build/work/nvd-search-CVE-2026-160098.json`（非交付物，原 `work/` 由
  `clean-delivery.sh` 归档）

## 漏洞一句话

- **CVE-2026-160098**（种子，CVSS 8.1 HIGH）：`services/auth/auth.go GetPermission()` 按数据库顺序
  返回第一条匹配权限；当宽通配 `api.content.*=allow` 排在显式 `api.content.user.*=deny` 之前时，
  允许记录先被命中，显式拒绝被绕过（低权用户可读取 user 列表与管理员详情）。v0.15.2
  （`d98a885`）改为最具体权限（按资源长度）胜出。
- **CVE-2026-160097**（5.4）：通配权限匹配把 `.*` 去掉后做无点边界前缀比较，`api.content.exam.*`
  误匹配 `api.content.exam_answer.*`，低权用户可越权读取相似前缀的其它 schema 数据；修复后要求
  `resource == parent || HasPrefix(resource, parent+".")`（`a1d776f0dcf3` + `d98a885`）。
- **CVE-2026-72583**（5.4）：文件上传走 `FileService.Upload → Disk.Put` 未调用 `IsAllowedMime`
  （仅 `PutMultipart` 有）；带 `<?xml` 的 SVG 被 `http.DetectContentType` 嗅探为
  `text/xml; charset=utf-8`（允许列表内）并保留 `.svg` 扩展名，公开静态盘 `/files` 以
  `image/svg+xml` 原样返回 `<script>`，形成存储型 XSS。v0.15.2（`2104e02488dd`）拒绝页面型内容并
  中和静态响应中的活动内容。
- **CVE-2026-72584**（7.4）：`pkg/auth/local.go verifyOTPSession()` 对 OTP 尝试次数（默认上限 3）的
  读-判-写非原子且无锁，并发错误 OTP 校验互相覆盖计数，绕过尝试上限。v0.15.2（`70b831359f99`
  + `448e66c26f98`）改为原子计数并限流。
- **CVE-2026-72582**（7.5）：`sendOTPEmail()` 的 goroutine 在响应发出后仍使用请求 `fs.Context`；
  SMTP 发送失败分支调用 `c.Logger()` → `Context.TraceID()` → `fiber.Ctx.Locals()`，对已回收的
  `fasthttp.RequestCtx` 解引用触发 nil 指针 panic（SIGSEGV，进程 exit 2）。在
  `verification_method=otp` + 会返回错误的 SMTP 配置下，未认证单次 `POST /api/auth/local/recover`
  即可打挂服务。v0.15.2（`a273c165a22d`）在 goroutine 外取 logger。

## 镜像

- 交付镜像 tag：`fastschema:0.15.1-day044`
- digest：`sha256:889b7a0941069d69c37a5f4a40b468bdde75280a36de57838d5b1ecffc7d1585`
- 大小：55,422,181 字节（瘦身前 baseline `fastschema:0.15.1-day044-before` 为 64,125,542 字节，
  保留在本机仅用于审计；`profile=repro-rebuild`，methods：`multi-stage-build`、
  `scratch-runtime-base`、`official-static-release-binary`、`ca-certificates-only`、
  `baked-setup-sqlite-data`、`single-layer-chown-copy`）
- 来源/构成：上游官方 v0.15.1 Linux amd64 发布二进制（`fastschema_0.15.1_linux_amd64.zip`，zip
  sha256 `a2543e052056798e1b6f189bdbcd0e8a9e1fbc7cc83f0940aa3ddc97c93ad14f`；二进制 sha256
  `582c6b3dd70a8ae62d5ef6f8d513178eb6121064e28181fcc0914f90c1e5c10e`，静态链接；未修改应用代码）。
  多阶段构建：prep 阶段（alpine:3 + ca-certificates）在构建期执行 `fastschema setup` 生成
  `/fastschema/data/fastschema.db`（预置 Admin/User/Guest 角色与 admin 账户）；runtime 阶段
  `FROM scratch`，只保留静态二进制、CA 证书、最小 `/etc/passwd`/`/etc/group`、`/tmp` 与已初始化的
  `/fastschema/data`，以 UID/GID 65532 运行。
- 构建材料与日志归档在兄弟目录 `/home/wsl/chat/fastschema_0.15.1_build/`（含 Dockerfile、
  v0.15.1/v0.15.2 源码与 release zip、SMTP sink 脚本；不在交付目录内）。

### 容器内服务与配置

| 项 | 值 |
|---|---|
| 端口 | 容器内 `8000/tcp`（`APP_PORT=8000`） |
| 启动命令 | `/fastschema/fastschema start /fastschema` |
| 运行用户 | `fastschema`（UID/GID 65532，非 root） |
| 数据 | SQLite `/fastschema/data/fastschema.db`；公开静态盘 `/fastschema/data/public`（HTTP `/files/<path>`） |
| 认证 | 本地 provider；镜像预置 lab 管理员 `admin` / `admin@example.com` / `FastSchema-Lab-2026!` |
| 接口 | `/api/auth/local/*`、内容 API `/api/content/:schema`、文件上传 `/api/file/upload`、`/api/config/brand` |

## 导入镜像

```bash
# tar 位于交付目录之外的外部目录（本机为 /home/wsl/chat/docker_tar/，
# 文件名 fastschema_0.15.1_day044.tar），不在交付目录内；校验和以 MANIFEST.json 的
# image.tar_sha256 / image.tar_bytes 为准（无伴生 .sha256 文件）：
cd /home/wsl/chat/docker_tar
sha256sum fastschema_0.15.1_day044.tar   # 94c11da41c8f3e78f3ee891674e8f601d76da3741beab7c6db53b9bf33fa42ad, 55464960 bytes
docker load -i fastschema_0.15.1_day044.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.15\.1-day044$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name fastschema-day044 -p 127.0.0.1:18044:8000 fastschema:0.15.1-day044
# 约 1 秒内就绪
curl -sS --noproxy '*' http://127.0.0.1:18044/api/config/brand
# {"data":{"name":"FastSchema","description":"","logo":"","favicon":""}}
```

### OTP 相关候选（72584 / 72582）的环境

```bash
docker run -d --name fastschema-day044-otp -p 127.0.0.1:18045:8000 \
  -e AUTH_OTP_ENABLED=true \
  -e 'AUTH={"providers":{"local":{"verification_method":"otp"}}}' \
  -e 'MAIL={"sender_name":"FS","sender_mail":"no-reply@example.com","default_client":"smtp","clients":[{"name":"smtp","driver":"smtp","host":"127.0.0.1","port":2526}]}' \
  fastschema:0.15.1-day044
```

- **CVE-2026-72584**：`MAIL` 需指向可达的 SMTP（本实验用本地 sink sidecar，见
  `REPORT-CVE-2026-72584.md` §3；否则发送失败会触发 CVE-2026-72582 的 panic，干扰 OTP 计数复现）。
- **CVE-2026-72582**：`MAIL` 指向未监听端口（上例 `127.0.0.1:2526`），单次有效邮箱的 recover 后服务
  约 0.1 秒内 panic exit 2；**每次重跑前需 `docker rm -f` 并新建容器**（PoC 会打挂进程）。

## 复现验证

- PoC 均读取环境变量 `REPRO_NONCE` 并写入请求 `X-Repro-Nonce` 头；逐条完整抓包/校验/归档步骤见各自
  报告 §4。
- 交付抓包所用端口与 nonce（见 `evidence/MAP.tsv`；端口可换成任意空闲 loopback 端口）：

| CVE | 端口 | nonce |
|---|---|---|
| CVE-2026-160098 | 18044 | RV-df6dd768fb9ac22ea2c0a8e6 |
| CVE-2026-160097 | 18044 | RV-ce3162d8345c4ce4abf991ee |
| CVE-2026-72583 | 18044 | RV-b87412a847134f09ce31383e |
| CVE-2026-72584 | 18045 | RV-2b4c7a6e0e31266920094dfe |
| CVE-2026-72582 | 18147 | RV-9240b3838ae16ab335357dbc |

- 门禁记录（本机已通过）：`SLIM_AUDIT: PASS`、`EXPORT_IMAGE: PASS`、`CLEAN_DELIVERY: PASS`；动态
  验证由 `repro-verify.sh` 完成（每条 CVE 均 `REPRO_VERIFY: PASS`）。
- 扩展检索：关键词 `fastschema`，通道 `api+cveorg`（NVD API + CVE.org）；NVD 网页搜索未解析出结果，
  已降级 NVD API keywordSearch / CVE.org 补全 CPE（详见候选文档与 `../fastschema_0.15.1_build/work/nvd-search-CVE-2026-160098.json`）；
  命中 5 条、候选 4 条全部 selected 并逐条复现 PASS（无跳过）。

## 已知现象（预期行为，不是镜像坏了）

- scratch 镜像无 shell、无包管理器、无 curl；容器内不能执行命令排障，请在宿主访问 HTTP 或用
  `docker logs` 查看服务日志。
- 容器刚启动约 1 秒内可能尚未监听；轮询 `GET /api/config/brand` 直到 200。
- 文件上传响应返回的 URL 形如 `/files/files/...`，实际公开访问路径是 `/files/<path>`（见
  `REPORT-CVE-2026-72583.md`）。
- CVE-2026-72582 触发后服务退出且不会自动重启；重跑前必须重建容器。
- CVE-2026-72584 并发批中偶发 1 个 HTTP 500（SQLite 并发写冲突），其余请求仍绕过 429，报告已如实
  记录。

## 本环境不展示什么

- 未构建 v0.15.2 对照镜像实跑；修复依据为上游提交 diff（`d98a885`、`a1d776f0dcf3`、`2104e02488dd`、
  `70b831359f99`/`448e66c26f98`、`a273c165a22d`）。
- 不演示真实浏览器执行 XSS（72583 PoC 证明 `Content-Type: image/svg+xml` 下返回原始 `<script>` 且无
  `Content-Disposition`/CSP/nosniff）；不演示真实 SMTP 外发（用本地 sink 或失败端口替代）。
- 未覆盖其它在 goroutine 中使用请求 context 的端点（`activate/send`、`otp/request` 等）、OTP 无密码
  登录路径（`pkg/auth/otp_provider.go`）以及容器逃逸。
- 漏洞复现全部通过本地回环 HTTP 完成，不涉及真实公网目标。

## 安全声明

本镜像仅用于本地漏洞复现与教学研究。镜像内置已知 lab 管理员弱口令（`admin@example.com` /
`FastSchema-Lab-2026!`）并开放 API，72582 环境还配置了会失败的外发 SMTP；**弱默认口令与实验配置
严禁暴露到公网或不可信网络**，务必只以 `-p 127.0.0.1:<port>:8000` 发布端口；测试完成后用
`docker rm -f` 清理容器。不要把任何真实凭据或生产数据放入本镜像。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160098 | PASS | 178 | evidence/CVE-2026-160098.pcap | poc/cve-2026-160098.py | REPORT-CVE-2026-160098.md | allow-first role DB order ['api.content.*=allow', 'api.content.user.*=deny']: user allowuserc0a8e624392623f8920 GET /api/content/user HTTP 200 (user list incl admin@example.com exposed; admin detail HTTP 200 email=admin@example.com); identical deny-first role order ['api.content.user.*=deny', 'api.content.*=allow']: user denyuserc0a8e624392623f8920 GET /api/content/user HTTP 403; controls: anonymous HTTP 401, /api/role HTTP 403, /api/content/role HTTP 200 |
| CVE-2026-160097 | PASS | 166 | evidence/CVE-2026-160097.pcap | poc/cve-2026-160097.py | REPORT-CVE-2026-160097.md | role permission [api.content.examf991ee245916274207e.*=allow]; user examuserf991ee245916274207e GET /api/content/examf991ee245916274207e_answer HTTP 200 leaked title=SECRET-ANSWER-f991ee245916274207e; detail HTTP 200 title=SECRET-ANSWER-f991ee245916274207e; controls: own exam HTTP 200, other schema HTTP 403, anonymous HTTP 401, /api/role HTTP 403 |
| CVE-2026-72583 | PASS | 160 | evidence/CVE-2026-72583.pcap | poc/cve-2026-72583.py | REPORT-CVE-2026-72583.md | low-priv uploader uploader31383e2461303673cf1 (only api.file.upload allow) uploaded xss31383e2461303673cf1.svg (sniffed type=text/xml; charset=utf-8) HTTP 200; anonymous GET /files/2026/12/1798344766601906_xss31383e2461303673cf1.svg HTTP 200 Content-Type=image/svg+xml with raw <script>alert("XSS-31383e2461303673cf1")</script>, no attachment/CSP/nosniff; controls: anonymous upload HTTP 401, no-perm user HTTP 403, PNG control HTTP 200 |
| CVE-2026-72584 | PASS | 397 | evidence/CVE-2026-72584.pcap | poc/cve-2026-72584.py | REPORT-CVE-2026-72584.md | sequential control: 3 wrong OTPs -> [422, 422, 422], next -> HTTP 429 max attempts; trigger: 24 concurrent wrong OTP checks -> {422: 24} (no 429/lockout), plus 2 sequential 422 before stop HTTP 429; session 01a2b5b4-5e7c-7a5c-9e51-37029c1aaede accepted 26 wrong guesses (limit 3) |
| CVE-2026-72582 | PASS | 62 | evidence/CVE-2026-72582.pcap | poc/cve-2026-72582.py | REPORT-CVE-2026-72582.md | control invalid email HTTP 422 + health HTTP 200; single unauthenticated POST /api/auth/local/recover valid email HTTP 200 (session_id=01a2b5b7-2cd2-7091-baec-ab8e80858799); service died after 105ms (health HTTP 0, then [0, 0, 0]) due to sendOTPEmail goroutine nil-context panic |

总计 5 条：PASS=5 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
