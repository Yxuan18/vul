# treg (tools-registry) 0.27.0 —— CVE-2026-159510 漏洞复现环境

本目录是一个 **最小复现镜像 + 漏洞复现交付** 项目：treg（PyPI `tools-registry`，仓库
`superdesigndev/treg`）0.27.0 的 `POST /run` 参数注入/deny 绕过漏洞（CVE-2026-159510）。
每条漏洞的结论写在 `REPORT-CVE-<id>.md`；本 README 只做索引导航与使用说明。

## 交付物

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、tar 校验和、瘦身审计、CVE 条目与证据绑定） |
| `REPORT-CVE-2026-159510.md` | 种子漏洞复现报告（复现结果：PASS） |
| `poc/cve-2026-159510.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT: ...`） |
| `evidence/CVE-2026-159510.pcap` | 本次验证运行的真实抓包（含本次 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与抓包元数据 |
| `docs/CVE-2026-159510-nvd-candidates.md` | 扩展检索（NVD + CVE.org）候选文档 |

## 镜像与外部 tar（tar 不在本交付目录内）

- 镜像名：`treg:0.27.0`（构建时也打了带内部前缀的镜像名；本目录文档不写该前缀字面量）
- 镜像 digest：`sha256:204c41556f26eda91b7c63cfe8512974291b39419966ff0c40483d43de081db5`
- 镜像 tar 放在**交付目录之外**的外部 tar 目录（交付人提供的自定义目录，默认与项目同级的
  `<项目>_artifacts`）。导入与校验：

```bash
# 在外部 tar 目录里自发现 tar（文件名不写进文档，校验和以 MANIFEST.json 为准）
docker load -i <外部tar目录>/*.tar
docker images | grep treg          # 确认导入的镜像名/标签 treg:0.27.0
# 校验和（与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对比）：
sha256sum <外部tar目录>/*.tar   # 09abded4bb9fb8182f9ce2dd58c8e979fbebb299f23b62c3f3b7c811953269d6
stat -c %s <外部tar目录>/*.tar  # 332299264
```

## 启动与端口

```bash
docker run -d --name treg-159510-exp -P treg:0.27.0     # -P 每次重新分配宿主端口
docker port treg-159510-exp 18790/tcp                   # 现查宿主端口，不要假设
# 访问宿主端口时记得 --noproxy '*'（本机有全局代理会劫持 127.0.0.1 流量）
curl --noproxy '*' http://127.0.0.1:<HOST_PORT>/openapi.json | head -c 200
```

- 容器内服务端口固定 `18790/tcp`（`PORT=18790`），进程以非 root 用户 `treg`（uid 999）运行。
- 容器首次启动会先跑 alembic 迁移（约 10–30 秒）建 SQLite 库 `/data/treg.db`，然后才监听端口；
  在此之前访问会看到 `Connection reset by peer`，等日志出现 `Application startup complete` 即可。
- 重复使用同一个容器会复用 `/data/treg.db`；要干净环境就 `docker rm -f` 后重起。

## 账号与默认配置

- 无预置账号/口令。数据库为空时用 `POST /users {"email":"you@example.com"}` 自助注册（返回
  `token`，请求时放 `X-Treg-Token` 头）；该 door 默认开启、不需要邮件验证。
- 镜像内环境变量（写在 Dockerfile，都是**复现用演示值**，不要用于真实部署）：
  `TREG_DATABASE_URL=sqlite+aiosqlite:////data/treg.db`、`TREG_SECRET_KEY=<演示用 Fernet key>`、
  `TREG_PUBLIC_URL=http://127.0.0.1:18790`、`TREG_TELEMETRY=0`、`PORT=18790`。
- 也可用 `docker run -e TREG_SECRET_KEY=<你自己的key> ...` 覆盖。

## 一键验证

```bash
python3 poc/cve-2026-159510.py --target http://127.0.0.1:<HOST_PORT>
# 末行应为：REPRO_VERDICT: PASS ...   （约 1–2 秒）
```

PoC 会：注册一个新账号（邮箱带本次 nonce 标签，可重复运行）→ 注册 `gh` 与 `shell-tool` 两个工具 →
对照 A（`POST /tools/gh/grant` 被 catalog deny 规则 403 拒绝）→ 对照 B（`POST /run` 用 `sh` 被 422
允许表拒绝）→ 触发 1（`POST /run` 执行 `gh alias set`）→ 触发 2（`POST /run` 执行 alias，stdout 打印
`uid=999(treg) ...`）。

完整带抓包验证（会生成 `evidence/CVE-2026-159510.pcap` 并回写 MANIFEST）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159510.py \
     --target http://127.0.0.1:<HOST_PORT> --cve CVE-2026-159510 \
     --capture-port <HOST_PORT> --update-manifest
```

## 镜像瘦身审计摘要（`MANIFEST.json` 的 `image.slimming`）

- `profile`: `repro-rebuild`（repro 镜像允许重建瘦身；非固件镜像，无原厂 rootfs 约束）
- `before_bytes`: 428199729（基线镜像）→ `after_bytes`: 321375482（最终镜像），约 -25%
- `methods`: `multi-stage-build`、`slim-base`、`drop-pip`、`drop-unused-optional-deps-numpy-pillow-obstore`、
  `drop-doc-man-locale`、`drop-python-test-dirs`、`no-pycache`、`drop-curl-from-final`
- `verified_digest`: `sha256:204c41556f26eda91b7c63cfe8512974291b39419966ff0c40483d43de081db5`（= 最终镜像 digest，
  瘦身后重新跑过 `repro-verify.sh`）

## 已知现象（不是坏了）

- **启动慢**：首次启动要跑完全部 alembic 迁移（约 10–30 秒），期间端口拒绝连接。
- **镜像被裁剪**：为瘦身删掉了 `numpy`、`Pillow`、`obstore` 以及 pip/文档/python 测试目录。treg 的
  `find` 索引、图片上传重绘、媒体存储（对象存储）相关端点在**本镜像中不可用**；本漏洞路径和账号/技能/工具/grant/run
  接口不受影响（已实测）。需要完整功能请用未裁剪的基线镜像重建。
- **只装了 `gh` 一个 catalog CLI**：其余 catalog CLI（doppler、infisical、stripe、fly、turso…）未安装，
  对它们 `POST /run` 会返回 422「CLI 'xxx' is not installed on the treg server」。
- **`/health` 返回 401**：未带凭据的健康端点不是匿名可读的；用 `/openapi.json` 或 PoC 探活。
- **`TREG_SECRET_KEY` 是演示值**：容器重建后 secrets 才能保持一致；生产请改成自己的值。
- `gh` 可能打印「not logged into any GitHub hosts」之类到 stderr（取决于命令），不影响 `alias set` 与 alias 执行。

## 安全声明

- 本镜像是**漏洞复现环境**，默认 `-P` 会把端口发布到宿主所有接口；SQLite 无口令、`/run` 可执行服务端命令。
  **严禁暴露到公网或不可信网络**，只在隔离的本地实验环境中运行，用完 `docker rm -f treg-159510-exp`。
- 请勿把本镜像或其演示用 `TREG_SECRET_KEY` 用于任何真实部署。

## 这个环境不展示什么（边界）

- 只验证了 0.27.0 上经 `gh`（catalog 白名单 CLI）的绕过链；公告里点名的 `doppler run`、`infisical run`、
  `fly`/`turso auth token` 等其它 deny 子命令没有实测（需要供应商 token 或只是 token 泄露面）。
- 复现用 SQLite + 单进程，没有 Postgres、反向代理、邮件验证、团队邀请流程；账号是自助注册的 owner（member+）。
- 没有覆盖 0.27.0 之前的所有版本；0.28.0 的修复已通过 PyPI wheel 静态确认（`/run` 返回 503），未在镜像里跑 0.28.0。
- 扩展检索（NVD + CVE.org，关键词 `treg`）命中 2 条、唯一候选 `CVE-2013-10057` 因无 CPE 且为无关产品被跳过，
  `selected=0`，因此没有扩展候选的复现结果；详见 `docs/CVE-2026-159510-nvd-candidates.md`。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159510 | PASS | 82 | evidence/CVE-2026-159510.pcap | poc/cve-2026-159510.py | REPORT-CVE-2026-159510.md | treg 0.27.0 POST /run bypasses catalog CLI deny patterns: /tools/gh/grant denied `gh alias set` (HTTP 403 catalog deny), /run executed it (HTTP 200) and ran `id` as the treg server user -> uid=999(treg) gid=999(treg) (nonce=RV-950ad448e0af0bd97eb056cc) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
