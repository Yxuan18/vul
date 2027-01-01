# imagemagick-webui 1.1.9 漏洞复现环境（CVE-2026-163630）

本目录是 **imagemagick-webui v1.1.9**（上游 `PrzemekSkw/imagemagick-webui` tag `v1.1.9`，
commit `457b79d2d4cae0d27977ddb28843f99bc15434a8`，见 `REPORT-CVE-2026-163630.md`）的单容器 Docker
复现环境 + 证据链，用于复现 **CVE-2026-163630**（默认公开的 `jwt_secret` 未更换 → 可用 HS256
伪造任意用户的登录令牌，未认证冒充其读写/删除图片，即使 `REQUIRE_LOGIN=true`）。

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、CVE 条目、证据哈希、tar 校验和、瘦身审计） |
| `REPORT-CVE-2026-163630.md` | 漏洞复现报告（结论、对照、证据、边界） |
| `poc/cve-2026-163630.py` | 单文件可独立运行的 PoC（仅标准库） |
| `evidence/CVE-2026-163630.pcap` | 本次验证运行的真实抓包 |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据哈希与抓包溯源 |
| `docs/CVE-2026-163630-nvd-candidates.md` | 扩展候选检索记录（NVD + CVE.org；唯一入选候选 CVE-2026-163631 是队列种子，跳过未复现） |

镜像 tar **不在本目录内**，放在交付目录之外的外部 tar 目录（本轮 `/home/wsl/chat/docker_tar/`，
文件名以 `*.tar` 自发现）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`
为准（`sha256sum *.tar` 与 `stat -c%s` 对照）。

## 导入镜像并启动

```bash
# 1) 导入镜像（在外部 tar 所在目录执行；用 sha256/bytes 与 MANIFEST 核对是哪个 tar）
docker load -i *.tar
docker images | grep imagemagick-webui     # 看到 imagemagick-webui:1.1.9

# 2) 建议只绑 127.0.0.1（-P 每次都会重新分配宿主端口，用 docker port 现查）
docker run -d --name imw-lab -p 127.0.0.1:18080:8000 imagemagick-webui:1.1.9
docker port imw-lab                         # 8000/tcp -> 127.0.0.1:18080

# 3) 等 5–15 秒（首次启动建库/建表/seed），/health 返回 200 即就绪
curl -s --noproxy '*' http://127.0.0.1:18080/health
curl -s --noproxy '*' http://127.0.0.1:18080/health/config    # require_login=true
```

镜像 digest（`docker image inspect imagemagick-webui:1.1.9 --format '{{.Id}}'`）：
`sha256:9bcc1bfff04697154efb7fc980ec59d5ab6ffaf67a784268ac035797f9a15fe8`
（与 `MANIFEST.json` 的 `image.digest` / `cves[].verified_on` 一致）。

## 默认凭据与默认配置（漏洞前提）

镜像内环境变量沿用上游 v1.1.9 `docker-compose.yml` / `docker-compose.example.yml` 的默认值：

- `JWT_SECRET=CHANGE_THIS_jwt_secret_production_xyz789`（**公开默认值，漏洞根因**）
- `REQUIRE_LOGIN=true`、`ALLOW_REGISTRATION=true`
- 数据库：PostgreSQL 本机 `imagemagick` / `imagemagick`（库 `imagemagick`），Redis 本机无口令
- 预置 victim 账号：`victim@im-webui.lab` / `V1ctim#Photo2024`（仅演示；名下有一张私有图片
  `victim-secret-photo.png`，内嵌标记 `VICTIM-SECRET-PHOTO-MARKER-7c1e`）

## 一键验证

```bash
# 对照：未认证访问图片 API 被拒（401）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/api/images/

# 触发：跑 PoC（用公开默认 jwt_secret 伪造 sub=1 的 HS256 令牌，冒充 victim 读写删图片）
python3 poc/cve-2026-163630.py --target http://127.0.0.1:18080
# 末行应为：REPRO_VERDICT: PASS ...
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（多阶段构建：builder 阶段装编译依赖并把 Python 依赖装进 venv，
  runtime 阶段只复制 venv；`--no-install-recommends`、同层清 apt lists/doc/man/info；
  `pip --no-cache-dir`；去掉仅复现不需要的 AI 依赖 rembg/onnxruntime/pymatting/scipy、
  未使用的 Wand、测试与文档；不打包 Next.js 前端）
- before/after 字节数与 methods：见 `MANIFEST.json` 的 `image.slimming`（由 `slim-audit.sh`
  实测写入）。

## 扩展检索（NVD / CVE.org）

- 关键词 `imagemagick-webui`（来源：种子 CPE），通道 `api+cveorg`，found=2、selected=1、无筛选降级；详见 `docs/CVE-2026-163630-nvd-candidates.md`。
- 唯一入选候选 `CVE-2026-163631` 在开工前认领时返回 `QUEUE_SEED_CVE`（它本身是本轮队列种子 rank 25，由队列调度单独派发），按要求**跳过、未复现**；本目录不创建其任何文件。

## 已知现象

- 健康检查路径是 `/health`（上游 `health` 路由没有 `/api` 前缀），`/api/health` 会返回 404；
  这是正常现象，不要误判为服务未就绪。
- 首次启动约 5–15 秒（PostgreSQL 启动 + 建库建表 + seed 预置 victim 数据）。
- 启动日志里 Redis 的 `Memory overcommit must be enabled` 警告无影响。
- 镜像只包含 FastAPI 后端（8000 端口），**没有** Next.js 前端（3000 端口）；没有 AI 背景移除
  与放大能力（未安装 rembg/onnxruntime）。
- PostgreSQL、Redis、后端在同一个容器里（上游 compose 为三个服务）；数据不挂卷，删除容器
  即丢失数据（重新启动会重新 seed）。
- seed 预置过程会在上游日志中留下 `/api/auth/register` 与 `/api/images/upload` 请求记录。

## 本环境不展示什么（边界）

- 仅验证 API 层的默认 JWT 密钥伪造（对照/触发见报告）；未验证前端 UI、Google OAuth、
  Raw 终端模式、AI 路由与 RQ 队列。
- 未包含上游的 GPU 镜像与 AI 模型。
- 若在真实部署中显式设置了自定义的 `JWT_SECRET`（且不是公开示例值），该漏洞不成立；
  本镜像是按上游默认部署值构建的。

## 安全声明

- 默认口令（`victim@im-webui.lab` / `V1ctim#Photo2024`、数据库 `imagemagick`/`imagemagick`）
  与默认 `JWT_SECRET` 均为**弱口令/公开值**，仅用于离线漏洞复现。
- 严禁把本容器或 `-p` 端口映射暴露到公网或不可信网络；建议始终绑定 `127.0.0.1`。

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163630 | PASS | 55 | evidence/CVE-2026-163630.pcap | poc/cve-2026-163630.py | REPORT-CVE-2026-163630.md | 公开默认 jwt_secret 伪造 HS256 令牌冒充 victim user_id=1：/api/auth/me 返回 victim@im-webui.lab；读 victim 图片 id=1 命中标记 VICTIM-SECRET-PHOTO-MARKER-7c1e；重命名/上传/删除 victim 图片成功；无凭据与错误密钥令牌均被拒（对照） |
| CVE-2026-163631 | PASS | 220 | evidence/CVE-2026-163631.pcap | poc/cve-2026-163631.py | REPORT-CVE-2026-163631.md | 已认证用户 attacker uid=2 向 /api/operations/raw 提交格式前缀+绝对路径 token：png:/app/uploads/1/*.png 读出 victim 私有图片（命中标记 VICTIM-SECRET-PHOTO-MARKER-7c1e）；info:/app/backend/app/services/ai_service.py 覆写应用模块后 /api/operations/ai-capabilities 导入并执行攻击者代码返回 marker；对照：未认证 401、普通绝对路径与 msl: 前缀 400 被拒、正常图片 API 读 victim 404、合法 raw 命令正常完成 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
