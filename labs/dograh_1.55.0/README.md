# Dograh 1.55.0 漏洞复现镜像（CVE-2026-162579）

单容器复现环境：Dograh 1.55.0 存储层原始代码（`api.services.storage` + `MinioFileSystem`）+ MinIO 对象存储
（`voice-audio` 桶）+ nginx `/voice-audio/` 反代。镜像内复现 CVE-2026-162579（CWE-732，CVSS 3.1 9.4 CRITICAL）：

- Dograh v1.55.0 的 `MinioFileSystem.__init__`（`api/services/filesystem/minio.py` 第 57–87 行）在初始化时
  无条件对 `voice-audio` 桶写入匿名桶策略（`Principal {"AWS": "*"}`，授予 `s3:GetObject` / `s3:PutObject` /
  `s3:DeleteObject` / `s3:ListBucket`）；`api/services/storage.py` 在模块加载时就会构造该实例。
- 远程部署的 nginx（`deploy/templates/nginx.remote.conf.template` 第 80–89 行）把 `/voice-audio/` 原样
  代理到 MinIO 的 `voice-audio` 桶且不做任何鉴权，未认证客户端因此可以列出、读取、上传、覆盖和删除
  通话录音、转写与知识库文件。

## 交付物与导入

- 镜像 tar 在**交付目录之外**的外部 tar 目录（本次交付位于 base 目录下的 `docker_tar/`）；
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`（305651200 字节）为准，
  交付目录内不含任何 `*.tar`。
- 导入与自发现镜像名：

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^dograh:1\.55\.0$' | head -1)
docker image inspect "$IMG" --format '{{.Id}}'   # 应为 MANIFEST.json 的 image.digest
```

- 镜像 digest：`sha256:8ef48486b933b9e7f6e2fb6d65e290bc54d09f507cd22f4749e67f3eff201baa`（tag `dograh:1.55.0`）
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：profile `repro-rebuild`，before 458,277,615 字节 →
  after 297,819,816 字节；方法：multi-stage 构建（builder 安装 Python 依赖 `--prefix` 后拷入 runtime）、
  `--no-install-recommends` + apt 清理合并在同一 RUN、`COPY --chmod` 避免 chmod 复制 109 MB 的 minio
  二进制多出一层、删除 docs/man/locale。`dograh:1.55.0-before` 是未瘦身的基线镜像口径。

## 启动

```bash
docker rm -f dograh-1.55 2>/dev/null
docker run -d --name dograh-1.55 \
  -p 127.0.0.1:18080:8080 \
  -p 127.0.0.1:19000:9000 \
  "$IMG"
# 等 nginx 就绪（约 2–5 秒：minio → Dograh 存储层初始化 → seed → nginx）
curl -s --noproxy '*' "http://127.0.0.1:18080/voice-audio/?list-type=2"
```

- 容器内监听：
  - `8080/tcp` —— nginx（`location /voice-audio/` → `http://127.0.0.1:9000/voice-audio/`，`/` 返回 404）
  - `9000/tcp` —— MinIO S3 API（`voice-audio` 与对照桶 `voice-audio-control`）
  - `9001/tcp` —— MinIO console（未 EXPOSE）
- 上例以固定回环端口 18080/19000 发布；用 `-P`（大写）时 Docker 会绑定到宿主**所有接口**并每次随机分配
  端口 —— 严禁在不可信网络/公网这样运行，请始终用 `-p 127.0.0.1:<port>:<port>` 只绑定回环。
- PoC 默认对照地址为 `http://127.0.0.1:19000`；若改用别的宿主端口，给
  `poc/cve-2026-162579.py --control-target http://127.0.0.1:<minio宿主端口>` 或设 `CONTROL_TARGET`。

## 默认凭据（实验室值）

- MinIO root：`minioadmin` / `minioadmin`（Dograh `docker-compose.yaml` 的默认值；可用环境变量
  `MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD` / `MINIO_ACCESS_KEY` / `MINIO_SECRET_KEY` 覆盖）。
- 漏洞利用**不需要任何凭据**；凭据只用于入口：MinIO 服务端初始化、Dograh 存储层建桶写策略、seed 预置对象
  以及创建对照桶。

## 桶与预置对象（实验室值）

| 桶 | 匿名权限 | 说明 |
|---|---|---|
| `voice-audio` | `s3:GetObject` / `s3:PutObject` / `s3:DeleteObject` / `s3:ListBucket` | Dograh v1.55.0 `MinioFileSystem.__init__` 写入的桶策略（漏洞） |
| `voice-audio-control` | 无 | 同一认证客户端创建但未写任何桶策略的**对照桶**；匿名访问应被 MinIO 拒绝（403） |

`voice-audio` 预置对象（`docker/seed_demo_data.py` 用认证客户端写入）：

- `recordings/call-intake-demo.wav`（88 字节，含 `DOGRAH-DEMO-CALL-RECORDING-PLACEHOLDER-BYTES`）
- `transcripts/call-intake-demo.txt`（157 字节，含 `CONFIDENTIAL-CALL-TRANSCRIPT-PLACEHOLDER`）
- `knowledge_base/refund-policy.md`（74 字节）

## 一键验证

```bash
# 触发：匿名列桶（应 200，列出 3 个预置对象）
curl -s --noproxy '*' "http://127.0.0.1:18080/voice-audio/?list-type=2" | grep -o '<Key>[^<]*</Key>'
# 对照 A：无策略桶匿名列桶（应 403 AccessDenied）
curl -s --noproxy '*' -i "http://127.0.0.1:19000/voice-audio-control/?list-type=2" | head -1
# 对照 B：策略未授予的 GetBucketPolicy（应 403 AccessDenied）
curl -s --noproxy '*' -i "http://127.0.0.1:18080/voice-audio/?policy" | head -1
# 完整 PoC（对照 + 触发共 15 项断言，末行 REPRO_VERDICT: PASS）
python3 poc/cve-2026-162579.py --target http://127.0.0.1:18080
```

抓包复现时注意：本机 dumpcap 用 `--iface any` 抓不到回环（127.0.0.1）流量，要使用 `--iface lo`；并且
PoC 运行约 1 秒，`capture-pcap.sh start` 后等约 1 秒再跑 PoC（详见 `REPORT-CVE-2026-162579.md` §4）。

## 已知现象（不是故障）

- 启动后 nginx 立即监听，但在 MinIO 就绪与 Dograh 存储层初始化/seed 完成前（约 1–3 秒），
  `/voice-audio/?list-type=2` 可能短暂 502/空列表；以 entrypoint 打印 `=== starting nginx on :8080 ===`
  且列桶返回 200 为就绪。
- 日志里会有 `2026-12-31 ... | INFO | api.services.storage ... Initializing storage backend: MINIO` 与
  `seed 3` 行，这是正常的启动流程。
- 容器内没有 Postgres/Redis/UI/FastAPI 进程，因此 `DATABASE_URL` / `REDIS_URL` 只是占位环境变量
  （`api/constants.py` 导入时会索引它们）；启动日志里不会有 API 服务。
- `docker logs` 里 nginx 访问日志写到 `/var/log/nginx/access.log`，不输出到 stdout。
- 用 `docker run -P` 时宿主机端口每次不同，必须 `docker port dograh-1.55` 现查。

## 安全声明

- 默认口令 `minioadmin`/`minioadmin` 是弱口令；本镜像故意让 `voice-audio` 桶匿名可读写删。
- 仅供本地隔离实验，**严禁**暴露到公网或任何不可信网络，也**不要**用 `-P` 把端口发布到所有接口。
- 容器不申请特权、不挂载宿主路径、不使用 `--network host`。

## 这个环境不展示什么（边界）

- 不启动 Dograh 的 FastAPI 应用、Postgres、Redis、UI、pipecat worker：只复现漏洞所在的存储层初始化代码
  （原样 v1.55.0 文件）与 nginx `/voice-audio/` 代理路径。通过 `/api/v1/` 业务接口间的互动、WebSocket、
  TURN 均不在本环境范围。
- 不含 1.56.0 修复版本对照（修复说明引用自 CVE 记录 PR #1219）。
- nginx 只保留 `/voice-audio/`（本地纯 HTTP，`X-Forwarded-Proto $scheme`），未含 TLS/ACME、`/api/v1/`、`/`。
- MinIO 二进制为本机已有的 `release.2025-10-15`（未能直连 Docker Hub 拉 Dograh compose 指定的
  `dograhai/minio:2026.09.22`）；MinIO 服务端版本差异不影响桶策略语义。
- 端口只绑定宿主回环；未做外网可达性测试。

## 目录结构与证据

- `poc/cve-2026-162579.py` —— 单文件 PoC（标准库，`--target http://127.0.0.1:18080`）
- `evidence/CVE-2026-162579.pcap` —— 232 帧抓包（45,048 字节；sha256 见 `evidence/SHA256SUMS`）
- `evidence/SHA256SUMS` / `evidence/MAP.tsv` —— 证据校验和与抓包溯源
- `REPORT-CVE-2026-162579.md` —— 复现报告（判定依据、PCAP 逐请求表、边界）
- `MANIFEST.json` —— 交付契约（镜像 digest / tar / slimming / CVE 条目）
- 构建材料归档在 sibling `<项目>_build/`（`docker/` Dockerfile 与入镜像文件、`dl/` 源码 tarball、
  `src/` 解包源码）；不随交付目录保留。

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162579 | PASS | 232 | evidence/CVE-2026-162579.pcap | poc/cve-2026-162579.py | REPORT-CVE-2026-162579.md | anonymous nginx /voice-audio/ ListBucket+GetObject+PutObject+overwrite+DeleteObject all succeeded (15/15 checks; control bucket without policy 403 AccessDenied) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
