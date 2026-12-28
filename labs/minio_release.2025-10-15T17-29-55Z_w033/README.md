# MinIO RELEASE.2025-10-15T17-29-55Z 漏洞复现交付

本目录是 MinIO `RELEASE.2025-10-15T17-29-55Z`（源码 tag `9e49d5e7a648`）受影响版本的 Docker 复现交付包。
镜像内为自源码编译的 MinIO 服务端（alpine 底座），起在 `:9000`（S3 API）与 `:9001`（控制台端口，浏览器已关）。

## 镜像与外部 tar

- 镜像：`minio:release.2025-10-15-w033`，digest `sha256:4057d48cb35cd06bba9d4ae3e11a9d1d70fb706e11e3fdfaba3229d87031a87d`（见 `MANIFEST.json`）
- 镜像 tar 不在本目录内，由交付方放在**外部目录**（本机为 `/home/wsl/chat/docker_tar/`，文件名按 `*.tar` 自发现）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：
  `sha256=615f7d3d130543f52675b84430c5a710bf38bea17a827fb7e29344d695e715fc`，`bytes=118111232`。
- 导入与查找镜像：

```bash
docker load -i <交付目录外的 tar 文件>
IMG=$(docker images --format '{{.Repository}} {{.Tag}}' | grep ':release.2025-10-15-w033$' | cut -d' ' -f1,2 | head -1)
```

## 启动

```bash
# 只绑 127.0.0.1，避免暴露到不可信网络
docker run -d --name minio-w033-repro \
    -p 127.0.0.1:<api端口>:9000 -p 127.0.0.1:<console端口>:9001 \
    "$IMG"
docker port minio-w033-repro        # 查实际映射端口
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:<api端口>/minio/health/live
```

（若用 `docker run -P` 随机发布端口，**每次重建端口都会变**，必须用 `docker port` 现查；`-P` 会发布到宿主
所有接口，只适合本机隔离环境。）

## 默认凭据与配置

- 默认 root 账号 `minioadmin` / 口令 `minioadmin123`（弱默认口令，**仅本地隔离复现，严禁暴露公网/不可信网络**）。
  可用环境变量 `MINIO_ROOT_USER`、`MINIO_ROOT_PASSWORD` 覆盖。
- entrypoint 另外固定 `MINIO_BROWSER=off`、`MINIO_SITE_REGION=us-east-1`，数据目录 `/data`（容器内，无持久卷）。
- 无需其它配置改动；各漏洞的桶/对象/策略都由对应 PoC 在运行时创建（可重复运行）。

## 一键验证

- `curl -s --noproxy '*' http://127.0.0.1:<api端口>/minio/health/live` 返回 200 即服务就绪。
- 每个漏洞跑对应 PoC（见下表 POC 列）：
  `REPRO_NONCE=RV-manual python3 poc/<id>.py --target http://127.0.0.1:<api端口>`，末行应为
  `REPRO_VERDICT: PASS ...`。完整重跑/抓包用 `repro-verify.sh`（见各报告 §4）。

## 镜像瘦身审计

- profile `repro-rebuild`：before 293540005 bytes → after 117799639 bytes
  （原始 debian-slim 底座镜像 → 最终镜像 `sha256:4057d48cb35cd06bba9d4ae3e11a9d1d70fb706e11e3fdfaba3229d87031a87d`）
- methods：slim-base-alpine, drop-copy-up-layer, clean-apk-cache-docs
- 详见 `MANIFEST.json` 的 `image.slimming`。

## 已知现象

- 上游 MinIO 开源版已归档，`dl.min.io` 对 2025 版二进制返回 410 Gone，因此镜像内二进制由源码 tag 编译
  （`CGO_ENABLED=0`，`-ldflags` 写入版本 `RELEASE.2025-10-15T17-29-55Z`）；`minio --version` 显示
  `TAG.2025-10-15T17-29-55Z` 属正常。
- 容器内 `/data` 无持久卷，删除容器后桶与对象会丢失。
- 默认口令为弱口令（见上），仅供本地复现。

## 安全声明

默认凭据弱，仅限本机隔离环境复现使用，**严禁暴露公网或不可信网络**；不要在生产环境使用本镜像。

## 这个环境不展示什么（边界）

- 只构建并验证了 `RELEASE.2025-10-15T17-29-55Z` 一个受影响版本；受影响区间内其他版本未测。
- 受影响区间上界之后的**修复版本不可得**（上游开源已归档、`dl.min.io` 410、`git ls-remote` 超时），
  因此没有「修复版应被拒」的对照；各报告用正常路径的 403 对照代替。
- 种子 CVE-2026-55801 的窄 IAM 策略用 root 签名 `STS AssumeRole` 的内联 session policy 实现，未用
  admin API 建静态 IAM 用户；扩展候选多用匿名 bucket policy 路径，未测 IAM 用户策略路径。
- 未测试 MinIO Console、minio-go 客户端、多节点/分布式部署、TLS。

## 复现状态（自动生成，勿手改 STATUS 区块）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-55801 | PASS | 146 | evidence/CVE-2026-55801.pcap | poc/cve-2026-55801.py | REPORT-CVE-2026-55801.md | fan-out POST form key allowed/ returned HTTP 200 and wrote denied/ keys denied/w033-pwn-RV-0835cd1e95e61a24cc0783c1.txt (GET 200, payload matches) and overwrote denied/w033-victim-RV-0835cd1e95e61a24cc0783c1.txt (GET 200, original->payload) under a session policy allowing s3:PutObjectFanOut only on allowed/* and Deny s3:PutObject on denied/*; controls: direct PUT denied/ 403, plain POST denied/ 403, fan-out form key denied/ 403; nonce=RV-0835cd1e95e61a24cc0783c1 |
| CVE-2026-55821 | PASS | 110 | evidence/CVE-2026-55821.pcap | poc/cve-2026-55821.py | REPORT-CVE-2026-55821.md | anonymous PutObjectTagging on object with stored tag owner=untrusted and payload owner=trusted -> HTTP 200 (bucket policy allows only s3:ExistingObjectTag/owner=trusted); controls: payload owner=attacker 403, anonymous GET 403; stored tag flipped untrusted->trusted; nonce=RV-fd3e01ee583bd0d4a0b5e8cc |
| CVE-2026-55820 | PASS | 84 | evidence/CVE-2026-55820.pcap | poc/cve-2026-55820.py | REPORT-CVE-2026-55820.md | anonymous GET allowed only for aws:SourceIp=203.0.113.7/32 returned HTTP 200 with forged X-Forwarded-For/X-Real-IP/Forwarded headers from 127.0.0.1; controls without header and with X-Forwarded-For 198.51.100.9 -> 403 AccessDenied; nonce=RV-7c57b59b50b0cda99ecf6489 |
| CVE-2026-55819 | PASS | 54 | evidence/CVE-2026-55819.pcap | poc/cve-2026-55819.py | REPORT-CVE-2026-55819.md | root server-update with updateURL=http://127.0.0.1:9000/w033-55819/marker.txt returned HTTP 500 with server-fetched marker body echoed (ssrf-RV-70a74f7b7337faac4c3a4232); host cannot reach 127.0.0.1:9000 (refused: [Errno 111] Connection refused); anonymous admin update -> 403; nonce=RV-70a74f7b7337faac4c3a4232 |
| CVE-2026-55816 | PASS | 74 | evidence/CVE-2026-55816.pcap | poc/cve-2026-55816.py | REPORT-CVE-2026-55816.md | anonymous ListObjectsV2 ?list-type=2&prefix=archive.zip/ with x-minio-extract:true returned HTTP 200 listing archive.zip/secret/plan.txt (+<Size>) while s3:GetObject is not granted; controls: GET archive.zip 403, listing without header empty; nonce=RV-04c735a3685cb1d0d046a2dd |
| CVE-2026-55815 | PASS | 72 | evidence/CVE-2026-55815.pcap | poc/cve-2026-55815.py | REPORT-CVE-2026-55815.md | anonymous POST /minio/admin/v3/site-replication/devnull with 512 KiB body -> 204 No Content and anonymous POST .../netperf?duration=10s -> HTTP 500 InternalError (no auth check); control anonymous admin info -> 403 AccessDenied; server healthy afterwards; nonce=RV-1cfa335d9bd4a6e79e0b90a1 |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 报告索引

| CVE | 报告 |
|---|---|
| CVE-2026-55801（种子） | `REPORT-CVE-2026-55801.md` |
| CVE-2026-55821（扩展） | `REPORT-CVE-2026-55821.md` |
| CVE-2026-55820（扩展） | `REPORT-CVE-2026-55820.md` |
| CVE-2026-55819（扩展） | `REPORT-CVE-2026-55819.md` |
| CVE-2026-55816（扩展） | `REPORT-CVE-2026-55816.md` |
| CVE-2026-55815（扩展） | `REPORT-CVE-2026-55815.md` |

扩展候选检索与筛选记录：`docs/CVE-2026-55801-nvd-candidates.md`（未选/跳过候选仅出现在该文档正文）。
