# MinIO RELEASE.2025-10-15T17-29-55Z —— 漏洞复现交付（repro 镜像 + PoC + 证据）

本交付物复现种子 `CVE-2026-55813`（MinIO 在对象读取操作上评估 `s3:ExistingObjectTag` 策略条件时
使用客户端 `X-Amz-Tagging` 请求头而非对象已存储 tags，可伪造标签读取本应被策略拒绝的对象）。逐条结论
与证据见 `REPORT-CVE-2026-55813.md` 与 `MANIFEST.json`；扩展候选文档（如有）见
`docs/CVE-2026-55813-nvd-candidates.md`；状态表见本文件末尾（由 `status.sh --write-readme` 生成，不要
手改该区块）。

## 1. 镜像与交付 tar

- 镜像：`minio:release.2025-10-15-w031`（按项目惯例采用无内部前缀 tag，交付文档不含内部前缀；
  导出脚本可能就此给出 prefix 警告，属预期）
- digest：`sha256:8fe17dff6282a71cb643244d84b3dbbc96882fd513e6d409fa94cf5cc7cec12d`
- 外部 tar：**不在**本交付目录内，位于外部 tar 目录（本轮 `/home/wsl/chat/docker_tar/`）；文件名
  `minio_release.2025-10-15_w031.tar`（sha256/字节数见 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes`）。校验以 MANIFEST 为准，不依赖 `.tar.sha256`。
- 镜像内容（最小复现镜像）：
  - `/usr/local/bin/minio` —— MinIO `RELEASE.2025-10-15T17-29-55Z`（commit `9e49d5e7a648`，
    `minio --version` 实测；上游源码 tag 构建的无 cgo 静态二进制）
  - `/usr/local/bin/entrypoint.sh` —— 设置默认 root 凭据后 `exec minio server /data --address ":9000"
    --console-address ":9001"`

```bash
# 1) 导入镜像
docker load -i /home/wsl/chat/docker_tar/minio_release.2025-10-15_w031.tar

# 2) 启动（端口只绑本机回环）
docker run -d --name minio-w031-repro \
  -p 127.0.0.1:19131:9000 -p 127.0.0.1:19132:9001 \
  minio:release.2025-10-15-w031
sleep 3
curl -s --noproxy '*' http://127.0.0.1:19131/minio/health/live -o /dev/null -w "%{http_code}\n"

# 3) 跑 PoC
REPRO_NONCE=RV-local-run python3 poc/cve-2026-55813.py --target http://127.0.0.1:19131
```

## 2. 默认凭据（镜像内固定，弱口令警告）

- MinIO root：`minioadmin` / `minioadmin123`（`MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD`）。
  **弱默认口令，仅限本地隔离复现；严禁把该服务暴露到公网或不可信网络。**

## 3. 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- before: `293,539,893` 字节（`minio:release.2025-10-15-w031-before`，debian:bookworm-slim 底座 +
  同一二进制与 entrypoint，`RUN chmod` 产生额外复制层）
- after: `117,799,583` 字节（alpine:3 底座、`COPY --chmod=0755` 去掉复制层、清 apk 缓存/文档）
- methods：`slim-base-alpine`, `drop-copy-up-layer`, `clean-apk-cache-docs`
- 说明：复现用重建镜像（非固件），瘦身后已重新跑 `repro-verify.sh` 并通过；
  `verified_on` / `slimming.verified_digest` 均为上述 digest。before 镜像保留在本地用于审计对照。

## 4. 这个环境不展示什么（边界）

- 公告主体是商业版 MinIO AIStor；本复现使用同源代码社区版 `RELEASE.2025-10-15T17-29-55Z`
  （位于公告受影响区间内）。
- 种子 `CVE-2026-55813` 仅验证匿名 bucket policy 的 `s3:GetObject` / `s3:HeadObject`（同一动作）
  条件路径，未验证 IAM policy 用户路径与公告中其他受影响操作（GetObjectAttributes / GetObjectTagging /
  ZIP 归档读 / SelectObjectContent / Copy 源对象 / Retention / LegalHold）；其中 ZIP 归档读（`CVE-2026-55816`）
  与 `GetObjectTagging`/PutObjectTagging（`CVE-2026-55821`）为独立候选报告，不作为本种子路径的验证。
- 未取得修复版做对照；未在商业版 AIStor 上实测。

## 5. 扩展候选（NVD / CVE.org 关键词扩展）

- 检索：`NVD_SEARCH: OK found=29 selected=5 channel=api+cveorg keyword=aistor`
  （NVD 网页搜索不可用，降级 NVD API keywordSearch；CVE.org 补全 CPE）；候选文档
  `docs/CVE-2026-55813-nvd-candidates.md`
- 已选 5 条候选均逐条串行复现并 PASS（各带独立 nonce/PCAP/报告，`discovered_from=CVE-2026-55813`）：
  - `CVE-2026-55821`（PutObjectTagging 的 `s3:ExistingObjectTag` 条件按请求 payload 评估）→ `REPORT-CVE-2026-55821.md`
  - `CVE-2026-55820`（`aws:SourceIp` 条件信任客户端伪造代理头）→ `REPORT-CVE-2026-55820.md`
  - `CVE-2026-55819`（管理端 server-update SSRF；SSRF 目的地为容器内回环
    `http://127.0.0.1:9000/...`，宿主机 9000 端口关闭）→ `REPORT-CVE-2026-55819.md`
  - `CVE-2026-55816`（ZIP 归档成员列举不校验 `s3:GetObject`）→ `REPORT-CVE-2026-55816.md`
  - `CVE-2026-55815`（site-replication devnull / netperf 管理端点无认证）→ `REPORT-CVE-2026-55815.md`
- 未复现/被跳过候选（over-limit / version-mismatch / av-not-network / no-cpe / other-product）只列在
  候选文档正文，不建文件。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-55813 | PASS | 152 | evidence/CVE-2026-55813.pcap | poc/cve-2026-55813.py | REPORT-CVE-2026-55813.md | anonymous GET /w031-55813/untagged.txt (object has no stored tags) with header X-Amz-Tagging: owner=trusted -> HTTP 200 returning object body; bucket policy allows s3:GetObject only if s3:ExistingObjectTag/owner=trusted; controls: no header -> 403, header owner=attacker -> 403, stored-trusted object -> 200, stored-untrusted object with forged header -> 403; HEAD with forged header -> 200 (nonce=RV-9b3a8a0a973aaa5fbadc555f) |
| CVE-2026-55821 | PASS | 90 | evidence/CVE-2026-55821.pcap | poc/cve-2026-55821.py | REPORT-CVE-2026-55821.md | anonymous PUT /w031-55821/doc.txt?tagging with payload owner=trusted -> HTTP 200 while stored tag was owner=untrusted (bucket policy requires s3:ExistingObjectTag/owner=trusted); control payload owner=attacker -> 403 AccessDenied, anonymous GetObject -> 403; stored tags rewritten to owner=trusted (nonce=RV-58ff185da3aafed04aaa3cf6) |
| CVE-2026-55820 | PASS | 85 | evidence/CVE-2026-55820.pcap | poc/cve-2026-55820.py | REPORT-CVE-2026-55820.md | anonymous GET /w031-55820/secret.txt with bucket policy aws:SourceIp=203.0.113.7/32: no header -> 403, X-Forwarded-For 198.51.100.9 -> 403, but X-Forwarded-For/X-Real-IP/Forwarded=203.0.113.7 -> 200 with object body (nonce=RV-93dcc221a159020f350ea4ea) |
| CVE-2026-55819 | PASS | 74 | evidence/CVE-2026-55819.pcap | poc/cve-2026-55819.py | REPORT-CVE-2026-55819.md | admin POST /minio/admin/v3/update?updateURL=http://127.0.0.1:9000/w031-55819/ssrf-marker.txt -> HTTP 500: MinIO fetched the container-internal URL (host 127.0.0.1:9000 is closed to the caller) and returned the fetched body in the error Message (marker with nonce=RV-514f9d427dfbd6e33bed7c36); anonymous call -> 403 AccessDenied |
| CVE-2026-55816 | PASS | 74 | evidence/CVE-2026-55816.pcap | poc/cve-2026-55816.py | REPORT-CVE-2026-55816.md | bucket policy grants only s3:ListBucket; anonymous GET archive.zip -> 403 AccessDenied; anonymous ListObjectsV2 prefix=archive.zip/ with header x-minio-extract: true -> HTTP 200 listing member archive.zip/secret/plan.txt (uncompressed size present, contents not returned) (nonce=RV-2be4e4f5754526efbceace3e) |
| CVE-2026-55815 | PASS | 74 | evidence/CVE-2026-55815.pcap | poc/cve-2026-55815.py | REPORT-CVE-2026-55815.md | unauthenticated POST devnull with 512KiB body -> 204; unauthenticated POST netperf?duration=10s -> HTTP 500 InternalError (siteNetperf entered, panicked division by zero with 0 replication sites) while anonymous admin /info -> 403 AccessDenied; server stays healthy (nonce=RV-f3a56ca7cf12742d250d580f) |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
