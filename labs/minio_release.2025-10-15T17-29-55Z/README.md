# MinIO RELEASE.2025-10-15T17-29-55Z —— 漏洞复现交付（repro 镜像 + PoC + 证据）

本交付物复现种子 CVE `CVE-2026-55802`（MinIO 多 OIDC provider 时 STS 未校验 JWT `iss`，可跨
provider 兑换管理策略 STS 凭据）。逐条结论与证据见 `REPORT-CVE-2026-55802.md` 与 `MANIFEST.json`；
扩展候选（如有）见 `docs/CVE-2026-55802-nvd-candidates.md`；状态表见本文件末尾
（由 `status.sh --write-readme` 生成，不要手改该区块）。

## 1. 镜像与交付 tar

- 镜像：`minio:release.2025-10-15-w007`（按项目惯例采用无内部前缀 tag，交付文档不含内部前缀；
  `export-image.sh` 会就此给出 prefix 警告，属预期）
- digest：`sha256:2ba73ad2d0537035bc8620f030b42b820d7f689cae036fe4164a7dfe4c8e7de9`
- 外部 tar：**不在**本交付目录内，位于外部 tar 目录（本轮 `/home/wsl/chat/docker_tar/`）；文件
  `minio_release.2025-10-15_w007.tar`（sha256/字节数见 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes`：`9b31397527fb5a4f478d97cc26c540da46a19376cc81af06ed63ab6b247c5349`
  / `124852736`）。校验以 MANIFEST 为准，不依赖 `.tar.sha256`。
- 镜像内容：
  - `/usr/local/bin/minio` —— MinIO RELEASE.2025-10-15T17-29-55Z（上游源码 tag `9e49d5e7a648`，
    Go 1.27.5 `CGO_ENABLED=0 -tags kqueue -trimpath` 构建；`dl.min.io` 社区二进制自 2025-10 起已下架
    （HTTP 410），故按仓库 README 的 source-only 方式构建）
  - `/usr/local/bin/mock-idp` —— 两个 mock OIDC provider：`/a`（攻击者可控/可选 audience，
    client_id `minio-app-a`）与 `/b`（受害企业 IdP，client_id `minio-app-b`），各自 RSA key + 独立 kid
    （`kid-provider-a` / `kid-provider-b`）
  - `/usr/local/bin/entrypoint.sh` —— 先起 mock-idp（容器 8081），再用环境变量配置两个 OIDC role-policy
    provider 并 `exec minio server /data --address ":9000" --console-address ":9001"`

```bash
# 1) 导入镜像
docker load -i /home/wsl/chat/docker_tar/minio_release.2025-10-15_w007.tar

# 2) 启动（端口只绑本机回环）
docker run -d --name minio-w007-repro \
  -p 127.0.0.1:19007:9000 -p 127.0.0.1:18087:8081 \
  minio:release.2025-10-15-w007
sleep 4
docker logs minio-w007-repro | grep -E "Version:|IAM Roles:|API:"

# 3) 跑 PoC（默认 mock IdP 在 http://127.0.0.1:18087）
REPRO_NONCE=RV-local-run python3 poc/cve-2026-55802.py --target http://127.0.0.1:19007
```

端口说明：容器 `9000/tcp` = MinIO S3/STS API（宿主 19007）；容器 `8081/tcp` = mock OIDC providers
（宿主 18087，**只**用于 PoC 向 provider A 取 token）。

## 2. 默认凭据（镜像内固定）

- MinIO root：`minioadmin` / `minioadmin123`（`MINIO_ROOT_USER` / `MINIO_ROOT_PASSWORD`）——弱口令，
  仅限本地隔离复现
- OIDC provider A（default target）：`client_id=minio-app-a`，`client_secret=secret-a`，
  `role_policy=readwrite` → RoleArn `arn:minio:iam:::role/KjTRqicpB-24YxjfDo3l7LcgdVc`
- OIDC provider B（target `B`）：`client_id=minio-app-b`，`client_secret=secret-b`，
  `role_policy=consoleAdmin` → RoleArn `arn:minio:iam:::role/bAO1e5AaiyzzLu2cycXWdZj3QiM`
- RoleArn 规则（源码 `internal/config/identity/openid/openid.go`）：
  `arn:minio:iam:<site-region>::role/<base64url(sha1(client_id))>`；未设 `MINIO_SITE_REGION` 时 region 为空。
  MinIO 启动日志也会打印 `INFO: IAM Roles: ...`。

## 3. 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- before: **307,012,315** 字节（`minio:release.2025-10-15-w007-before`，debian:bookworm-slim 底座 +
  同二进制，且 chmod 造成 116MB 层内复制）
- after: **124,535,794** 字节（alpine:3 底座、`COPY --chmod=0755` 去掉复制层、清 apk 缓存/文档）
- methods：`slim-base-alpine`, `drop-copy-up-layer`, `clean-apk-cache-docs`
- 说明：复现用重建镜像（非固件），瘦身后已重新跑 `repro-verify.sh` 并通过；
  `verified_on` / `slimming.verified_digest` 均为上述 digest。before 镜像保留在本地用于审计对照。

## 4. 这个环境不展示什么（边界）

- 公告主体是商业版 **MinIO AIStor**（修复版 `RELEASE.2026-05-28T20-50-32Z`）；AIStor 二进制/源码非公开
  可得，本复现使用同一 STS/OIDC 代码的社区版 `RELEASE.2025-10-15T17-29-55Z`（位于公告受影响区间内），
  并核对 master（2026-02-12，社区仓库最后维护日期）仍为同一逻辑。
- mock OIDC idp 用 HTTP、同容器；未用真实外部 IdP / TLS；未测 `claim_userinfo`、LDAP、分布式部署。
- 默认口令弱，仅用于隔离实验：**严禁把 19007/18087 或镜像暴露到公网/不可信网络**；`-P` 会发布到宿主
  所有接口，必须显式 `-p 127.0.0.1:<端口>:...`。

## 5. 快速复跑（严格验证）

```bash
cd /home/wsl/chat/minio_release.2025-10-15T17-29-55Z
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-55802.py \
  --target http://127.0.0.1:19007 --cve CVE-2026-55802 --capture-port 19007 --update-manifest
```

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-55802 | PASS | 132 | evidence/CVE-2026-55802.pcap | poc/cve-2026-55802.py | REPORT-CVE-2026-55802.md | MinIO issued consoleAdmin STS creds for provider B role (arn:minio:iam:::role/bAO..) from a provider-A-signed JWT (iss=http://127.0.0.1:8081/a, aud=minio-app-b): AssumeRoleWithWebIdentity HTTP 200 admin info 200; azp variant admin=True; ClientGrants admin=True; controls: garbage & aud=A/B-role rejected, A/roleA readwrite cannot call admin API, victim IdP B refuses aud=A (nonce=RV-e4c691a0e54608a0eee688cf) |
| CVE-2026-55821 | PASS | 90 | evidence/CVE-2026-55821.pcap | poc/cve-2026-55821.py | REPORT-CVE-2026-55821.md | anonymous PUT /w007-55821/doc.txt?tagging with payload owner=trusted -> HTTP 200 while stored tag was owner=untrusted (bucket policy requires s3:ExistingObjectTag/owner=trusted); control payload owner=attacker -> 403 AccessDenied, anonymous GetObject -> 403; stored tags rewritten to owner=trusted (nonce=RV-74823fb1866e7ff0571aa546) |
| CVE-2026-55820 | PASS | 84 | evidence/CVE-2026-55820.pcap | poc/cve-2026-55820.py | REPORT-CVE-2026-55820.md | anonymous GET /w007-55820/secret.txt with bucket policy aws:SourceIp=203.0.113.7/32: no header -> 403, X-Forwarded-For 198.51.100.9 -> 403, but X-Forwarded-For/X-Real-IP/Forwarded=203.0.113.7 -> 200 with object body (nonce=RV-452b413a99354a88e0ee0e97) |
| CVE-2026-55816 | PASS | 74 | evidence/CVE-2026-55816.pcap | poc/cve-2026-55816.py | REPORT-CVE-2026-55816.md | bucket policy grants only s3:ListBucket; anonymous GET archive.zip -> 403 AccessDenied; anonymous ListObjectsV2 prefix=archive.zip/ with header x-minio-extract: true -> HTTP 200 listing member archive.zip/secret/plan.txt (uncompressed size present, contents not returned) (nonce=RV-3bf9a6c231edab00e4e7106f) |
| CVE-2026-55819 | PASS | 30 | evidence/CVE-2026-55819.pcap | poc/cve-2026-55819.py | REPORT-CVE-2026-55819.md | admin POST /minio/admin/v3/update?updateURL=http://127.0.0.1:8081/a/token?sub=RV-14a8287c2b849ec2b9430672 -> HTTP 500: MinIO fetched the container-internal mock IdP URL (host 127.0.0.1:8081 is closed to the caller) and returned the body in the error message (mock-access-a-RV-14a8287c2b849ec2b9430672, id_token); anonymous call -> 403 AccessDenied (nonce=RV-14a8287c2b849ec2b9430672) |
| CVE-2026-55815 | PASS | 74 | evidence/CVE-2026-55815.pcap | poc/cve-2026-55815.py | REPORT-CVE-2026-55815.md | unauthenticated POST devnull with 512KiB body -> 204; unauthenticated POST netperf?duration=10s -> HTTP 500 InternalError (siteNetperf entered, panicked division by zero with 0 replication sites) while anonymous admin /info -> 403 AccessDenied; server stays healthy (nonce=RV-7e960920d33f32e3eb0ad207) |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
