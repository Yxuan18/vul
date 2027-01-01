# InnoShop 1.0.2 —— CVE-2026-163528 复现交付

InnoShop 1.0.2 `MediaService::moveDirectory()` 路径穿越（CWE-22）最小复现环境。

## 交付内容

- `MANIFEST.json` —— 交付契约与审计（镜像 digest、tar sha256/bytes、slimming）。
- `REPORT-CVE-2026-163528.md` —— 复现报告（结论 PASS）。
- `poc/cve-2026-163528.py` —— 单文件 PoC，直接 `python3` 运行。
- `evidence/CVE-2026-163528.pcap` + `SHA256SUMS` + `MAP.tsv` —— 抓包证据。
- 镜像 tar 不在本目录，放在外部 tar 目录（`*.tar`，用 `MANIFEST.json` 的
  `tar_sha256`/`tar_bytes` 校验）。

## 导入与校验

```bash
docker load -i <外部目录的 *.tar>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'innoshop:1.0.2' | head -1)
docker run -d -P --name ih_repro "$IMG"
docker port ih_repro 8080/tcp   # 每次 -P 重新分配宿主端口
```

`tar_sha256` / `tar_bytes` 以 `MANIFEST.json` 为准（不要依赖 `.tar.sha256` 伴生文件）。

## 一键验证

```bash
HP=$(docker port ih_repro 8080/tcp | head -1 | sed 's/.*://')
python3 poc/cve-2026-163528.py --target "http://127.0.0.1:$HP"
# 期望末行：REPRO_VERDICT: PASS ...
```

## 夹具凭据（假凭据，仅实验用）

- 已认证、具备 `media.move_directories` 权限：请求头 `X-Panel-Token: panel-media-user-token`。
- 已认证、无媒体权限（对照）：`X-Panel-Token: panel-viewer-user-token`。
- 无凭据（对照）：不带令牌 → HTTP 401。

## 瘦身审计

- `slimming.profile = repro-rebuild`，`before_bytes == after_bytes == 500039338`，
  `methods = [single-stage-php-apache-base, no-vendor-node-modules-source-tree]`，
  `no_shrink_reason` 见 MANIFEST（镜像已是单阶段最小构建，无 vendor/node_modules/源码树可裁）。

## 已知现象

- 服务是 PHP 内置服务器（`php -S 0.0.0.0:8080`），容器启动后需等约 1–2 秒端口才可连。
- 镜像内 `/var/www/html/storage_data/` 在容器启动时创建（敏感目录夹具，媒体根之外）。
- 该环境为**最小化复现**：使用 v1.0.2 原版 `MediaService.php`（未改动）+ 最小框架 stub +
  夹具鉴权门控，**不是**完整 InnoShop（Laravel + MySQL）应用。详见报告「没测的部分」。

## 安全声明

- 夹具口令/令牌是弱默认值，仅用于本地隔离实验。**严禁暴露公网或不可信网络**；
  用 `-P` 会发布到宿主所有接口，请仅在隔离环境运行，用完 `docker rm -f ih_repro`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163528 | PASS | 60 | evidence/CVE-2026-163528.pcap | poc/cve-2026-163528.py | REPORT-CVE-2026-163528.md | media-perm panel user POST move_directories source_path=../../../storage_data dest_path=/ moved out-of-tree /var/www/html/storage_data into public media root (HTTP 200); verified /static/media/storage_data/app_secret.txt -> 200 with marker INNOSHOP_SECRET_DATA_MARKER_163528 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
