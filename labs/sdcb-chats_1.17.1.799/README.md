# Sdcb Chats 1.17.1.799 —— CVE-2026-160392 复现镜像与交付

本目录是交付根目录：一个 Sdcb Chats **1.17.1.799**（受影响版本，< 1.17.1.811）的官方 linux-x64
self-contained 发布包镜像（`role=repro`，文件内容未修改），以及 CVE-2026-160392
（CWE-1394：`appsettings.json` 内置公开占位符 `ENCRYPTION_PASSWORD`，未认证攻击者可用该默认口令
离线伪造加密 file id 与 HMAC 签名，经匿名 `DownloadPublic` 端点 `GET /api/file/{encryptedFileId}`
下载全部上传/生成文件）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-160392.md`
- PoC：`poc/cve-2026-160392.py`；证据：`evidence/CVE-2026-160392.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160392-nvd-candidates.md`（NVD API 关键词 `chats`，命中 63 条、
  已选 0 条：同产品候选均缺 NVD CPE 被 `same_product_only` 过滤为 `no-cpe`，未尝试复现）
- 构建材料（Dockerfile / Dockerfile.baseline / 官方发布 zip / 源码 clone）已归档到兄弟目录
  `sdcb-chats_1.17.1.799_build/`（不在交付目录内）

## 镜像

- 交付镜像 tag：`sdcb-chats:1.17.1.799-w037`；digest：
  `sha256:b21df302477093f258c6c4b4b7cd4dfbc056efdf07f4d4b75f22a437f972f39e`；体积 208,546,193 字节
- 构建：官方 release `1.17.1.799` 的 `chats-linux-x64.zip`
  （sha256 `3e124e993d80b2a7c29b8d3448b7f037624ef915980c5ecc82944e3940739796`，与上游 `sha256sum.txt` 一致；
  未修改任何应用文件）+ `mcr.microsoft.com/dotnet/runtime-deps:10.0-noble-chiseled` 最小底座，
  多阶段构建，非 root（uid 1654）运行，`ASPNETCORE_URLS=http://0.0.0.0:8080`
- 瘦身审计（`repro-rebuild`）：before_bytes `318689288`（未瘦身基线镜像：`runtime-deps:10.0` + 完整发布包目录）
  → after_bytes `208546193`；methods：`chiseled-runtime-deps-base`、`multi-stage-build`、
  `drop-pdb-symbols`、`drop-satellite-resources`、`non-root-runtime-user`、`drop-shell-package-manager`
- 镜像 tag 不含私有前缀（本队列对不得出现在交付文本里的前缀统一采用无前缀镜像名/tar 名，MANIFEST 只记
  digest 与 tar 校验和）。

## 导入镜像（外部 tar）

镜像 tar 不在本交付目录内，交付位置为外部目录 `docker_tar/`（用户约定的交付 tar 目录）：

```bash
# 进入存放 tar 的目录后：
docker load -i sdcb-chats_1.17.1.799_w037.tar
sha256sum sdcb-chats_1.17.1.799_w037.tar
# 期望: 468689deafc94e5f503d3e2a84ab3921eb8ebcedb1b59e8d78c584e0309a6bd1
docker image inspect sdcb-chats:1.17.1.799-w037 --format '{{.Id}}'
# 期望: sha256:b21df302477093f258c6c4b4b7cd4dfbc056efdf07f4d4b75f22a437f972f39e
```

`tar_bytes` = `209411072`；校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准。

## 运行与复现

```bash
# 起环境（端口只绑宿主 127.0.0.1；首次启动自动建 sqlite 库并写入默认管理员 chats/RESET!!!）
docker run -d --name sdcb-chats-w037 -p 127.0.0.1::8080 sdcb-chats:1.17.1.799-w037
PORT=$(docker port sdcb-chats-w037 8080/tcp | sed 's/.*://')

# 运行 PoC（默认 appsettings.json 即可，无需任何额外配置；PoC 会自动登录+上传 marker 并匿名伪造下载）
python3 poc/cve-2026-160392.py --target http://127.0.0.1:$PORT
```

- 依赖：Python 3 + `cryptography`（仅用于 AES-CBC 复算加密 file id）；不访问外网、不走代理。
- 镜像自带默认管理员 `chats/RESET!!!` 与默认文件服务，属于上游默认行为；**仅用于本地隔离复现**，
  不要把该镜像/服务暴露到公网或不可信网络，也不要用于生产。真实部署务必修改 `ENCRYPTION_PASSWORD`
  与默认管理员口令（1.17.1.811 修复方向）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160392 | PASS | 96 | evidence/CVE-2026-160392.pcap | poc/cve-2026-160392.py | REPORT-CVE-2026-160392.md | anonymous GET /api/file/<forged-id> (validBefore+hash signed with appsettings placeholder ENCRYPTION_PASSWORD) HTTP 200 and returned uploaded marker content (nonce-bound); forged id for file 1 matched server-issued id; controls: wrong-key 400, tampered-hash 400, nonexistent-id 404, private-noauth 401; enumerated 1..3 hits=[1] |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
