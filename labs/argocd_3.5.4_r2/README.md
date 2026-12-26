# Argo CD 3.5.4 漏洞复现交付

CVE-2026-159562（GHSA-32j2-vqvw-hj3m / GHSA-m992-v75w-c7fm）：Argo CD 提交的符号链接指向
clone 的 `.git` 目录，commit-server（Source Hydrator）hydration 时经链接覆写 `.git/HEAD`，
其后 git 将 clone 根当作隐式 bare 仓库并读取提交的 `git config`，下一次 fetch 以服务用户执行任意命令。

## 交付内容

- `MANIFEST.json` —— 交付契约（镜像 digest / 瘦身审计 / 外部 tar 哈希 / CVE 结论与证据字段）
- `REPORT-CVE-2026-159562.md` —— 复现报告（含 pcap 逐流摘要、关键响应、边界）
- `poc/cve-2026-159562.py` —— 可独立运行的 PoC（含对照 A/B/C 与触发）
- `evidence/CVE-2026-159562.pcap`（+ `SHA256SUMS`、`MAP.tsv`）—— 本次验证运行的抓包证据

## 镜像获取与导入

镜像 tag `argocd:3.5.4`，digest `sha256:8b717d71338b2b3c91463711f5018c2a847b553655632beacdf3e53b2cb640fd`。
镜像 tar 不在本交付目录内，由交付人放在外部目录；校验和以 `MANIFEST.json` 的
`image.tar_sha256`（`6fbda8b81e12525450eb04ee5ad52cfc68272c47b09632cf8101244b30f2ae3c`）与
`image.tar_bytes`（`370305024`）为准（不要依赖 `.tar.sha256` 伴生文件）。

```bash
# 在存放 tar 的外部目录里自发现并校验
sha256sum *.tar            # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i <校验通过的那个 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.5.4$' | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:8b717d71338b2b3c91463711f5018c2a847b553655632beacdf3e53b2cb640fd，Size = 364988527
```

## 镜像瘦身审计

- profile：`repro-rebuild`（多阶段重建，允许瘦身）
- before_bytes：`599357802`（官方 `quay.io/argoproj/argocd:v3.5.4`）→ after_bytes：`364988527`
- methods：`multi-stage-strip-argocd-binary`、`slim-base-debian-bookworm-slim`、
  `drop-unused-binaries-helm-kustomize-git-lfs`、`apt-no-install-recommends-cleanup`
- 内容：官方 v3.5.4 `argocd` 二进制（strip）+ `debian:bookworm-slim` + `git 2.39.5 gnupg ca-certificates tini`；
  不含 helm / kustomize / git-lfs。因此 repo-server 的 helm/kustomize 相关路径在本镜像不可运行（见报告 §7）。

## 启动

```bash
docker run -d --name argocd_159562_r2 \
  -p 127.0.0.1:18086:8086 \
  --entrypoint /usr/local/bin/argocd \
  -e ARGOCD_BINARY_NAME=argocd-commit-server \
  argocd:3.5.4 \
  --address 0.0.0.0 --port 8086 --metrics-address 127.0.0.1 --metrics-port 8087
docker logs argocd_159562_r2     # 等 "starting grpc server"
docker port argocd_159562_r2     # 8086/tcp -> 127.0.0.1:18086
```

- 用 `-P` 代替固定映射时每次端口不同，需用 `docker port <容器名>` 现查；PoC 的 `--target` 填查询到的端口。
- 镜像默认 `USER argocd`（uid 999）；commit-server 未单独建软链，用 `ARGOCD_BINARY_NAME` 启用同一 `argocd` 二进制的子命令。
- 无默认凭据/口令；commit-server 3.5.4 的 gRPC 为明文 HTTP/2（仅在集群内部使用）。

## 一键验证

```bash
# 在 Docker 宿主、本项目目录内：
REPRO_NONCE=RV-manual01 python3 poc/cve-2026-159562.py --target 127.0.0.1:18086
# 末行应为：REPRO_VERDICT: PASS ...（含 sentinel 内容与对照结论）

# 或一体化（起抓包 + nonce 绑定 + 回写 MANIFEST）：
bash /path/to/vul/kit/scripts/repro-verify.sh poc/cve-2026-159562.py \
    --target 127.0.0.1:18086 --cve CVE-2026-159562 --capture-port 18086 \
    --update-manifest --timeout 180
# 末行应为：REPRO_VERIFY: PASS

# 抓包复核：
tshark -r evidence/CVE-2026-159562.pcap -Y 'frame contains "RV-ec3e791de72674b305bb7cd4"' \
    -T fields -e frame.number -e tcp.stream
```

预期现象：对照 A（良性分支）grpc-status 0；对照 B（仅 `hydrator.metadata -> .git/HEAD` 符号链接）
grpc-status 2 且消息含 `not a git repository`；对照 C（仅伪 bare 布局/config，无符号链接）grpc-status 0；
触发（布局 + config + 符号链接）后容器内 `/tmp/argocd_159562_<nonce>_pwned` 出现且内容为本次 nonce。

## 已知现象

- 触发请求的 gRPC 返回 `grpc-status 2` 与 `Author identity unknown` 属于**劫持生效**的表现：
  `.git/HEAD` 被覆写后 git 改用提交的 `config`（无用户身份），`.git/config` 中服务端设置的身份失效；
  不代表复现失败（判定请看 sentinel 与对照）。
- PoC 需要在其运行的机器上有 `docker` CLI 且当前用户可 `docker exec` 目标容器（用于在容器内建攻击仓库与读回 sentinel）。
- 运行后容器 `/tmp` 会留下 `/tmp/argocd_159562_<tag>/`（攻击仓库）与 sentinel 文件；`docker rm -f` 可清理。
- 同一容器重复用同一 `REPRO_NONCE` 手工跑会覆盖 sentinel（仍 PASS）；手工复跑建议换 nonce。
- commit-server 日志里 `dial tcp: lookup argocd-redis ... no such host`（若在 repo-server 角色启动时出现）
  只是缓存告警，不影响本漏洞路径。

## 安全声明

本环境仅用于本地回环（`127.0.0.1`）实验与验证，**严禁暴露到公网或不可信网络**。
PoC 会在容器内以 `argocd` 用户执行任意命令；请仅在隔离的实验环境运行。

## 这个环境不展示什么（边界）

- repo-server 侧的 kustomization.yaml 写路径在 3.5.4 实测只证明符号链接守卫放行指向 `.git` 的链接
  （对照 `../outside` 被拒），未复现出覆写 HEAD（checkout 为 detached HEAD，kustomize 解析失败于写盘前）；
  本镜像也不含 helm/kustomize 二进制。详见 `REPORT-CVE-2026-159562.md` §7。
- 已验证的 RCE 路径是公告点名的 commit-server（Source Hydrator）内部 gRPC 端点
  `CommitHydratedManifests`，由 PoC 直接调用；未覆盖真实 Kubernetes 部署中
  argocd-server → repo-server → commit-server 的完整链路。
- 未测试修复版本（3.4.19 / 3.5.13 / 3.6.7）的对照阻断；未覆盖 `PathDetails` 写路径、helm/OCI 源等。
- 按要求未做扩展检索（expanded=none）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159562 | PASS | 78 | evidence/CVE-2026-159562.pcap | poc/cve-2026-159562.py | REPORT-CVE-2026-159562.md | commit-server v3.5.4 CommitHydratedManifests on attacker target branch with hydrator.metadata->.git/HEAD and committed bare-repo config executed 'echo RV-ec3e791de72674b305bb7cd4 > /tmp/argocd_159562_RV-ec3e791de72674b305bb7cd4_pwned' as argocd (sentinel content=RV-ec3e791de72674b305bb7cd4); controls: benign grpc-status 0, symlink-only broke .git/HEAD ('not a git repository') without exec, layout-only without symlink grpc-status 0 without exec |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
