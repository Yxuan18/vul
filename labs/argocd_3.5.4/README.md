# Argo CD 3.5.4 —— 复现镜像 + CVE-2026-159572 复现交付

本目录是交付根目录：一个 **Argo CD v3.5.4** `argocd-repo-server` 复现镜像（`role=repro`，单容器），
以及 CVE-2026-159572（CWE-22 / CWE-59：`GetManifestsWithFiles`
（repo-server 内部 `GenerateManifestWithFiles`）解压调用方提供的 tar 时只作文本路径检查、
未解析前面条目已创建的符号链接，链式符号链接可把文件写到解压目录之外）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159572.md`
- PoC：`poc/cve-2026-159572.py`；证据：`evidence/CVE-2026-159572.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`argocd:3.5.4`；digest：`sha256:8b717d71338b2b3c91463711f5018c2a847b553655632beacdf3e53b2cb640fd`
  （`docker image inspect argocd:3.5.4 --format '{{.Id}}'` 应一致）
- 交付 tar：位于**交付目录之外**的外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/`，也可放在
  自定义/默认 sibling `<项目>_artifacts` 目录，归你放置），文件名如 `argocd_3.5.4.tar`；
  **以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（不要依赖 `.tar.sha256` 伴生文件）。
  交付目录内不含任何 `*.tar`。
- 构建：官方 `quay.io/argoproj/argocd:v3.5.4` 的 `argocd` 单二进制（v3.5.4）→
  `strip --strip-unneeded`（249,601,974 → 187,245,032 bytes）→ 放入 `debian:bookworm-slim`
  （`git gnupg ca-certificates tini`，`--no-install-recommends`，清理 apt 缓存/docs/man/locale），
  复制官方 `gpg-wrapper.sh` / `git-verify-wrapper.sh`，创建 uid/gid 999 `argocd` 用户与
  `/app/config/gpg/{source,keys}`；去掉官方镜像中的 `helm`、`kustomize`、`git-lfs` 与上游 ubuntu 层。
  构建文件（Dockerfile 等）已归档到兄弟目录 `argocd_3.5.4_build/`（不在交付目录内）。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=599357802`（官方 v3.5.4 镜像）→ `after_bytes=364988527`（本交付镜像）
  - `methods`：multi-stage-strip-argocd-binary、slim-base-debian-bookworm-slim、drop-unused-binaries（helm/kustomize/git-lfs）、apt-no-install-recommends-and-cleanup
  - 瘦身后重新跑过 v3.5.4 镜像上的完整 PoC 验证（`verified_digest` 即本镜像 digest）

## 导入镜像

```bash
# 在外部 tar 目录内（例如 /home/wsl/chat/docker_tar/ 或你放置 tar 的目录）
sha256sum *.tar            # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i *.tar       # 从外部 tar 目录导入
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^argocd:3\.5\.4$'
docker image inspect argocd:3.5.4 --format '{{.Id}}'   # 应为 sha256:8b717d71...（见上）
```

## 启动

```bash
docker run -d --name argocd_159572 -p 127.0.0.1:18081:8081 argocd:3.5.4
# 等就绪（约 2–5 秒，gpg keyring 初始化后监听）
for i in $(seq 1 30); do docker logs argocd_159572 2>&1 | grep -q 'listening on' && break; sleep 1; done
docker logs argocd_159572 2>&1 | tail -2
docker port argocd_159572      # 8081/tcp -> 127.0.0.1:18081
```

- 容器内只监听 `8081/tcp`（repo-server gRPC h2c，明文；启动参数镜像默认
  `--disable-tls --client-ca-path "" --port 8081 --loglevel info`）。
- 如果改用 `-P` 随机端口（或 `run-app.sh`），**每次重建端口都不同**，必须用 `docker port <容器名>` 现查；
  PoC 通过 `docker ps` 的端口映射自动定位容器，因此给 `--target 127.0.0.1:<现查端口>` 即可。
- 默认无任何账号/口令/认证（本镜像没有 argocd-server / dex / RBAC；PoC 直接调 repo-server 内部 gRPC）。
- 安全声明：该服务无认证且可被利用写文件，**仅供本地复现**；请只绑定 `127.0.0.1`，
  严禁暴露到公网或不可信网络。用完删除容器：`docker rm -f argocd_159572`。

## 一键验证

```bash
# 在项目目录内（交付根目录），需要本机 docker CLI 可用（PoC 用 docker exec 读回容器内落盘证据）
bash /path/to/vul/kit/scripts/repro-verify.sh poc/cve-2026-159572.py \
    --target 127.0.0.1:18081 --cve CVE-2026-159572 \
    --capture-port 18081 --update-manifest --timeout 120
# 末行：REPRO_VERIFY: PASS

# 或者手工（nonce 自定）
REPRO_NONCE=RV-manual01 python3 poc/cve-2026-159572.py --target 127.0.0.1:18081
# 末行：REPRO_VERDICT: PASS ...
```

PoC 做 4 次真实 gRPC/HTTP2 请求（`/repository.RepoServerService/GenerateManifestWithFiles`）：
1. 对照-1 正常 tgz → `grpc-status 0` + 返回 ConfigMap 清单
2. 对照-2 zip-slip `../` 条目 → 被拒（`illegal filepath in archive`）且无落盘
3. 对照-3 直接越界符号链接 → 被拒（`illegal filepath in symlink`）
4. 触发：链式符号链接 tgz（`a/b/c/s -> ../../../x`；经它落到 `<dst>/x/link -> ../..` 与
   `<dst>/x/root -> ../../..`；再经两条链接写常规文件）→ 文件写到解压目录之外：
   `/tmp/argocd_159572_escaped_<nonce>.txt`、`/home/argocd/argocd_159572_escaped_<nonce>.txt`，
   并覆盖已存在的 `/home/argocd/.profile`；随后 repo-server 才以
   `streamed files contains out-of-bounds symlinks. file: x/link` 返回 grpc-status 2。

PoC 会用 `docker exec` 读回上述文件并核对内容含本次 `REPRO_NONCE`。

## 已知现象（不是坏了）

- **Redis 连接告警**：本镜像不含 Redis；repo-server 每次生成清单后会打印
  `dial tcp: lookup argocd-redis ... no such host` / `manifest cache set error` 告警。
  不影响请求处理与清单返回（对照-1 正常返回 ConfigMap 即证明）。
- **触发请求最后返回错误而不是 200/OK**：`streamed files contains out-of-bounds symlinks. file: x/link`。
  这是解压完成后的 `CheckOutOfBoundsSymlinks` 守卫报错，**写入已在此前完成**；判定看的是容器内文件。
- **覆盖 `/home/argocd/.profile`**：PoC 触发时会覆盖容器内该文件（演示覆写已存在文件），容器是一次性的；
  同一容器上同 nonce 手工重跑会让"覆盖前后不同"对照失败，重跑请换新容器或换 `REPRO_NONCE`。
- 本镜像没有 `helm` / `kustomize` / `git-lfs`：Helm/Kustomize 源无法生成清单（本 CVE 复现不需要）；
  Directory 源与流式文件（`GenerateManifestWithFiles`）正常。
- 容器以 uid 999（argocd）运行，`/home/argocd` 与 `/tmp` 可写；真实 K8s 部署 repo-server 默认
  `readOnlyRootFilesystem: true`（可写处只有 `/tmp` 和挂载卷）——`/tmp` 越界写入在那种部署下同样成立。

## 这个环境不展示什么（边界）

- 不包含 `argocd-server` / 认证 / RBAC：PoC 直接调 repo-server 的内部 gRPC
  `GenerateManifestWithFiles`；公告所说的 API server 入口
  `ApplicationService/GetManifestsWithFiles`（`applications, get` RBAC 后转发）未在本环境验证。
- 本镜像只有一个 `argocd-repo-server` 进程，**没有独立 CMP sidecar**：公告提到的第二条利用链
  （替换 CMP 插件可执行文件 → 下次清单生成时 RCE）未在本环境复现；本镜像只证明 repo-server
  路径上的任意文件写入/覆写原语。
- 只实测了 v3.5.4（受影响）与官方 v3.5.5（修复对照，需另行拉取镜像，不在本交付 tar 内）；
  2.4.0–3.4.x、3.6.0-rc1/rc2 等其它受影响版本未测。
- 未做候选扩展复现（`docs/` 为空）；本交付只针对 CVE-2026-159572。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159572 | PASS | 76 | evidence/CVE-2026-159572.pcap | poc/cve-2026-159572.py | REPORT-CVE-2026-159572.md | chained-symlink tar via GetManifestsWithFiles wrote /tmp/argocd_159572_escaped_RV-87e717796b1cb70e8a9d6e16.txt and /home/argocd/argocd_159572_escaped_RV-87e717796b1cb70e8a9d6e16.txt and overwrote /home/argocd/.profile outside repo-server workdir; benign stream grpc-status 0, zip-slip/direct-symlink rejected; post-extraction guard msg=streamed files contains out-of-bounds symlinks. file: x/link |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
