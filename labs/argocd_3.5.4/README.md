# Argo CD 3.5.4 —— 复现镜像 + CVE-2026-159572 / CVE-2026-159562 复现交付

本目录是交付根目录：一个 **Argo CD v3.5.4** 复现镜像（`role=repro`，单容器，同一镜像 digest），
以及两条漏洞的 PoC、抓包证据与复现报告（均在**同一镜像 digest** 上验证）：

- **CVE-2026-159572**（CWE-22 / CWE-59）：`GetManifestsWithFiles`（repo-server 内部
  `GenerateManifestWithFiles`）解压调用方提供的 tar 时只作文本路径检查、未解析前面条目已创建的
  符号链接，链式符号链接可把文件写到解压目录之外。
- **CVE-2026-159562**（GHSA-32j2-vqvw-hj3m / GHSA-m992-v75w-c7fm）：Argo CD 提交的符号链接指向
  clone 的 `.git` 目录，commit-server（Source Hydrator）hydration 时经链接覆写 `.git/HEAD`，
  其后 git 将 clone 根当作隐式 bare 仓库并读取提交的 `git config`，下一次 fetch 以服务用户执行任意命令。

交付内容：

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159572.md`、`REPORT-CVE-2026-159562.md`
- PoC：`poc/cve-2026-159572.py`、`poc/cve-2026-159562.py`
- 证据：`evidence/CVE-2026-159572.pcap`、`evidence/CVE-2026-159562.pcap`、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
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

同一镜像按要复现的 CVE 用不同入口启动（也可分别起两个容器）：

### A. repo-server —— CVE-2026-159572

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

### B. commit-server（Source Hydrator）—— CVE-2026-159562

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

### 通用安全声明

- 镜像服务无认证且可被利用写文件/执行命令，**仅供本地复现**；请只绑定 `127.0.0.1`，
  严禁暴露到公网或不可信网络。用完删除容器：`docker rm -f argocd_159572` / `docker rm -f argocd_159562_r2`。

## 一键验证

### CVE-2026-159572（repo-server，端口 18081）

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

### CVE-2026-159562（commit-server，端口 18086）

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

## 已知现象（不是坏了）

- **Redis 连接告警**：本镜像不含 Redis；repo-server 每次生成清单后会打印
  `dial tcp: lookup argocd-redis ... no such host` / `manifest cache set error` 告警。
  不影响请求处理与清单返回（对照-1 正常返回 ConfigMap 即证明）。commit-server 角色若出现同样告警也只是缓存告警。
- **CVE-2026-159572 触发请求最后返回错误而不是 200/OK**：`streamed files contains out-of-bounds symlinks. file: x/link`。
  这是解压完成后的 `CheckOutOfBoundsSymlinks` 守卫报错，**写入已在此前完成**；判定看的是容器内文件。
- **CVE-2026-159572 覆盖 `/home/argocd/.profile`**：PoC 触发时会覆盖容器内该文件（演示覆写已存在文件），
  容器是一次性的；同一容器上同 nonce 手工重跑会让"覆盖前后不同"对照失败，重跑请换新容器或换 `REPRO_NONCE`。
- **CVE-2026-159562 触发请求的 gRPC 返回 `grpc-status 2` 与 `Author identity unknown`** 属于**劫持生效**的表现：
  `.git/HEAD` 被覆写后 git 改用提交的 `config`（无用户身份），`.git/config` 中服务端设置的身份失效；
  不代表复现失败（判定请看 sentinel 与对照）。
- **CVE-2026-159562 PoC 需要 docker CLI**：PoC 需要在其运行的机器上有 `docker` CLI 且当前用户可 `docker exec`
  目标容器（用于在容器内建攻击仓库与读回 sentinel）。运行后容器 `/tmp` 会留下 `/tmp/argocd_159562_<tag>/`
  （攻击仓库）与 sentinel 文件；`docker rm -f` 可清理。同一容器重复用同一 `REPRO_NONCE` 手工跑会覆盖 sentinel
  （仍 PASS）；手工复跑建议换 nonce。
- 本镜像没有 `helm` / `kustomize` / `git-lfs`：Helm/Kustomize 源无法生成清单（两条 CVE 复现不需要）；
  Directory 源与流式文件（`GenerateManifestWithFiles`）正常。
- 容器以 uid 999（argocd）运行，`/home/argocd` 与 `/tmp` 可写；真实 K8s 部署 repo-server 默认
  `readOnlyRootFilesystem: true`（可写处只有 `/tmp` 和挂载卷）——`/tmp` 越界写入在那种部署下同样成立。

## 这个环境不展示什么（边界）

CVE-2026-159572：
- 不包含 `argocd-server` / 认证 / RBAC：PoC 直接调 repo-server 的内部 gRPC
  `GenerateManifestWithFiles`；公告所说的 API server 入口
  `ApplicationService/GetManifestsWithFiles`（`applications, get` RBAC 后转发）未在本环境验证。
- 本镜像只有一个 `argocd-repo-server` 进程，**没有独立 CMP sidecar**：公告提到的第二条利用链
  （替换 CMP 插件可执行文件 → 下次清单生成时 RCE）未在本环境复现；本镜像只证明 repo-server
  路径上的任意文件写入/覆写原语。
- 只实测了 v3.5.4（受影响）与官方 v3.5.5（修复对照，需另行拉取镜像，不在本交付 tar 内）；
  2.4.0–3.4.x、3.6.0-rc1/rc2 等其它受影响版本未测。
- 未做候选扩展复现（`docs/` 为空）；只针对 CVE-2026-159572。

CVE-2026-159562：
- repo-server 侧的 kustomization.yaml 写路径在 3.5.4 实测只证明符号链接守卫放行指向 `.git` 的链接
  （对照 `../outside` 被拒），未复现出覆写 HEAD（checkout 为 detached HEAD，kustomize 解析失败于写盘前）；
  本镜像也不含 helm/kustomize 二进制。详见 `REPORT-CVE-2026-159562.md` §7。
- 已验证的 RCE 路径是公告点名的 commit-server（Source Hydrator）内部 gRPC 端点
  `CommitHydratedManifests`，由 PoC 直接调用；未覆盖真实 Kubernetes 部署中
  argocd-server → repo-server → commit-server 的完整链路。
- 未测试修复版本（3.4.19 / 3.5.13 / 3.6.7）的对照阻断；未覆盖 `PathDetails` 写路径、helm/OCI 源等。
- 按要求未做扩展检索（expanded=none）。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159572 | PASS | 76 | evidence/CVE-2026-159572.pcap | poc/cve-2026-159572.py | REPORT-CVE-2026-159572.md | chained-symlink tar via GetManifestsWithFiles wrote /tmp/argocd_159572_escaped_RV-87e717796b1cb70e8a9d6e16.txt and /home/argocd/argocd_159572_escaped_RV-87e717796b1cb70e8a9d6e16.txt and overwrote /home/argocd/.profile outside repo-server workdir; benign stream grpc-status 0, zip-slip/direct-symlink rejected; post-extraction guard msg=streamed files contains out-of-bounds symlinks. file: x/link |
| CVE-2026-159562 | PASS | 78 | evidence/CVE-2026-159562.pcap | poc/cve-2026-159562.py | REPORT-CVE-2026-159562.md | commit-server v3.5.4 CommitHydratedManifests on attacker target branch with hydrator.metadata->.git/HEAD and committed bare-repo config executed 'echo RV-ec3e791de72674b305bb7cd4 > /tmp/argocd_159562_RV-ec3e791de72674b305bb7cd4_pwned' as argocd (sentinel content=RV-ec3e791de72674b305bb7cd4); controls: benign grpc-status 0, symlink-only broke .git/HEAD ('not a git repository') without exec, layout-only without symlink grpc-status 0 without exec |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
