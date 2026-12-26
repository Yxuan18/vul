# Argo CD 3.4.10 —— 复现镜像 + CVE-2026-159564 复现交付

本目录是交付根目录：一个 **Argo CD v3.4.10**（`argocd-server` + `argocd-repo-server`）复现镜像
（`role=repro`，单容器），以及 CVE-2026-159564（CWE-88：已认证且具备 `applications, get` 权限的用户
可通过 `ApplicationService/GetManifestsWithFiles` 上传含 `helmCharts[].releaseName = "--post-renderer=/bin/sh"`
的 Kustomization；repo-server 执行 `kustomize build --enable-helm` 时，内置 kustomize v5.8.1 把
`releaseName` 原样当 `helm template` 的位置参数传递，helm v3.19.4 的 `--post-renderer` 接受可执行文件
路径，于是把渲染出的（攻击者可控）YAML 喂给 `/bin/sh`，YAML 行内的 `$(...)` 被 shell 执行，从而以
repo-server 用户身份执行命令、读取仓库内容/凭据）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159564.md`
- PoC：`poc/cve-2026-159564.py`；证据：`evidence/CVE-2026-159564.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`argocd:3.4.10`；digest：`sha256:322fec2e50c62cb7836860d48aea33122d398998fc913f8cf7351f124348ff72`
  （`docker image inspect argocd:3.4.10 --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**的外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/argocd_3.4.10.tar`，
  同一 inode 另以硬链接出现在默认 sibling `/home/wsl/chat/argocd_3.4.10_artifacts/argocd_3.4.10.tar`，
  两处 sha256/字节数一致）；**以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（交付目录内不含
  任何 `*.tar`）。门禁：`clean-delivery.sh <项目根> --tar-dir /home/wsl/chat/docker_tar`（或默认 sibling）。
- 构建：官方 `quay.io/argoproj/argocd:v3.4.10`（551MB）的 `argocd`（v3.4.10，commit 信息见镜像内
  `argocd version --short`）、`kustomize v5.8.1`、`helm v3.19.4` 三个二进制 → `strip --strip-unneeded`
  → 放进 `debian:bookworm-slim`（仅 `ca-certificates tini git gnupg`，`--no-install-recommends`，清理
  apt 缓存/docs/man/locale）；去掉官方镜像里的各 controller、dex、notifications、UI 静态资源、git-lfs
  （helm/kustomize **保留**，它们是本 CVE 利用链必需组件）。镜像内另有静态 Go 小工具 `fake-k8s`
  （9.9MB，进程内内存版 Kubernetes API，仅监听容器内 `127.0.0.1:6443`，提供 ConfigMap/Secret/
  Application/AppProject 与 cluster/repo 注册、`/version` 与 discovery）与 `seed.json` 预置状态。
  构建文件（Dockerfile、entrypoint、seed.json、fake-k8s 源码）已归档到兄弟目录 `argocd_3.4.10_build/`。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=565570830`（官方 v3.4.10 镜像）→ `after_bytes=429623180`（本交付镜像）
  - `methods`：multi-stage-strip-argocd-helm-kustomize-binaries、slim-base-debian-bookworm-slim、
    drop-unused-argocd-suite-controllers-dex-notifications-ui-git-lfs、apt-no-install-recommends-cleanup、
    minimal-in-memory-k8s-api-helper
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`verified_digest` 即本镜像 digest）

## 导入镜像

```bash
# 在外部 tar 目录内（例如 /home/wsl/chat/docker_tar/ 或你放置 tar 的目录）
sha256sum argocd_3.4.10.tar    # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i argocd_3.4.10.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^argocd:3\.4\.10$'
docker image inspect argocd:3.4.10 --format '{{.Id}}'   # 应为 sha256:322fec2e...（见上）
```

## 启动

```bash
docker run -d --name argocd_159564 -p 127.0.0.1:18095:8080 argocd:3.4.10
# 等就绪（约 6–10 秒；repo-server 先初始化 GnuPG keyring，再起 argocd-server）
for i in $(seq 1 30); do docker logs argocd_159564 2>&1 | grep -q 'serving on port 8080' && break; sleep 1; done
docker logs argocd_159564 2>&1 | grep -E 'argocd-repo-server is listening|serving on port 8080'
docker port argocd_159564        # 8080/tcp -> 127.0.0.1:18095
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' \
  -X POST 'http://127.0.0.1:18095/api/v1/session' -H 'Content-Type: application/json' \
  -d '{"username":"attacker","password":"repro-attacker-pass"}'   # 200
```

- 容器内对外只监听 `8080/tcp`（argocd-server API，`--insecure` 明文 HTTP + h2c gRPC）；`argocd-repo-server`
  （`127.0.0.1:8081`，`--disable-tls`）与 `fake-k8s`（`127.0.0.1:6443`）只在容器内回环，不发布到宿主机。
- 如果改用 `-P` 随机端口（或 `run-app.sh`），**每次重建端口都不同**，必须用 `docker port <容器名>` 现查；
  PoC 通过 `docker ps` 的端口映射自动定位容器，给 `--target http://127.0.0.1:<现查端口>` 即可。
- 预置状态（`seed.json`，均写入 fake-k8s 的内存存储）：
  - `argocd-cm`：`url: http://127.0.0.1:8080`、`accounts.attacker: login`、`admin.enabled: "false"`、
    **`kustomize.buildOptions: "--enable-helm"`**（本 CVE 的前置配置：kustomize 必须开启 `--enable-helm`
    才会调用 helm 做 chart 通胀；上游默认空，属文档化的管理员配置项）、legacy `repositories:` 一条
  - Secret `argocd-repo-fake`（label `argocd.argoproj.io/secret-type=repository`，
    `url: https://example.invalid/argocd-lab.git`）
  - Secret `argocd-cluster-fake`（label `...=cluster`，`server: http://127.0.0.1:6443`，
    使 API server 能取 `/version` 与 discovery 后把请求转发给 repo-server）
  - `argocd-rbac-cm`：`policy.default: ""`（默认拒绝）、
    `policy.csv`: `p, role:kust-user, applications, get, default/kustomize-app, allow`、
    `g, attacker, role:kust-user`（**未**授予 `restricted-app` 任何权限，用作 RBAC 对照）
  - `argocd-secret`：`server.secretkey`（JWT 签名密钥，复现专用）、attacker 的 bcrypt 口令哈希
    （预置口令 `repro-attacker-pass`，仅本地复现用）
  - `AppProject default`（`destinations: [{namespace: "*", server: "*"}]`，`sourceRepos: ["*"]`）
  - Application `kustomize-app`（`source.repoURL=https://example.invalid/argocd-lab.git`、`path=app`、
    `kustomize: {}`、`destination.server=http://127.0.0.1:6443`）；Application `restricted-app`（同 source）
- 安全声明：镜像带弱预置口令（`attacker` / `repro-attacker-pass`）和 repo-server 命令执行路径，
  **仅供本地复现**；请只绑定 `127.0.0.1`，严禁暴露到公网或不可信网络。用完删除容器：
  `docker rm -f argocd_159564`。

## 一键验证

```bash
# 在项目目录内（交付根目录），需要本机 docker CLI 可用（PoC 用 docker exec 读回容器内证明文件）
bash /path/to/vul/kit/scripts/repro-verify.sh poc/cve-2026-159564.py \
    --target http://127.0.0.1:18095 --cve CVE-2026-159564 \
    --capture-port 18095 --update-manifest --timeout 180
# 末行：REPRO_VERIFY: PASS

# 或者手工（nonce 自定）
REPRO_NONCE=RV-manual01 python3 poc/cve-2026-159564.py --target http://127.0.0.1:18095
# 末行：REPRO_VERDICT: PASS ...
```

PoC 做 1 次 HTTP 登录 + 4 次真实 gRPC/HTTP2 流式请求（`/application.ApplicationService/GetManifestsWithFiles`）：
1. `POST /api/v1/session`（attacker / 预置口令）→ 200 + JWT
2. 对照-1 不带 token 调用 → `grpc-status 16`（`no session information`），无副作用
3. 对照-2 带 token 但改打 `restricted-app`（无 `applications,get`）→ `grpc-status 7`（`permission denied`）
4. 对照-3 带 token、正常 `releaseName: myrel` → `grpc-status 0`，返回 ConfigMap 清单，
   commands 含 `kustomize build ./app --enable-helm ...`，无命令执行
5. 触发 `releaseName: --post-renderer=/bin/sh` + chart 模板值 `$(...)` → RPC 非 0，但
   `/tmp/argocd_159564_proof_<nonce>.txt` 已写入（`uid=999(argocd)`、nonce、上传归档中
   `repo-credentials.txt` 内容、repo-server 环境 `HELM_*`/`ARGOCD_APP_*`），PoC 用 `docker exec` 读回核对

## 已知现象（不是坏了）

- **Redis 连接告警**：本镜像不含 Redis；argocd-server / repo-server 持续打印
  `dial tcp: lookup argocd-redis ... no such host`。不影响请求处理（对照-3 正常返回清单即证明）。
  **触发请求**返回给客户端的信息会被这条缓存错误覆盖（真实 kustomize/helm 错误在 repo-server 日志里）。
- **触发请求最后返回错误而不是 grpc 0**：这是 helm 把渲染 YAML 喂给 `/bin/sh` 后 `/bin/sh` 以
  `exit status 127` 结束、kustomize 传播错误所致；**命令替换已在此前执行**；判定看的是容器内证明文件。
- **无 UI 静态资源**：`argocd-server` 打印 `Static assets directory "/shared/app" does not exist`，只用内嵌资源。
- 容器以 uid 999（argocd）运行，`/home/argocd` 与 `/tmp` 可写；真实 K8s 部署 repo-server 默认
  `readOnlyRootFilesystem: true`（可写处只有 `/tmp` 与挂载卷）—— 本 PoC 写入 `/tmp`，那种部署下同样成立。
- 同一容器上重复跑同一 nonce 手工测试时，证明文件已存在会让“前置：证明文件不存在”失败；
  重跑请换新容器或换 `REPRO_NONCE`（`repro-verify.sh` 每次自动生成新 nonce，不受影响）。

## 这个环境不展示什么（边界）

- 只实测 **Argo CD v3.4.10**（内置 kustomize v5.8.1 + helm v3.19.4）：公告链路成立，PASS。
  官方 v3.4.18 已内置 kustomize v5.8.3（`releaseName must not start with '-'` 拒绝，未触发）；
  v3.5.0 / v3.5.4 内置 kustomize v5.8.1 + **helm v4.2.1**，helm v4 的 `--post-renderer` 只接受
  postrenderer/v1 插件名（实测报 `plugin: {Name:/bin/sh Type:postrenderer/v1} not found`），
  公告的 `/bin/sh` 直通利用在 3.5.x 官方镜像上不成立；v3.5.13（修复版）内置 kustomize v5.8.3 拒绝。
  详见报告 §7（未进一步寻找 helm v4 下的替代参数注入利用）。
- PoC 走 API server 的 `ApplicationService/GetManifestsWithFiles`（客户端流式上传 tar.gz），
  经 `argocd-server` 转发到 repo-server 的 `GenerateManifestWithFiles`；**未**单独测 Git 仓库 checkout
  的非流式 `GenerateManifests` 路径、**未**测 Helm 类型 Application（`source.helm`）参数注入、**未**测
  2.1.0–3.4.x 其它版本 / 3.6.x、**未**测 UI/CLI 端到端交互、**未**测集群侧副作用。
- 本镜像只有一个 `argocd-server` + 一个 `argocd-repo-server` 进程与内存版 K8s API（`fake-k8s`），
  无 Redis、无 TLS、无 dex/SSO。
- 未做候选扩展复现（`docs/` 为空）；本交付只针对 CVE-2026-159564。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159564 | PASS | 94 | evidence/CVE-2026-159564.pcap | poc/cve-2026-159564.py | REPORT-CVE-2026-159564.md | Argo CD v3.4.10: authenticated attacker with applications,get on default/kustomize-app uploaded a Kustomization via GetManifestsWithFiles with helmCharts releaseName --post-renderer=/bin/sh; repo-server ran `kustomize build --enable-helm` -> `helm template --post-renderer=/bin/sh`, /bin/sh executed $(...) from the rendered ConfigMap as uid=999(argocd) and wrote /tmp/argocd_159564_proof_RV-9edd9b2476f835554fd303cd.txt (nonce=RV-9edd9b2476f835554fd303cd, repo-credentials.txt content + env); controls: no-token grpc 16, restricted-app grpc 7 permission denied, benign releaseName grpc 0 no exec |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
