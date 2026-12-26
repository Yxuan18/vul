# Argo CD 3.5.4 —— 复现镜像 + CVE-2026-159568 复现交付

本目录是交付根目录：一个 **Argo CD v3.5.4** `argocd-server` 复现镜像（`role=repro`，单容器），
以及 CVE-2026-159568（CWE-79：`/api/badge` 把 Application 的 `status.health.status`、
`status.sync.status`、`status.operationState.syncResult.revisions` 原样插入徽章 SVG 而不转义；
被允许 `applications, create` 的普通用户可在创建 Application 时把脚本标记写进 status 字段，
该端点未认证、与 Argo CD 同源，任何登录用户打开徽章 URL 时脚本在其 origin 执行）的
PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159568.md`
- PoC：`poc/cve-2026-159568.py`；证据：`evidence/CVE-2026-159568.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`argocd:3.5.4_r3`；digest：`sha256:a86b615aa66e904848c232c8149a254d8944c7d1f7c2f93a97b25a15ac29bd8b`
  （`docker image inspect argocd:3.5.4_r3 --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**的外部 tar 目录（本机为 `/home/wsl/chat/docker_tar/`，也可放在
  自定义/默认 sibling `<项目>_artifacts` 目录）；**以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**
  （交付目录内不含任何 `*.tar`）。
- 构建：官方 `quay.io/argoproj/argocd:v3.5.4` 的 `argocd` 单二进制（v3.5.4，`argocd-server` 是它的符号链接）
  → `strip --strip-unneeded` → 放进 `debian:bookworm-slim`（仅 `ca-certificates tini`，
  `--no-install-recommends`，清理 apt 缓存/docs/man/locale）；去掉官方镜像里的 helm / kustomize / git-lfs /
  git / gnupg / UI 静态资源等。镜像内额外带一个 6.7MB 的静态 Go 小工具 `fake-k8s`
  （进程内内存版 Kubernetes API，仅监听容器内 `127.0.0.1:6443`）与 `seed.json` 预置状态，
  入口脚本先起 `fake-k8s` 再 `exec argocd-server --insecure --port 8080 --kubeconfig ...`。
  构建文件（Dockerfile、fake-k8s 源码、seed、entrypoint）已归档到兄弟目录 `argocd_3.5.4_r3_build/`。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=599357802`（官方 v3.5.4 镜像）→ `after_bytes=285495390`（本交付镜像）
  - `methods`：multi-stage-strip-argocd-binary、slim-base-debian-bookworm-slim、
    drop-unused-binaries-helm-kustomize-git-lfs-git-gnupg、apt-no-install-recommends-cleanup、
    minimal-in-memory-k8s-api-helper
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`verified_digest` 即本镜像 digest）

## 导入镜像

```bash
# 在外部 tar 目录内（例如 /home/wsl/chat/docker_tar/ 或你放置 tar 的目录）
sha256sum *.tar            # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i <tar 文件>  # 从外部 tar 目录导入
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^argocd:3\.5\.4_r3$'
docker image inspect argocd:3.5.4_r3 --format '{{.Id}}'   # 应为 sha256:a86b615a...（见上）
```

## 启动

```bash
docker run -d --name argocd_159568 -p 127.0.0.1:18085:8080 argocd:3.5.4_r3
# 等就绪（约 2–5 秒）
for i in $(seq 1 30); do docker logs argocd_159568 2>&1 | grep -q 'serving on port' && break; sleep 1; done
docker logs argocd_159568 2>&1 | tail -3
docker port argocd_159568        # 8080/tcp -> 127.0.0.1:18085
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' 'http://127.0.0.1:18085/api/badge?name=demo-app'   # 200
```

- 容器内只对外监听 `8080/tcp`（argocd-server API，`--insecure` 明文 HTTP）与 `8083/tcp`（metrics）；
  fake-k8s 仅监听容器内 `127.0.0.1:6443`，不发布到宿主机。
- 如果改用 `-P` 随机端口（或 `run-app.sh`），**每次重建端口都不同**，必须用 `docker port <容器名>` 现查；
  PoC 通过 `--target 127.0.0.1:<现查端口>` 指定。
- 预置状态（`seed.json`，仅用于复现，均写入 fake-k8s 的内存存储）：
  - `argocd-cm`：`statusbadge.enabled: "true"`（徽章功能默认关闭，必须显式开启）、
    `url: http://127.0.0.1:8080`、`accounts.attacker: login`、`admin.enabled: "false"`
  - `argocd-rbac-cm`：`role:app-dev` 仅允许 `applications create/get/list`（`default/*`），
    `g, attacker, role:app-dev`，`policy.default: role:readonly`
  - `argocd-secret`：`server.secretkey`（JWT 签名密钥，复现专用）、attacker 的 bcrypt 口令哈希
    （**预置口令 `repro-attacker-pass`**，仅本地复现用）
  - Application `demo-app`（良性对照：Healthy / Synced / revision a1b2c3d4e5f6）
- 安全声明：该环境 `--insecure` 明文 HTTP、预置弱口令、无 TLS；**仅供本地复现**，
  请只绑定 `127.0.0.1`，严禁暴露到公网或不可信网络。用完删除容器：`docker rm -f argocd_159568`。

## 一键验证

```bash
# 在项目目录内（交付根目录），需要本机 docker CLI 可用
bash /path/to/vul/kit/scripts/repro-verify.sh poc/cve-2026-159568.py \
    --target 127.0.0.1:18085 --cve CVE-2026-159568 \
    --capture-port 18085 --update-manifest --timeout 120
# 末行：REPRO_VERIFY: PASS

# 或者手工（nonce 自定）
REPRO_NONCE=RV-manual01 python3 poc/cve-2026-159568.py --target 127.0.0.1:18085
# 末行：REPRO_VERDICT: PASS ...
```

PoC 做 9 次真实 HTTP 请求（全部带 `X-Repro-Nonce` 头；末尾 `sleep 2s` 让 dumpcap 环形缓冲落盘）：

1. 对照-1 `GET /api/badge?name=demo-app&revision=true&keepFullRevision=true` → 200 SVG，0 个 `<script>`
2. 对照-2 `POST /api/v1/session` 错误口令 → 401
3. 低权限本地账号 `attacker` 登录 `POST /api/v1/session` → 200（令牌 / `Set-Cookie: argocd.token=...`）
4. 对照-3 `attacker` `DELETE /api/v1/applications/demo-app` → 403（RBAC 拒绝）
5. 对照-4 `GET /api/badge?name=<script>alert(1)</script>` → 400（name 参数 DNS 名校验）
6. 触发-1 `attacker` `POST /api/v1/applications?validate=false` → 创建 Application，把标记写进
   `status.health.status` / `status.sync.status` / `status.operationState.syncResult.revisions[0]`，
   200 且返回对象 status 原样保留（Application CRD 无 status 子资源：`subresources: {}`）
7. 触发-2 未认证 `GET /api/badge?name=<app>&revision=true&keepFullRevision=true` → 200
   `Content-Type: image/svg+xml`，SVG 可被 XML 解析且含 3 个原样 `<script>`（无 `&lt;script` 转义，
   无 CSP 头）
8. 影响面 `GET /api/v1/applications` 带受害者会话 Cookie → 200，列出应用（同源脚本可读该 API）
9. 对照-5 无凭据 `GET /api/v1/applications` → 401

## 已知现象（不是坏了）

- **Redis 告警**：本镜像不含 Redis；日志有 `dial tcp: lookup argocd-redis ... no such host` 与
  `Failed to resync revoked tokens. retrying again in 1 minute`。不影响本地口令登录、RBAC、徽章；
  令牌吊销列表不可用。
- **创建 Application 要点 `?validate=false`**：环境没有 repo-server 与目标集群，`validate=true`
  会返回 `error validating the repo: error getting cluster REST config: ... KUBERNETES_SERVICE_HOST and
  KUBERNETES_SERVICE_PORT must be defined`。这是环境限制，不是漏洞点。
- **fake-k8s 是内存版 Kubernetes API 替身**：不支持真实 CRD schema 校验、无 etcd/控制器；容器重启后
  写入的 Application 会回到 `seed.json` 的初始状态（故每次验证前建议重启容器拿干净状态）。
- **徽章响应只抓得到前几帧/少量包时**：WSL2 上 dumpcap 在 `stop` 即刻 SIGINT 时会丢最后一个 ring block；
  PoC 末尾已加 `sleep(2.0)`，若自行抓包请在最后一次请求后等约 2 秒再 `stop`。
- **admin 账号被禁用**：seed 里 `admin.enabled: "false"`，避免启动时写 `argocd-initial-admin-secret`
  （该写入走 core/v1 protobuf，fake-k8s 只实现了 JSON）。复现用预置本地账号 `attacker`。

## 这个环境不展示什么（边界）

- **没有真浏览器执行 JS**：证明到"响应为合法 SVG 文档 + 原样 `<script>` ×3 + `image/svg+xml` +
  无 CSP 阻止内联脚本"这一层；浏览器中的脚本执行、Cookie/localStorage 读取与带会话调用 API 未实测
  （同源 Cookie 会话可读 API 已单独实测 200）。
- **没有修复版本对照**：本机没有 3.4.19 / 3.5.13 / 3.6.7 等修复版本镜像/源码；非修复版本对照未做，
  受影响范围取自公告。
- **未在真实 kube-apiserver 上验证 CRD 语义**：`subresources: {}` 与三个字段为自由字符串取自
  v3.5.4 源码树的 `manifests/crds/application-crd.yaml`。
- 未测 `/api/badge?project=<p>` 聚合路径、`showAppName=true`、`revision=true` 不带
  `keepFullRevision=true`（revision 截断为 7 字符）时的可利用性。
- 未做候选扩展复现（按任务要求不运行 `nvd-search.sh`，`docs/` 为空）；本交付只针对 CVE-2026-159568。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159568 | PASS | 98 | evidence/CVE-2026-159568.pcap | poc/cve-2026-159568.py | REPORT-CVE-2026-159568.md | Argo CD v3.5.4 /api/badge 未转义：低权限账号 attacker 经 API 创建 Application（status.health.status / status.sync.status / operationState.syncResult.revisions 写入标记），未认证 GET /api/badge?name=xss-badge-rv-9dc0e53dca0b8164be7a5eb9&revision=true&keepFullRevision=true 返回 image/svg+xml，原样含 3 个 <script> 元素（如 <script>alert('XSS-health-RV-9dc0e53dca0b8164be7a5eb9@'+document.domain)</script>），SVG 可 XML 解析、无 CSP script-src；对照：良性 demo-app 徽章 0 个 script、非法 name -> 400、错误口令 -> 401、attacker delete -> 403、无凭据 API -> 401 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
