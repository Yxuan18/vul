# Argo CD 3.0.0 —— 复现镜像 + CVE-2026-159577 复现交付

本目录是交付根目录：一个 **Argo CD v3.0.0**（官方 `argocd-server` 单二进制 + 内存版 k8s API 替身
`fake-k8s`）复现镜像（`role=repro`，单容器），以及 3 条 CVE 的 PoC、抓包证据与复现报告：

- **CVE-2026-159577**（种子；CWE-129：`argocd-server` 未认证的 `POST /api/webhook` 端点把 GitHub
  push 事件交给 webhook worker goroutine 处理；当 `repository.html_url` 没有路径（如
  `https://github.com`）时 `util/webhook` 的 `getURLRegex()` 对空字符串执行 `EscapedPath()[1:]`，
  越界 panic（`slice bounds out of range [1:0]`）；v3.0.0 worker 没有 recover，panic 终止整个
  `argocd-server` 进程 → 未认证拒绝服务）→ `REPORT-CVE-2026-159577.md`
- **CVE-2026-159566**（扩展；CWE-476：认证前 `bug21955WorkaroundInterceptor` 对 repository gRPC
  请求的可选子消息不做 nil 判断，未认证发送空 protobuf 消息（空 gRPC-Web 帧）即可 panic 打死
  `argocd-server`）→ `REPORT-CVE-2026-159566.md`
- **CVE-2026-159568**（扩展；CWE-79：未认证 `/api/badge` 把 Application 的 status 字段
  （health / sync status / operationState.syncResult.revision）原样插入 SVG，无 XML 转义、
  无阻断 CSP → 存储型 XSS）→ `REPORT-CVE-2026-159568.md`

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159577.md`、`REPORT-CVE-2026-159566.md`、`REPORT-CVE-2026-159568.md`
- PoC：`poc/cve-2026-159577.py`、`poc/cve-2026-159566.py`、`poc/cve-2026-159568.py`
- 证据：`evidence/CVE-2026-159577.pcap`、`evidence/CVE-2026-159566.pcap`、
  `evidence/CVE-2026-159568.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-159577-nvd-candidates.md`（关键词 `argo-cd`（cpe），通道 `cveorg`
  （NVD 不可达），命中 95、候选 94、已选 5：159562/159564/159565/159566/159568；
  159566、159568 已复现 PASS，159562/159564/159565 因镜像不含 repo-server/helm/kustomize 未尝试）
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`argocd:3.0.0`；digest：
  `sha256:21c4466e9b185db2cce2b6bdd1855df182cfb458714f679482d56940af942c02`
  （`docker image inspect argocd:3.0.0 --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**（本机：`/home/wsl/chat/docker_tar/argocd_3.0.0.tar`）；
  **以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（交付目录内不含任何 `*.tar`）。
- 构建：官方 `quay.io/argoproj/argocd:v3.0.0` 的 `/usr/local/bin/argocd` 单二进制 →
  host 上 `strip --strip-unneeded`（150MB）→ 放进 `debian:bookworm-slim`（不用 apt：`tini` 与
  CA bundle 直接从上游镜像复制）；去掉官方镜像里的 helm / kustomize / UI 静态资源与其它组件。
  镜像内带静态 Go 小工具 `fake-k8s`（6.7MB，内存版 kube-apiserver 替身，仅监听容器内
  `127.0.0.1:6443`）与 `seed.json` 预置状态；入口脚本先起 `fake-k8s`，再
  `exec argocd-server --insecure --port 8080`（不传 `--application-namespaces`，只管理 `argocd`
  控制平面命名空间）。构建文件已归档到兄弟目录 `/home/wsl/chat/argocd_3.0.0_buildctx/`（不随交付）。
  - 注意：镜像**不含** `argocd-repo-server` / `argocd-commit-server` / `helm` / `kustomize`，
    因此需要这些组件的候选（CVE-2026-159562 / 159564 / 159565）未在本环境复现。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=505544189`（官方 v3.0.0 镜像）→
    `after_bytes=232179820`（本交付镜像）
  - `methods`：multi-stage-build-from-official-argocd-v3.0.0、strip-argocd-multiplexed-binary、
    slim-base-debian-bookworm-slim-copy-tini-ca-from-upstream-no-apt、
    drop-unused-argocd-suite-components-helm-kustomize-ui-dex-notifications-controllers、
    minimal-in-memory-k8s-api-helper
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`verified_digest` 即本镜像 digest）。

## 导入镜像

```bash
# 在外部 tar 文件所在目录
sha256sum <外部 tar 文件>     # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i <外部 tar 文件>
docker image inspect argocd:3.0.0 --format '{{.Id}}'   # 应为 sha256:21c4466e...（见上）
```

## 启动与安全警告

```bash
docker run -d --name argocd_159577 -p 127.0.0.1:<宿主端口>:8080 argocd:3.0.0
for i in $(seq 1 45); do docker logs argocd_159577 2>&1 | grep -q 'serving on port 8080' && break; sleep 1; done
docker port argocd_159577
curl -sS --noproxy '*' http://127.0.0.1:<宿主端口>/api/version   # {"Version":"v3.0.0+e98f483"}
```

- 容器只对外监听 `8080/tcp`（`argocd-server --insecure` 明文 HTTP）；`fake-k8s`（`127.0.0.1:6443`）
  只在容器内回环，不发布到宿主。
- 预置账号（`admin`、`attacker`）为固定弱口令（bcrypt 哈希写在镜像内
  `/etc/argocd-repro/seed.json`，仅供隔离环境复现）。
- 镜像内 `fake-k8s`（6443/tcp）**没有认证/授权**，任何能访问该端口的人都能读写内存里的对象
  （真实 kube-apiserver 有认证，此处是替身）。
- 镜像不带 `/bin/sh` 之外的工具，`argocd-server` 以 uid 999 运行。
- **严禁把本容器暴露到公网或不可信网络**：只在本机隔离环境/回环地址使用；触发漏洞会直接打死
  `argocd-server`（容器退出），用完 `docker rm -f argocd_159577`。
- CVE-2026-159568 复现需要 `argocd-cm` 的 `statusbadge.enabled: "true"`（默认关闭）：从兄弟目录
  `argocd_3.0.0_buildctx/seed.json` 生成 `work/seed-badge.json` 并在 `docker run` 时以
  `-v "$PWD/work/seed-badge.json:/etc/argocd-repro/seed.json:ro"` 只读挂载（镜像不变），
  详见 `REPORT-CVE-2026-159568.md` §3–§4。

## 复现

```bash
# 起容器后（CVE-2026-159577 / 159566 的 PoC 会打死 argocd-server，重跑需重新起容器）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159577.py \
     --target http://127.0.0.1:<宿主端口> --cve CVE-2026-159577 \
     --capture-port <宿主端口> --update-manifest   # 末行：REPRO_VERIFY: PASS
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159566.py \
     --target http://127.0.0.1:<宿主端口> --cve CVE-2026-159566 \
     --capture-port <宿主端口> --update-manifest   # 末行：REPRO_VERIFY: PASS
# CVE-2026-159568：用带 statusbadge.enabled=true 的 seed 挂载起容器后再跑
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159568.py \
     --target http://127.0.0.1:<宿主端口> --cve CVE-2026-159568 \
     --capture-port <宿主端口> --update-manifest   # 末行：REPRO_VERIFY: PASS
```

详细前置条件、对照、证据与边界见各 `REPORT-CVE-*.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159577 | PASS | 90 | evidence/CVE-2026-159577.pcap | poc/cve-2026-159577.py | REPORT-CVE-2026-159577.md | unauthenticated GitHub push webhook with pathless repository.html_url=https://github.com panics argocd-server v3.0.0 webhook worker goroutine (slice bounds out of range [1:0] at util/webhook getURLRegex urlObj.EscapedPath()[1:], no recover) and kills the process; before it /api/version returned 200 '{"Version":"v3.0.0+e98f483"}'; controls: push event with URL path https://github.com/attacker/repo got HTTP 200 and server stayed up, pathless URL without X-GitHub-Event got HTTP 400 and server stayed up; after the trigger TCP port is closed and /api/version fails in 6/6 probes; checks=7/7 |
| CVE-2026-159566 | PASS | 96 | evidence/CVE-2026-159566.pcap | poc/cve-2026-159566.py | REPORT-CVE-2026-159566.md | unauthenticated empty gRPC-Web message (0-byte protobuf frame) to /repository.RepositoryService/GetAppDetails crashes argocd-server v3.0.0: nil source(nil) deref in pre-auth bug21955WorkaroundInterceptor (panic, process exits); before it /api/version returned 200 '{"Version":"v3.0.0+e98f483"}'; controls: ListRepositories and GetAppDetails(with empty source sub-message) got grpc-status 16 and the server stayed up; after the trigger the TCP port is closed and /api/version is unreachable in 6/6 probes; checks=8/8 |
| CVE-2026-159568 | PASS | 132 | evidence/CVE-2026-159568.pcap | poc/cve-2026-159568.py | REPORT-CVE-2026-159568.md | admin (built-in role:admin, applications create) created Application xss-badge-rv345acfb9 with markup in status.health/sync/operationState.syncResult; unauthenticated GET /api/badge?name=xss-badge-rv345acfb9&revision=true&keepFullRevision=true returned image/svg+xml containing 3 raw <script> elements (no XML escaping, no blocking CSP); controls: benign app badge clean, attacker create 403, unauth /api/v1/applications 401, bad password 401, invalid badge name 400; checks=13/13 |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
