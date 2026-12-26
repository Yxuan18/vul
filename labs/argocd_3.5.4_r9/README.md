# Argo CD 3.5.4 —— 复现镜像 + CVE-2026-159576 复现交付

本目录是交付根目录：一个 **Argo CD v3.5.4**（官方 `argocd-server` 单二进制 + 内存版 k8s API 替身
`fake-k8s`）复现镜像（`role=repro`，单容器），以及 3 条 CVE 的 PoC、抓包证据与复现报告：

- **CVE-2026-159576**（种子；CWE-863：`argocd-server` 的 ApplicationSet 删除端点
  `applicationset.ApplicationSetService/Delete` 跳过 `isNamespaceEnabled()` 白名单检查，拥有
  `applicationsets, delete` RBAC 的用户可删除实例未管理的其他命名空间里的 ApplicationSet，
  并通过 ownerReference 级联删除其生成的 Application）→ `REPORT-CVE-2026-159576.md`
- **CVE-2026-159568**（扩展；CWE-79：未认证 `/api/badge` 把 Application 的 status 字段原样插入
  SVG，无 XML 转义、无阻断 CSP → 存储型 XSS）→ `REPORT-CVE-2026-159568.md`
- **CVE-2026-159566**（扩展；CWE-476：认证前 `bug21955WorkaroundInterceptor` 对 repository gRPC
  请求的可选子消息不做 nil 判断，未认证发送空 protobuf 消息即可 panic 打死 argocd-server）→
  `REPORT-CVE-2026-159566.md`

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159576.md`、`REPORT-CVE-2026-159568.md`、`REPORT-CVE-2026-159566.md`
- PoC：`poc/cve-2026-159576.py`、`poc/cve-2026-159568.py`、`poc/cve-2026-159566.py`
- 证据：`evidence/CVE-2026-159576.pcap`、`evidence/CVE-2026-159568.pcap`、`evidence/CVE-2026-159566.pcap`、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-159576-nvd-candidates.md`（NVD/CVE.org 关键词 `argo-cd` 检索，94 条候选、
  5 条已选，2 条已复现 PASS、3 条未尝试及原因）
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`argocd:3.5.4_r9`；digest：`sha256:7b87efed9ff7fc62149f13080492080619f6fb76c619ec8a804105013bd798b1`
  （`docker image inspect argocd:3.5.4_r9 --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**（本机：`/home/wsl/chat/docker_tar/argocd_3.5.4_r9.tar`）；
  **以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（交付目录内不含任何 `*.tar`）。
- 构建：官方 `quay.io/argoproj/argocd:v3.5.4` 的 `/usr/local/bin/argocd` 单二进制（`argocd-server`
  是它的符号链接）→ `strip --strip-unneeded` → 放进 `debian:bookworm-slim`（仅 `ca-certificates tini`，
  `--no-install-recommends`）；去掉官方镜像里的 helm / kustomize / git-lfs / UI 静态资源。
  镜像内带静态 Go 小工具 `fake-k8s`（6.7MB，内存版 kube-apiserver 替身，含 ownerReference GC 模拟）
  与 `seed.json` 预置状态；入口脚本先起 `fake-k8s`（容器内 `0.0.0.0:6443`），再
  `exec argocd-server --insecure --port 8080`（不传 `--application-namespaces`，即只管理 `argocd`
  控制平面命名空间）。
  构建文件已归档到兄弟目录 `/home/wsl/chat/argocd_3.5.4_r9_buildctx/`（不随交付）。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=599357802`（官方 v3.5.4 镜像）→ `after_bytes=285527120`（本交付镜像）
  - `methods`：multi-stage-strip-argocd-binary、slim-base-debian-bookworm-slim、
    drop-unused-binaries-helm-kustomize-git-lfs-git-gnupg、apt-no-install-recommends-cleanup、
    minimal-in-memory-k8s-api-helper
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`verified_digest` 即本镜像 digest）。

## 启动与安全警告

```bash
docker load -i <外部 tar 文件>            # 或本地已有 argocd:3.5.4_r9
# 推荐只绑回环地址；用 -P 会发布到宿主所有接口
docker run -d --name argocd_159576 -p 127.0.0.1::8080 -p 127.0.0.1::6443 argocd:3.5.4_r9
docker port argocd_159576                # 现查 8080/tcp 与 6443/tcp 的宿主端口
```

- 预置本地账号（**弱/固定口令，仅供隔离环境复现**）：`admin`、`attacker`、`reader`，口令均为
  `repro-argocd-pass`（见镜像内 `/etc/argocd-repro/seed.json`）。
- 镜像内 `fake-k8s`（6443/tcp）**没有认证/授权**，任何能访问该端口的人都能读写内存里的对象
  （真实 kube-apiserver 有认证，此处是替身）。
- **严禁把本容器暴露到公网或不可信网络**：只在本机隔离环境/回环地址使用，用完
  `docker rm -f argocd_159576`。

## 预置状态（seed.json，fake-k8s 内存库）

- `argocd/argocd-cm`：`url=http://127.0.0.1:8080`、`statusbadge.enabled=true`、
  `accounts.attacker`/`accounts.reader` 为 login、`admin.enabled=true`
- `argocd/argocd-rbac-cm`：`policy.default=""`；
  `p, role:appset-deleter, applicationsets, delete, default/*, allow`；
  `p, role:appset-reader, applicationsets, get, default/*, allow`；
  `g, attacker, role:appset-deleter`；`g, reader, role:appset-reader`
- `argocd/AppProject default`；`argocd/ApplicationSet local-appset`（允许命名空间对象）
- `team-b/ApplicationSet foreign-appset`（uid `11111111-1111-4111-8111-111111111111`，另一实例的命名空间）
  与 `team-b/Application foreign-app`（ownerReferences 指向 `foreign-appset`）
- 种子 PoC 与 CVE-2026-159568 PoC 会修改内存库状态（删除/创建对象），重跑前 `docker restart` 复位。

## 复现步骤

各 CVE 的详细可重跑步骤见各自 `REPORT-CVE-<ID>.md` 第 4 节，官方验证命令形如：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159576.py --target 127.0.0.1:$P \
     --cve CVE-2026-159576 --capture-filter "tcp port $P or tcp port $K" --update-manifest --project .
```

- CVE-2026-159576 的 PoC 需要 fake-k8s 的宿主端口：`REPRO_K8S_PORT=$K`；
  抓包过滤同时覆盖 argocd-server 与 fake-k8s 两个端口。
- CVE-2026-159566 的 PoC 会打死 argocd-server（容器退出），需在最后跑，或跑前重启容器。

## 边界

- 只实测 v3.5.4；未运行修复版（3.5.9 / 3.4.15 / 3.6.3 / 3.5.13 / 3.6.7 等）做动态对照。
- 镜像为种子精简镜像：不含 repo-server / redis / application-controller / applicationset-controller /
  git / helm / kustomize；因此扩展候选中依赖 repo-server 的 3 条未尝试（详见候选文档）。
- 级联删除由 `fake-k8s` 的 ownerReference GC 模拟（真实环境由 kube-controller-manager 完成）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159576 | PASS | 194 | evidence/CVE-2026-159576.pcap | poc/cve-2026-159576.py | REPORT-CVE-2026-159576.md | argocd-server v3.5.4 (enabled app namespaces: argocd only) — reader GET team-b/foreign-appset -> HTTP 500 "namespace 'team-b' is not permitted", unauth DELETE -> 401, reader DELETE -> 403 permission denied; attacker (RBAC applicationsets delete default/*) DELETE /api/v1/applicationsets/foreign-appset?appsetNamespace=team-b -> HTTP 200 and kube store team-b/foreign-appset 200->404, owned Application team-b/foreign-app 200->404; allowed-namespace delete control argocd/local-appset -> HTTP 200; checks=16/16 |
| CVE-2026-159568 | PASS | 138 | evidence/CVE-2026-159568.pcap | poc/cve-2026-159568.py | REPORT-CVE-2026-159568.md | admin (built-in role:admin, applications create) created Application xss-badge-rve1486b5c with markup in status.health/sync/operationState; unauthenticated GET /api/badge?name=xss-badge-rve1486b5c&revision=true&keepFullRevision=true returned image/svg+xml containing 3 raw <script> elements (no XML escaping, no blocking CSP); controls: benign app badge clean, reader create 403, unauth /api/v1/applications 401, bad password 401, invalid badge name 400; checks=13/13 |
| CVE-2026-159566 | PASS | 86 | evidence/CVE-2026-159566.pcap | poc/cve-2026-159566.py | REPORT-CVE-2026-159566.md | unauthenticated empty gRPC-Web message (0-byte protobuf frame) to /repository.RepositoryService/GetAppDetails crashes argocd-server: nil source(nil) deref in pre-auth bug21955WorkaroundInterceptor (panic, process exits); before it /api/version returned 200 '{"Version":"v3.5.4"}'; controls ListRepositories and GetAppDetails(with empty source sub-message) got grpc-status 16 and the server stayed up; after the trigger the TCP port is closed and /api/version is unreachable in 5/6 probes; checks=7/7 |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
