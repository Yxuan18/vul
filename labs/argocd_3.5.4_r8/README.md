# Argo CD 3.5.4 —— 复现镜像 + CVE-2026-159566 复现交付

本目录是交付根目录：一个 **Argo CD v3.5.4**（`argocd-server` + `argocd-applicationset-controller`）
复现镜像（`role=repro`，单容器），以及 3 条 CVE 的 PoC、抓包证据与复现报告：

- **CVE-2026-159566**（种子；CWE-476：`argocd-server` 的认证前 repository URL 重写拦截器对 gRPC
  请求的可选子消息不做 nil 判断，未认证攻击者发送一个空消息体的 gRPC-Web 请求即可让进程 panic
  退出，API / Web UI / CLI 全部不可用）→ `REPORT-CVE-2026-159566.md`
- **CVE-2026-159568**（扩展；CWE-79：未认证 `/api/badge` 把 Application 的 status 文本原样插入
  SVG → 存储型 XSS）→ `REPORT-CVE-2026-159568.md`
- **CVE-2026-159570**（扩展；CWE-863：`POST /api/v1/repositories?upsert=true` 只校验
  `repositories, create` 不校验 update → 越权覆盖已有仓库凭据/配置）→ `REPORT-CVE-2026-159570.md`

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-159566.md`
- PoC：`poc/cve-2026-159566.py`、`poc/cve-2026-159568.py`、`poc/cve-2026-159570.py`
- 证据：`evidence/CVE-2026-159566.pcap`、`evidence/CVE-2026-159568.pcap`、`evidence/CVE-2026-159570.pcap`、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-159566-nvd-candidates.md`（含 5 条已选候选的处理结果）
- 状态表：见文末 STATUS 区块

## 镜像

- 交付镜像 tag：`argocd:3.5.4_r8`；digest：`sha256:e9264342c50ce0ed07ed13594b578fa69279c9f955631f441fad9a28f34e97fe`
  （`docker image inspect argocd:3.5.4_r8 --format '{{.Id}}'` 应一致）
- 交付 tar：放在**交付目录之外**（本机：`/home/wsl/chat/docker_tar/argocd_3.5.4_r8.tar`）；
  **以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**（交付目录内不含任何 `*.tar`）。
- 构建：官方 `quay.io/argoproj/argocd:v3.5.4` 的 `argocd` 单二进制（v3.5.4，`argocd-server` 与
  `argocd-applicationset-controller` 都是它的符号链接）→ `strip --strip-unneeded` → 放进
  `debian:bookworm-slim`（仅 `ca-certificates tini`，`--no-install-recommends`）；去掉官方镜像里的
  helm / kustomize / git / gnupg / UI 静态资源。镜像内带静态 Go 小工具 `fake-k8s`（6.4MB，内存版
  kube-apiserver 替身）与 `seed.json` 预置状态；入口脚本先起 `fake-k8s`（容器内 `0.0.0.0:6443`），
  再起 `argocd-applicationset-controller`，最后 `exec argocd-server --insecure --port 8080`。
  构建文件已归档到兄弟目录 `/home/wsl/chat/argocd_3.5.4_r8_build/`。
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=599357802`（官方 v3.5.4 镜像）→ `after_bytes=285522296`（本交付镜像）
  - `methods`：multi-stage-strip-argocd-binary、slim-base-debian-bookworm-slim、
    drop-unused-binaries-helm-kustomize-git-lfs-git-gnupg、apt-no-install-recommends-cleanup、
    minimal-in-memory-k8s-api-helper
  - 瘦身后重新跑过本镜像上的完整 PoC 验证（`verified_digest` 即本镜像 digest）

## 导入镜像

```bash
sha256sum /home/wsl/chat/docker_tar/argocd_3.5.4_r8.tar   # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i /home/wsl/chat/docker_tar/argocd_3.5.4_r8.tar
docker image inspect argocd:3.5.4_r8 --format '{{.Id}}'   # 应为 sha256:e9264342c...（见上）
```

## 启动

```bash
docker run -d --name argocd_159566 -P argocd:3.5.4_r8
# 等就绪（约 5–8 秒；用现查到的端口轮询 /api/version）
PORT=$(docker port argocd_159566 8080/tcp | head -1 | awk -F: '{print $NF}')
for i in $(seq 1 40); do
  curl --noproxy '*' -s --max-time 2 http://127.0.0.1:$PORT/api/version | grep -q Version && break
  sleep 1
done
curl --noproxy '*' -s http://127.0.0.1:$PORT/api/version   # {"Version":"v3.5.4"}
```

- 端口：`8080/tcp` = argocd-server API（`--insecure` 明文 HTTP，含 gRPC-Web）；`6443/tcp` = fake-k8s
  （内存版 kube-apiserver，无认证，仅供 argocd-server / applicationset-controller 使用）。
  `-P` 每次重建端口不同，必须 `docker port` 现查。
- 预置状态（`seed.json`，写入 fake-k8s 内存）：`argocd-cm`（`url: http://127.0.0.1:8080`、
  `statusbadge.enabled: "true"`、`accounts.attacker`、`admin.enabled: "true"`）、`argocd-rbac-cm`
  （`policy.default: ""`，本地账号 `attacker` 口令 `repro-attacker-pass`，角色只给
  `applicationsets create/get`、`applications get/create`、`repositories create`（**不含** repositories update））、
  `argocd-secret`（`server.secretkey`，`attacker` 与 `admin` 口令均为 `repro-attacker-pass`）、默认
  `AppProject`、良性 `Application demo-app`（Healthy/Synced/`a1b2c3d4e5f6`）、已注册仓库 Secret
  `repo-internal-01`（`https://github.com/example/org-repo.git`，`original-user`/`original-secret`）
  和两个集群 Secret（`cluster-prod-01`/`cluster-staging-02`）。**本漏洞（CVE-2026-159566）不需要
  任何凭据/预置**；这些预置是给本轮扩展复现的候选 CVE（见 `docs/CVE-2026-159566-nvd-candidates.md`）用的，
  其中 `admin.enabled` 与 attacker 角色同时保留。

## 复现 / 验证

```bash
# 手动跑 PoC（未认证；会打死 argocd-server，容器 Exited (2)）
REPRO_NONCE=manual-nonce python3 poc/cve-2026-159566.py --target 127.0.0.1:$PORT
# 只打 Update 方法（补充验证）：追加 --method update

# 官方验证（抓包 + nonce 绑定 + 回写 MANIFEST）；重跑前先 docker start argocd_159566 并重新取端口
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159566.py --target 127.0.0.1:$PORT \
     --cve CVE-2026-159566 --capture-port $PORT --update-manifest --force --project .
```

PoC 流程：前置 `/api/version` 存活 → 对照 A（空消息 → `ListRepositories`，`Grpc-Status: 16`，仍存活）
→ 对照 B（`GetAppDetails` 带空 `source` 子消息，`Grpc-Status: 16`，仍存活）→ 触发（空消息 →
`GetAppDetails`，`Source == nil` 解引用 panic）→ 崩溃确认（端口关闭、`/api/version` 不可达）。

扩展候选（同一镜像）：

```bash
# CVE-2026-159568（/api/badge 存储型 XSS；不崩服务，重跑前建议 docker restart 还原状态）
python3 poc/cve-2026-159568.py --target 127.0.0.1:$PORT
# CVE-2026-159570（repository upsert 越权覆盖；需要 fake-k8s 端口 K8S）
K8S=$(docker port argocd_159566 6443/tcp | head -1 | awk -F: '{print $NF}')
REPRO_K8S_PORT=$K8S python3 poc/cve-2026-159570.py --target 127.0.0.1:$PORT --k8s-port $K8S
# 官方验证（各自独立抓包/回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159568.py --target 127.0.0.1:$PORT \
     --cve CVE-2026-159568 --capture-port $PORT --update-manifest --project .
REPRO_K8S_PORT=$K8S bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159570.py --target 127.0.0.1:$PORT \
     --cve CVE-2026-159570 --capture-filter "tcp port $PORT or tcp port $K8S" --update-manifest --project .
```

- **注意**：`-P` 每次随机端口，且种子 PoC 崩溃后容器退出；`docker start` / `restart` 后端口会重新分配，
  务必重新 `docker port`。CVE-2026-159568 / CVE-2026-159570 会改动 fake-k8s 内存状态，重跑前先
  `docker restart argocd_159566`。
- 容器退出后查看崩溃栈：`docker logs argocd_159566 2>&1 | grep -A 20 '^panic:'`

## 瘦身 / 导出 / 清理

```bash
bash "$KIT/scripts/verify-image.sh" argocd:3.5.4_r8 --port 8080 --path /api/version --expect-title Version
bash "$KIT/scripts/slim-audit.sh" --project /home/wsl/chat/argocd_3.5.4_r8 --role repro \
     --before-bytes 599357802 --methods 'multi-stage-strip-argocd-binary,slim-base-debian-bookworm-slim,drop-unused-binaries-helm-kustomize-git-lfs-git-gnupg,apt-no-install-recommends-cleanup,minimal-in-memory-k8s-api-helper'
bash "$KIT/scripts/export-image.sh" argocd:3.5.4_r8 --out-dir /home/wsl/chat/docker_tar \
     --name argocd_3.5.4_r8 --manifest /home/wsl/chat/argocd_3.5.4_r8 --role repro --no-sidecar
bash "$KIT/scripts/clean-delivery.sh" /home/wsl/chat/argocd_3.5.4_r8 --tar-dir /home/wsl/chat/docker_tar
```

## 安全提示

- 容器以 `-P` 发布到宿主所有接口，**严禁暴露到公网/不可信网络**；本镜像无认证即可被打崩，
  只应在本地隔离环境使用（建议 `-p 127.0.0.1:<port>:8080`）。
- `seed.json` 内的口令/令牌都是本地复现用的假数据，不要在生产复用。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159566 | PASS | 82 | evidence/CVE-2026-159566.pcap | poc/cve-2026-159566.py | REPORT-CVE-2026-159566.md | unauthenticated empty gRPC-Web message (0-byte protobuf frame) to /repository.RepositoryService/GetAppDetails crashes argocd-server: nil source(nil) deref in pre-auth bug21955WorkaroundInterceptor (panic, process exits); before it /api/version returned 200 '{"Version":"v3.5.4"}'; controls ListRepositories and GetAppDetails(with empty source sub-message) both got grpc-status 16 (unauthenticated) and the server stayed up; after the trigger the port is closed and /api/version is unreachable in 5/6 probes; checks=7/7 |
| CVE-2026-159568 | PASS | 106 | evidence/CVE-2026-159568.pcap | poc/cve-2026-159568.py | REPORT-CVE-2026-159568.md | low-priv account 'attacker' (RBAC applications create/get only) created Application xss-badge-rvaf5fc05f with markup in status.health/sync/operationState; unauthenticated GET /api/badge?name=xss-badge-rvaf5fc05f&revision=true&keepFullRevision=true returned image/svg+xml containing 3 raw <script> elements (no XML escaping, no blocking CSP); controls: demo-app badge clean, unauth /api/v1/applications 401, bad password 401, attacker delete 403, invalid badge name 400; checks=11/11 |
| CVE-2026-159570 | PASS | 130 | evidence/CVE-2026-159570.pcap | poc/cve-2026-159570.py | REPORT-CVE-2026-159570.md | Argo CD v3.5.4 repository upsert only checks repositories create: attacker (RBAC repositories, create, *, allow) GET single repo 403, PUT update 403 (repositories, update), POST w/o upsert 400 spec-different (secret unchanged) -> POST /api/v1/repositories?upsert=true HTTP 200 overwrote existing internal-repo: username original-user->attacker-user, password original-secret->attacker-password, proxy ''->http://attacker-proxy:8080, insecure false->true, enableLfs false->true; admin API shows proxy/insecure/enableLfs; checks=11/11 |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
