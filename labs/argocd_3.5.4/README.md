# Argo CD 3.5.4 —— 统一复现镜像 + 9 条 CVE 复现交付

本目录是 **Argo CD v3.5.4** 的唯一规范化交付根目录：一个镜像（`role=repro`，**单一 digest**）、
6 个启动 profile（按 CVE 选择 seed 与服务），以及 **9 条漏洞**的 PoC、抓包证据与复现报告
（9 条均在同一镜像 digest 上重新运行 `repro-verify.sh` 验证为 PASS）。

> 合并说明：合并前按 CVE 拆分的 7 个旧交付目录已整体移入
> `/home/wsl/chat/.catalog/merged_dirs_2026-12-26/` 归档（含修改前备份 `argocd_3.5.4_pre_unified/`），
> 8 个旧镜像 tar 已删除并在同目录 `argocd_unified_tar_dedup.json` 中记录了 sha256/bytes；
> 本交付目录只保留合并后的统一镜像与 9 条 CVE 三件套。

## 漏洞清单（9 条）

| CVE | 简述 | profile | 报告 | PoC | 证据 |
|---|---|---|---|---|---|
| CVE-2026-159537 | Web UI 存储型 XSS：Chart.yaml `home` 的 `javascript:` URL 经 `window.open` 执行 | `ui-xss` | `REPORT-CVE-2026-159537.md` | `poc/cve-2026-159537.py` | `evidence/CVE-2026-159537.pcap` |
| CVE-2026-159562 | commit-server hydration 跟随提交的符号链接覆写 `.git/HEAD`，下次 fetch 执行任意命令 | （无，`--entrypoint`） | `REPORT-CVE-2026-159562.md` | `poc/cve-2026-159562.py` | `evidence/CVE-2026-159562.pcap` |
| CVE-2026-159566 | 认证前空 protobuf 消息触发 `bug21955WorkaroundInterceptor` nil 解引用崩溃（DoS） | `server` | `REPORT-CVE-2026-159566.md` | `poc/cve-2026-159566.py` | `evidence/CVE-2026-159566.pcap` |
| CVE-2026-159568 | 未认证 `/api/badge` 未转义 Application 状态字段导致存储型 XSS | `server` | `REPORT-CVE-2026-159568.md` | `poc/cve-2026-159568.py` | `evidence/CVE-2026-159568.pcap` |
| CVE-2026-159570 | 仓库 `POST /api/v1/repositories?upsert=true` 仅校验 `create` 权限，越权覆盖已有仓库 | `server` | `REPORT-CVE-2026-159570.md` | `poc/cve-2026-159570.py` | `evidence/CVE-2026-159570.pcap` |
| CVE-2026-159571 | 代理扩展向扩展后端透传客户端伪造的 `Argocd-User-Groups` / `Argocd-Target-Cluster-URL` 等头 | `ext` | `REPORT-CVE-2026-159571.md` | `poc/cve-2026-159571.py` | `evidence/CVE-2026-159571.pcap` |
| CVE-2026-159572 | repo-server `GetManifestsWithFiles` 解压链式符号链接 tar 写到解压目录之外 | `repo-server` | `REPORT-CVE-2026-159572.md` | `poc/cve-2026-159572.py` | `evidence/CVE-2026-159572.pcap` |
| CVE-2026-159576 | ApplicationSet `Delete` 漏 allowed-namespace 检查，可删他命名空间 ApplicationSet 及生成 Application | `appset-delete` | `REPORT-CVE-2026-159576.md` | `poc/cve-2026-159576.py` | `evidence/CVE-2026-159576.pcap` |
| CVE-2026-159579 | ApplicationSet cluster generator 经 `last-applied-configuration` 注解泄露集群 Secret 凭据 | `appset-leak` | `REPORT-CVE-2026-159579.md` | `poc/cve-2026-159579.py` | `evidence/CVE-2026-159579.pcap` |

其他交付文件：`MANIFEST.json`（交付契约）、`evidence/SHA256SUMS`、`evidence/MAP.tsv`、
`docs/CVE-2026-159566-nvd-candidates.md`、`docs/CVE-2026-159576-nvd-candidates.md`（扩展候选文档），
文末 STATUS 表由 `status.sh --write-readme` 生成。

## 镜像

- 交付镜像 tag：`argocd:3.5.4`；digest：`sha256:3dea75de00ac920110edfe1c8c2368336c8673553ac3b0a0a969690e83928b1a`
  （`docker image inspect argocd:3.5.4 --format '{{.Id}}'` 应一致；size 477,156,110 bytes）
- 交付 tar：位于**交付目录之外**的外部 tar 目录（本机 `/home/wsl/chat/docker_tar/argocd_3.5.4.tar`）。
  **校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准**：
  `tar_sha256 = 5aab985dc12b749e122bcaeabcc4871a6ef554081cc8193d47e79e91f70e7218`，
  `tar_bytes = 482616320`。交付目录内不含任何 `*.tar` / `.tar.sha256`。
- 构建（构建上下文已归档到兄弟目录 `argocd_3.5.4_unified_build/`，不在交付目录内）：
  以本地瘦身镜像 `argocd:3.5.4_xss`（来自 `quay.io/argoproj/argocd:v3.5.4`：`argocd` 单二进制
  `strip --strip-unneeded` + `helm` + `debian:bookworm-slim` + `busybox/gnupg/git/redis-server/tini`，
  uid 999 `argocd` 用户、`/etc/argocd-repro/helmrepo/`）为基座，叠加：
  - `/usr/local/bin/fake-k8s`（内存版 kube-apiserver 替身，最新版含 ownerReferences GC 模拟，
    支持 JSON 与 client-go protobuf）
  - `/usr/local/bin/ext-backend`（CVE-2026-159571 代理扩展后端替身）
  - `/usr/local/bin/argocd-applicationset-controller -> /usr/local/bin/argocd` 软链
  - `/etc/argocd-repro/seeds/{r4,r7,r8,r9,xss}.seed.json`（各 profile 的 seed）
  - `/usr/local/bin/argocd-repro-entrypoint.sh`（按 `ARGOCD_REPRO_PROFILE` 选择 profile）
- 瘦身审计（详见 `MANIFEST.json` 的 `image.slimming`）：
  - `profile=repro-rebuild`；`before_bytes=2541689893`（8 个旧单 CVE 镜像瘦身后大小之和）→
    `after_bytes=477156110`（本统一镜像）
  - `methods`：`single-superset-image-from-argocd-3.5.4_xss-slim`、
    `merge-all-seed-profiles-and-ext-backend`、`deduplicate-8-per-cve-images`
  - `verified_digest` = 本镜像 digest；9 条 CVE 均在最终镜像上重新验证（见 `MANIFEST.json` 的 `verified_on`）

## 导入镜像

```bash
cd /home/wsl/chat/docker_tar
sha256sum argocd_3.5.4.tar      # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i argocd_3.5.4.tar
docker image inspect argocd:3.5.4 --format '{{.Id}}'   # 应为 sha256:3dea75de...（见上）
```

## 统一镜像：profiles（按 CVE 选择 seed 与服务）

同一个镜像 `argocd:3.5.4` 用环境变量 **`ARGOCD_REPRO_PROFILE`** 选择启动方式（默认 `ui-xss`）。
未知 profile 会报错退出（64）。所有服务只监听容器内地址，宿主机映射请只绑定 `127.0.0.1`。

| `ARGOCD_REPRO_PROFILE` | 对应 CVE | seed（`/etc/argocd-repro/seeds/`） | 启动的服务（容器内） |
|---|---|---|---|
| `repo-server` | CVE-2026-159572 | （不用 seed） | `argocd-repo-server --disable-tls --client-ca-path "" --port 8081` |
| `ext` | CVE-2026-159571 | `r4.seed.json` | `fake-k8s`(127.0.0.1:6443) + `ext-backend`(127.0.0.1:9000) + `argocd-server --insecure --port 8080 --enable-proxy-extension` |
| `appset-leak` | CVE-2026-159579 | `r7.seed.json` | `fake-k8s`(0.0.0.0:6443) + `argocd-applicationset-controller` + `argocd-server --insecure --port 8080` |
| `server` | CVE-2026-159566 / 159568 / 159570 | `r8.seed.json` | `fake-k8s`(0.0.0.0:6443) + `argocd-applicationset-controller` + `argocd-server --insecure --port 8080` |
| `appset-delete` | CVE-2026-159576 | `r9.seed.json` | `fake-k8s`(0.0.0.0:6443) + `argocd-server --insecure --port 8080`（默认命名空间配置，不传 `--application-namespaces`） |
| `ui-xss`（默认） | CVE-2026-159537 | `xss.seed.json` | `busybox httpd`(127.0.0.1:8082) + `redis-server`(127.0.0.1:6379) + `fake-k8s`(127.0.0.1:6443) + `argocd-repo-server`(:8081, `--redis 127.0.0.1:6379`) + `argocd-server --insecure --port 8080 --repo-server 127.0.0.1:8081 --repo-server-plaintext --redis 127.0.0.1:6379` |
| （不需要 profile） | CVE-2026-159562 | （不用 seed） | `--entrypoint /usr/local/bin/argocd` + `ARGOCD_BINARY_NAME=argocd-commit-server ... --address 0.0.0.0 --port 8086` |

`EXPOSE`：`8080 6443 8081 8086`。所有 profile 以镜像默认 `USER 999 (argocd)` 运行。

### 默认凭据（均为本地复现用假数据）

- `server` / `ext` / `ui-xss` / `appset-leak`（r4/r8/xss/r7 seed）：本地账号 `attacker`（部分 profile 还有 `admin`），
  口令 **`repro-attacker-pass`**；JWT 签名密钥是 seed 内 `argocd-secret` 的复现专用常量。
- `appset-delete`（r9 seed）：`attacker`、`reader`、`admin`，口令 **`repro-argocd-pass`**。
- 这些账号/口令/密钥只用于本地复现，绝不可用于生产。

## 启动与一键验证（每条 CVE）

> 端口用 `-p 127.0.0.1::<容器端口>` 随机分配，用 `docker port <容器名>` 现查；`-P` 会把端口发布到
> **宿主所有接口**，如环境不可信请勿使用 `-P`（下方命令均已显式 `127.0.0.1`）。每次验证用**干净容器**；
> `fake-k8s` 是内存存储，容器重启即回到 seed 初始状态。用完 `docker rm -f <容器名>`。
> 本项目所有 `repro-verify.sh` 命令在项目根 `/home/wsl/chat/argocd_3.5.4` 内执行（`KIT=/home/wsl/yixuan_skills/vul/kit`）。

### 1) CVE-2026-159572 —— profile `repo-server`

```bash
docker run -d --name argocd_159572 -e ARGOCD_REPRO_PROFILE=repo-server -p 127.0.0.1::8081 argocd:3.5.4
for i in $(seq 1 30); do docker logs argocd_159572 2>&1 | grep -q 'listening on' && break; sleep 1; done
P=$(docker port argocd_159572 8081/tcp | head -1 | awk -F: '{print $NF}')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159572.py --target 127.0.0.1:$P \
  --cve CVE-2026-159572 --nonce RV-87e717796b1cb70e8a9d6e16 --project . \
  --capture-port $P --update-manifest --force --timeout 120
# 末行：REPRO_VERIFY: PASS
docker rm -f argocd_159572
```

- PoC 用 `docker ps`/`docker exec` 在宿主读取容器内落盘文件（需本机 docker CLI）。
- 已知现象：无 Redis，日志有 `dial tcp: lookup argocd-redis ... no such host`，不影响请求。

### 2) CVE-2026-159562 —— commit-server（不需要 profile）

```bash
docker run -d --name argocd_159562 -p 127.0.0.1::8086 \
  --entrypoint /usr/local/bin/argocd -e ARGOCD_BINARY_NAME=argocd-commit-server \
  argocd:3.5.4 --address 0.0.0.0 --port 8086 --metrics-address 127.0.0.1 --metrics-port 8087
for i in $(seq 1 30); do docker logs argocd_159562 2>&1 | grep -q 'starting grpc server' && break; sleep 1; done
P=$(docker port argocd_159562 8086/tcp | head -1 | awk -F: '{print $NF}')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159562.py --target 127.0.0.1:$P \
  --cve CVE-2026-159562 --nonce RV-ec3e791de72674b305bb7cd4 --project . \
  --capture-port $P --update-manifest --force --timeout 120
# 末行：REPRO_VERIFY: PASS
docker rm -f argocd_159562
```

- PoC 用 `docker exec` 在容器 `/tmp` 下创建 4 个 `file://` 攻击者 origin 仓库并读回 sentinel。

### 3) CVE-2026-159571 —— profile `ext`

```bash
docker run -d --name argocd_159571 -e ARGOCD_REPRO_PROFILE=ext -p 127.0.0.1::8080 argocd:3.5.4
for i in $(seq 1 30); do docker logs argocd_159571 2>&1 | grep -q 'serving on port' && break; sleep 1; done
P=$(docker port argocd_159571 8080/tcp | head -1 | awk -F: '{print $NF}')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159571.py --target http://127.0.0.1:$P \
  --cve CVE-2026-159571 --nonce RV-f376b6dca95fabb9a7695cc5 --project . \
  --capture-port $P --update-manifest --force --timeout 120
# 末行：REPRO_VERIFY: PASS
docker rm -f argocd_159571
```

- `/extensions/` 路由只接受 Cookie `argocd.token`（Bearer 头不被该中间件接受）；PoC 已按此实现。
- 已知现象：无 Redis（同上的 argocd-redis 告警），不影响登录/RBAC/扩展代理。

### 4) CVE-2026-159579 —— profile `appset-leak`

```bash
docker run -d --name argocd_159579 -e ARGOCD_REPRO_PROFILE=appset-leak \
  -p 127.0.0.1::8080 -p 127.0.0.1::6443 argocd:3.5.4
for i in $(seq 1 30); do docker logs argocd_159579 2>&1 | grep -q 'serving on port' && break; sleep 1; done
sleep 3
P=$(docker port argocd_159579 8080/tcp | head -1 | awk -F: '{print $NF}')
K=$(docker port argocd_159579 6443/tcp | head -1 | awk -F: '{print $NF}')
REPRO_K8S_PORT=$K bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159579.py --target 127.0.0.1:$P \
  --cve CVE-2026-159579 --nonce RV-fca14377f0247e49ade591c6 --project . \
  --capture-filter "tcp port $P or tcp port $K" --update-manifest --force --timeout 120
# 末行：REPRO_VERIFY: PASS
docker rm -f argocd_159579
```

- PoC 通过 `--k8s-port` / `REPRO_K8S_PORT` 读取底层 cluster Secret 作对照（模拟集群管理员视角）。
- 抓包同时覆盖 `8080`（argocd-server）与 `6443`（fake-k8s）两个宿主端口。

### 5) CVE-2026-159568 / CVE-2026-159570 / CVE-2026-159566 —— profile `server`

三个 CVE 共用同一 profile `server`（同一 seed `r8.seed.json`），**每条用各自干净容器**。
`CVE-2026-159566` 会打死 argocd-server（容器退出），请单独起容器。

```bash
# CVE-2026-159568（不要与其它 CVE 共用容器：会改 fake-k8s 状态）
docker run -d --name argocd_159568 -e ARGOCD_REPRO_PROFILE=server \
  -p 127.0.0.1::8080 -p 127.0.0.1::6443 argocd:3.5.4
for i in $(seq 1 30); do docker logs argocd_159568 2>&1 | grep -q 'serving on port' && break; sleep 1; done
sleep 2
P=$(docker port argocd_159568 8080/tcp | head -1 | awk -F: '{print $NF}')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159568.py --target 127.0.0.1:$P \
  --cve CVE-2026-159568 --nonce RV-af5fc05fb0ff38e6a01bd74a --project . \
  --capture-port $P --update-manifest --force --timeout 120
docker rm -f argocd_159568

# CVE-2026-159570（PoC 需要 fake-k8s 宿主端口）
docker run -d --name argocd_159570 -e ARGOCD_REPRO_PROFILE=server \
  -p 127.0.0.1::8080 -p 127.0.0.1::6443 argocd:3.5.4
for i in $(seq 1 30); do docker logs argocd_159570 2>&1 | grep -q 'serving on port' && break; sleep 1; done
sleep 2
P=$(docker port argocd_159570 8080/tcp | head -1 | awk -F: '{print $NF}')
K=$(docker port argocd_159570 6443/tcp | head -1 | awk -F: '{print $NF}')
REPRO_K8S_PORT=$K bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159570.py --target 127.0.0.1:$P \
  --cve CVE-2026-159570 --nonce RV-3698fd17aff17f131623d889 --project . \
  --capture-filter "tcp port $P or tcp port $K" --update-manifest --force --timeout 120
docker rm -f argocd_159570

# CVE-2026-159566（会打死 argocd-server，容器退出 Exited (2) —— 预期）
docker run -d --name argocd_159566 -e ARGOCD_REPRO_PROFILE=server \
  -p 127.0.0.1::8080 -p 127.0.0.1::6443 argocd:3.5.4
for i in $(seq 1 30); do docker logs argocd_159566 2>&1 | grep -q 'serving on port' && break; sleep 1; done
sleep 2
P=$(docker port argocd_159566 8080/tcp | head -1 | awk -F: '{print $NF}')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159566.py --target 127.0.0.1:$P \
  --cve CVE-2026-159566 --nonce RV-213411982566525830ca6f59 --project . \
  --capture-port $P --update-manifest --force --timeout 120
docker rm -f argocd_159566
```

- 已知现象：`redis: ... dial tcp: lookup argocd-redis ... no such host` 告警（`server` profile 不启动 Redis，
  不影响登录/RBAC/徽章/仓库 API）；`/api/v1/repositories` 的 `connectionState.status=Failed` 因无 repo-server。
- `CVE-2026-159566` 触发后 `/api/version` 不可达、容器退出属预期（进程即 PID 1）。

### 6) CVE-2026-159576 —— profile `appset-delete`

```bash
docker run -d --name argocd_159576 -e ARGOCD_REPRO_PROFILE=appset-delete \
  -p 127.0.0.1::8080 -p 127.0.0.1::6443 argocd:3.5.4
for i in $(seq 1 30); do docker logs argocd_159576 2>&1 | grep -q 'serving on port' && break; sleep 1; done
sleep 2
P=$(docker port argocd_159576 8080/tcp | head -1 | awk -F: '{print $NF}')
K=$(docker port argocd_159576 6443/tcp | head -1 | awk -F: '{print $NF}')
REPRO_K8S_PORT=$K bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159576.py --target 127.0.0.1:$P \
  --cve CVE-2026-159576 --nonce RV-c0cb5f0bae59a195f4ca8ef0 --project . \
  --capture-filter "tcp port $P or tcp port $K" --update-manifest --force --timeout 120
# 末行：REPRO_VERIFY: PASS
docker rm -f argocd_159576
```

- 账号口令为 r9 seed 的 `repro-argocd-pass`（见「默认凭据」）。
- **抓包提示**：该 PoC 在最后一次请求后立即退出；WSL2 上 dumpcap 在 `stop` 即刻 SIGINT 可能丢掉
  最后一个 ring block。用 `repro-verify.sh` 自动一体抓包时如发现 pcap 尾部缺帧，可改手工抓包：
  `capture-pcap.sh start <tag> --filter "tcp port $P or tcp port $K"` → 跑 PoC（`REPRO_NONCE=...`）→
  `sleep 3` → `capture-pcap.sh stop/archive` → 用 `repro-verify.sh ... --nonce <同一 nonce>`（不带
  `--capture-*`，复用 `evidence/CVE-2026-159576.pcap`）复核。本交付的 pcap 即按此方式抓得（194 帧完整）。

### 7) CVE-2026-159537 —— profile `ui-xss`（默认）

宿主机需 Playwright + headless Chromium（本机已有 `/home/wsl/.cache/argocd-xss-venv` 与
`/home/wsl/.cache/chromium-libs`；PoC 自动 `os.execve` 到该 venv，可用 `VUL_XSS_PYTHON` /
`VUL_CHROMIUM_LIBS` 覆盖，准备方法见 `REPORT-CVE-2026-159537.md` §4）。

```bash
docker run -d --name argocd_159537 -e ARGOCD_REPRO_PROFILE=ui-xss -p 127.0.0.1::8080 argocd:3.5.4
for i in $(seq 1 40); do docker logs argocd_159537 2>&1 | grep -q 'serving on port' && break; sleep 1; done
sleep 3
P=$(docker port argocd_159537 8080/tcp | head -1 | awk -F: '{print $NF}')
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159537.py --target http://127.0.0.1:$P \
  --cve CVE-2026-159537 --nonce RV-9358be58df62d1e4d593d8cc --project . \
  --capture-port $P --update-manifest --force --timeout 180
# 末行：REPRO_VERIFY: PASS
docker rm -f argocd_159537
```

- 已知现象：无 application-controller，`resource-tree` 面板约 2 分钟后超时（`application refresh deadline
  exceeded`），不影响 chart 详情面板/XSS 复现；`Static assets directory "/shared/app" does not exist` 正常
  （UI 来自内嵌资源）；repo-server 首次 chart 请求要 `helm pull` + `helm show chart`（0.08–0.2s）。

## 图例：证据与校验

- `evidence/SHA256SUMS`：9 个 pcap 的 sha256（`cd evidence && sha256sum -c SHA256SUMS`）。
- `evidence/MAP.tsv`：每个 pcap 的帧数、iface、抓包过滤、起止时间、tag 与 capture nonce。
- `MANIFEST.json`：`image.digest` / `tar_sha256` / `tar_bytes` / `image.slimming`；
  每条 CVE 的 `verdict`、`nonce`、`verified_on`、`pcap_sha256`、`pcap_packets`、`verified_at`。
  `verified_on` 全部等于统一镜像 digest。每条 CVE 的 `nonce` 是合并前原 nonce，复验时用
  `repro-verify.sh --nonce <值>` 沿用，PCAP 中可检索到该 nonce（证据绑定）。

## 这个环境不展示什么（边界）

- 只实测 v3.5.4（受影响）；未构建/实测修复版本（3.4.15/3.5.9/3.6.3 等）对照（各报告 §7 有详细边界）。
- `fake-k8s` 是内存版 kube-apiserver 替身（无鉴权、无 CRD schema 校验、无真实 etcd/controller），
  容器重启即回 seed 状态；`ext-backend` 是代理扩展后端替身；`ui-xss` 的 Helm 仓库是容器内
  `busybox httpd` 本地仓库。
- 没有真实 Kubernetes 集群 / argocd-application-controller / dex，也没有真实外部集群/仓库；
  各 CVE 报告「没测 / 未成功的部分」一节列了每条的具体边界。
- `CVE-2026-159562` 的 commit-server 路径通过 `--entrypoint` 直接调用，不经过 repo-server hydrator 全链路。
- 扩展候选文档里的 not-attempted 候选（CVE-2026-159562/159564/159565 在种子 159566 的扩展中）本轮未重跑。

## 安全声明

- 所有镜像服务均 `--insecure` 明文 HTTP、无 TLS，且预置**弱口令**（`attacker`、
  `repro-attacker-pass` / `repro-argocd-pass`、`admin`）与复现专用 JWT 密钥；`fake-k8s` 的 6443
  **无认证**。镜像内还托管含 `javascript:` payload 的 chart 与可被利用写文件/执行命令的组件。
- **仅供本地隔离环境复现**：请只绑定 `127.0.0.1`，**严禁暴露到公网或不可信网络**；不要在生产复用
  任何 seed 中的口令/密钥。`-P` 会发布到宿主所有接口，非可信环境请勿使用。
- 用完删除容器（`docker rm -f <容器名>`）；不要 `docker prune` 影响他人容器。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159537 | PASS | 751 | evidence/CVE-2026-159537.pcap | poc/cve-2026-159537.py | REPORT-CVE-2026-159537.md | Argo CD v3.5.4 stored XSS (CVE-2026-159537): Chart.yaml home=javascript:(()=>{const n=(((window.opener\|\|window).location.... returned verbatim by RevisionChartDetails; UI rendered <a title='javascript:...' href=null> and clicking it executed the javascript: URL via window.open, issuing authenticated GET /api/v1/applications/xss-app (HTTP 200, X-Repro-Nonce=RV-9358be58df62d1e4d593d8cc) from the victim's browser session; controls: unauth API 401, benign https chart link produced no script/API beacon |
| CVE-2026-159562 | PASS | 78 | evidence/CVE-2026-159562.pcap | poc/cve-2026-159562.py | REPORT-CVE-2026-159562.md | commit-server v3.5.4 CommitHydratedManifests on attacker target branch with hydrator.metadata->.git/HEAD and committed bare-repo config executed 'echo RV-ec3e791de72674b305bb7cd4 > /tmp/argocd_159562_RV-ec3e791de72674b305bb7cd4_pwned' as argocd (sentinel content=RV-ec3e791de72674b305bb7cd4); controls: benign grpc-status 0, symlink-only broke .git/HEAD ('not a git repository') without exec, layout-only without symlink grpc-status 0 without exec |
| CVE-2026-159566 | PASS | 84 | evidence/CVE-2026-159566.pcap | poc/cve-2026-159566.py | REPORT-CVE-2026-159566.md | unauthenticated empty gRPC-Web message (0-byte protobuf frame) to /repository.RepositoryService/GetAppDetails crashes argocd-server: nil source(nil) deref in pre-auth bug21955WorkaroundInterceptor (panic, process exits); before it /api/version returned 200 '{"Version":"v3.5.4"}'; controls ListRepositories and GetAppDetails(with empty source sub-message) both got grpc-status 16 (unauthenticated) and the server stayed up; after the trigger the port is closed and /api/version is unreachable in 5/6 probes; checks=7/7 |
| CVE-2026-159568 | PASS | 112 | evidence/CVE-2026-159568.pcap | poc/cve-2026-159568.py | REPORT-CVE-2026-159568.md | low-priv account 'attacker' (RBAC applications create/get only) created Application xss-badge-rvaf5fc05f with markup in status.health/sync/operationState; unauthenticated GET /api/badge?name=xss-badge-rvaf5fc05f&revision=true&keepFullRevision=true returned image/svg+xml containing 3 raw <script> elements (no XML escaping, no blocking CSP); controls: demo-app badge clean, unauth /api/v1/applications 401, bad password 401, attacker delete 403, invalid badge name 400; checks=11/11 |
| CVE-2026-159570 | PASS | 130 | evidence/CVE-2026-159570.pcap | poc/cve-2026-159570.py | REPORT-CVE-2026-159570.md | Argo CD v3.5.4 repository upsert only checks repositories create: attacker (RBAC repositories, create, *, allow) GET single repo 403, PUT update 403 (repositories, update), POST w/o upsert 400 spec-different (secret unchanged) -> POST /api/v1/repositories?upsert=true HTTP 200 overwrote existing internal-repo: username original-user->attacker-user, password original-secret->attacker-password, proxy ''->http://attacker-proxy:8080, insecure false->true, enableLfs false->true; admin API shows proxy/insecure/enableLfs; checks=11/11 |
| CVE-2026-159571 | PASS | 124 | evidence/CVE-2026-159571.pcap | poc/cve-2026-159571.py | REPORT-CVE-2026-159571.md | Argo CD v3.5.4 proxy extension 透传客户端头: 伪造 Argocd-User-Groups=platform-admins 令 ext-backend 授予 cluster-admin（对照无该头 HTTP 403 deny）；伪造 Argocd-Target-Cluster-URL=https://attacker.invalid:6443 在 name 型 destination 下到达后端（server 型被 Argo CD 覆盖）；重复 Argocd-Application-Name 两值均转发；未授权 ext-ops 被 401 拒绝；checks=14/14 |
| CVE-2026-159572 | PASS | 74 | evidence/CVE-2026-159572.pcap | poc/cve-2026-159572.py | REPORT-CVE-2026-159572.md | chained-symlink tar via GetManifestsWithFiles wrote /tmp/argocd_159572_escaped_RV-87e717796b1cb70e8a9d6e16.txt and /home/argocd/argocd_159572_escaped_RV-87e717796b1cb70e8a9d6e16.txt and overwrote /home/argocd/.profile outside repo-server workdir; benign stream grpc-status 0, zip-slip/direct-symlink rejected; post-extraction guard msg=streamed files contains out-of-bounds symlinks. file: x/link |
| CVE-2026-159576 | PASS | 194 | evidence/CVE-2026-159576.pcap | poc/cve-2026-159576.py | REPORT-CVE-2026-159576.md | argocd-server v3.5.4 (enabled app namespaces: argocd only) — reader GET team-b/foreign-appset -> HTTP 500 "namespace 'team-b' is not permitted", unauth DELETE -> 401, reader DELETE -> 403 permission denied; attacker (RBAC applicationsets delete default/*) DELETE /api/v1/applicationsets/foreign-appset?appsetNamespace=team-b -> HTTP 200 and kube store team-b/foreign-appset 200->404, owned Application team-b/foreign-app 200->404; allowed-namespace delete control argocd/local-appset -> HTTP 200; checks=16/16 |
| CVE-2026-159579 | PASS | 98 | evidence/CVE-2026-159579.pcap | poc/cve-2026-159579.py | REPORT-CVE-2026-159579.md | attacker (applicationsets create+applications get only) created ApplicationSet leak-rvfca143 -> generated Application prod-01-leak-rvfca143 spec.info[last-applied] = full cluster Secret JSON: bearerToken=prod-cluster... matches raw k8s Secret data.config, server https://prod-01.k8s.internal:6443; staging-02 client keyData also leaked; controls: clusters_visible=0, direct app create 403, no-annotation appset leaks nothing; checks=13/13 |

总计 9 条：PASS=9 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
