# Komodo 2.3.4 漏洞复现交付

本目录是 **Komodo 2.3.4**（Core + Periphery 单容器实验环境）的漏洞复现交付：
种子 `CVE-2026-160101` 及 4 条 NVD/CVE.org 关键词扩展候选，共 5 条均已在同一镜像上
经 `repro-verify.sh` 动态验证为 PASS。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160101 | PASS | 308 | evidence/CVE-2026-160101.pcap | poc/cve-2026-160101.py | REPORT-CVE-2026-160101.md | Komodo 2.3.4 files-on-host ResourceSync lab-sync：非管理员 writer（仅被授予 lab-sync Write）用 WriteSyncFileContents 绝对路径 file_path=/app/ui/<probe> 与相对穿越 resource_path=../../app/ui 写出 Web 文件并由 GET 读回 nonce 标记 RV-62f440de4624536881eb0d88；覆盖 /app/ui/index.html 后 GET / 返回标记并已恢复；对照：未认证 401、无权限 locked-sync 返回权限错误且内容未变、正常相对写入仅落 /syncs/lab-sync/control.toml |
| CVE-2026-158827 | PASS | 250 | evidence/CVE-2026-158827.pcap | poc/cve-2026-158827.py | REPORT-CVE-2026-158827.md | Komodo 2.3.4 /auth/manage：admin 创建的 API key 配合任意错误 X-API-SECRET（含 nonce 标记 RV-bcd9dfa56edde7e98b3f25b6）可成功调用 GetUserId / UpdatePassword / CreateApiKey；据此把 admin 密码改为新密码并登录成功（原密码随即 401）、再签发新 key；对照：无凭据 401、正确 secret 可用、同 key 错 secret 调普通 API ListUsers 返回 401、不存在 key 返回 404 且不改密码；已恢复原密码并删除测试 key |
| CVE-2026-150509 | PASS | 190 | evidence/CVE-2026-150509.pcap | poc/cve-2026-150509.py | REPORT-CVE-2026-150509.md | Komodo 2.3.4：仅 Read 权限的 reader 经 /read/GetResourceSync 读到 hook-sync 的 webhook_secret（含 nonce RV-c4d7f25f51ff9dc218ce613a），据此计算 HMAC-SHA256 伪造 /listener/github/sync/hook-sync/sync -> 200，在 ListUpdates 产生 operator=000000000000000000000003（Git Webhook 管理员）的 RunSync 更新 id=6b307d2663b1fdbd507350c8；refresh 选项同签名 200；对照：错误签名 401 且无新 RunSync、reader 无 Write 权限 UpdateResourceSync 被拒 |
| CVE-2026-142252 | PASS | 142 | evidence/CVE-2026-142252.pcap | poc/cve-2026-142252.py | REPORT-CVE-2026-142252.md | Komodo 2.3.4：对 Builder 无任何权限的非管理员 nobody 调 /read/ListSecrets、/read/ListGitProvidersFromConfig、/read/ListImageRegistriesFromConfig（target=Builder leak-builder）分别拿到 secret 名 DAY028_SECRET_RV-ade55280058993be2e33e8a5/DAY028_DB_PASSWORD、github.com 账号 day028-git-RV-ade55280058993be2e33e8a5、docker.io 账号 day028-reg-RV-ade55280058993be2e33e8a5 与组织 day028-org（含 nonce RV-ade55280058993be2e33e8a5）；对照：同一用户 GetBuilder 被拒、不存在 Builder 返回错误；测试 Builder 已删除 |
| CVE-2026-110631 | PASS | 122 | evidence/CVE-2026-110631.pcap | poc/cve-2026-110631.py | REPORT-CVE-2026-110631.md | Komodo Periphery 2.3.4（默认配置，无 core_public_keys/passkeys）接受任意随机 X25519 密钥的 Noise_XX 握手（Login Success）：未认证调用 GetVersion/GetSystemProcesses，经 CreateServerTerminal+ExecuteTerminal 以 uid=0(root) 执行命令，输出 nonce 标记 RV-1ecae1fc61d7f2ce03f90867 并在 /app/ui/day028-periphery-exec.txt 写出标记（经 Core GET 读回）；对照：普通 HTTPS GET / 非 101、WS 直发 Request 被 Login Err 拒绝、篡改 m3 的握手被拒（无 Success） |

总计 5 条：PASS=5 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

> 上表由 `status.sh --write-readme` 从 `MANIFEST.json` 生成，不要手改该区块。
> 每条漏洞的完整步骤、对照与边界见各自的 `REPORT-CVE-<id>.md`。

## 1. 镜像与外部 tar

- 镜像 tag：`komodo:2.3.4-day028`（同一 digest 另有带配置前缀的别名 tag；用 `docker images` 看实际列出的名字即可）
  - digest：`sha256:7fc11419dba9172a2ce5a81b52e0aad1ce9e84b890d5f1b3d879557439657731`
  - 大小：443,463,689 字节
  - 构成：官方 `ghcr.io/moghtech/komodo-core:2.3.4` 未改动的 `core` 二进制、`/app/ui` 与默认配置；
    官方 `ghcr.io/moghtech/komodo-periphery:2.3.4` 未改动的 `periphery` 二进制 + `openssl`；
    官方 `mongo:7` 的 `mongod` 7.0.50 及共享库；底座 `debian:trixie-slim`。
- **外部 tar**（不在交付目录内，位于自定义外部目录 `/home/wsl/chat/docker_tar/`）：
  - 当前交付：`/home/wsl/chat/docker_tar/komodo_2.3.4-day028-r2.tar`
  - sha256：`11152b17a7b55ba4b16287e07bb4bbea6215279851603a65b01665f8a54b795b`
  - 字节数：446,160,896
  - 以上与 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 一致；不要依赖 `.tar.sha256` 伴生文件。
  - 同目录旧文件 `komodo_2.3.4-day028.tar` 是重建前的旧镜像，已过时，请勿导入。
- 导入与校验：
  ```bash
  docker load -i /home/wsl/chat/docker_tar/komodo_2.3.4-day028-r2.tar
  docker image inspect komodo:2.3.4-day028 --format '{{.Id}} {{.Size}}'
  # 期望：sha256:7fc11419dba9172a2ce5a81b52e0aad1ce9e84b890d5f1b3d879557439657731 443463689
  sha256sum /home/wsl/chat/docker_tar/komodo_2.3.4-day028-r2.tar
  # 期望：11152b17a7b55ba4b16287e07bb4bbea6215279851603a65b01665f8a54b795b
  ```

## 2. 镜像瘦身审计摘要

- `slimming.profile`：`repro-rebuild`（允许重建瘦身）
- before_bytes：937,089,448 → after_bytes：443,463,689
- methods：`multi-stage-build`, `debian-trixie-slim-rebuild`,
  `official-core-periphery-binaries-and-ui-only`, `bundled-mongod-from-mongo-image-copy`,
  `bundled-openssl-from-periphery-image-copy`, `drop-deno-km-starship`,
  `drop-official-image-dpkg-bulk`, `no-apt-install`
- verified_digest = 当前镜像 digest（`slim-audit.sh` 在最终镜像重验证后回写）

## 3. 启动

```bash
docker run -d --name komodo-day028-lab \
    -p 127.0.0.1:19120:9120 -p 127.0.0.1:18120:8120 komodo:2.3.4-day028
```

- 容器内 9120：Komodo Core（HTTP API + Web UI）；8120：Periphery（HTTPS/WSS，自签证书）
- 若用 `-P` 自动发布端口，**每次 `docker run` 都会重新随机分配宿主端口**，请用 `docker port komodo-day028-lab`
  查询实际映射后再访问/运行 PoC（PoC 用 `--target http://127.0.0.1:<core端口>`，Periphery 用 `--periphery https://127.0.0.1:<periphery端口>`）。
- 就绪检查：容器启动后数秒内 `curl --noproxy '*' -s http://127.0.0.1:19120/version` 应返回 `2.3.4`；
  `curl -k --noproxy '*' -s -o /dev/null -w '%{http_code}\n' https://127.0.0.1:18120/` 应返回 400
  （Periphery 在监听，普通 HTTPS GET 非 WebSocket 升级请求会被拒），或成功执行 `openssl s_client` 握手。
- 容器内日志：`/var/log/core.log`、`/var/log/periphery.log`、mongod 输出在容器 stdout（`docker logs komodo-day028-lab`）。

## 4. 默认凭据与可覆盖环境变量

- 默认管理员：`admin` / `ReproPass2026`（由镜像 ENV `KOMODO_INIT_ADMIN_USERNAME` / `KOMODO_INIT_ADMIN_PASSWORD` 在首次启动、数据库为空时创建）
- PoC 会自行创建并在结束时清理的普通用户：`writer` / `WriterPass2026`（种子 PoC）、
  `reader` / `ReaderPass2026`（候选 150509）、`nobody` / `NobodyPass2026`（候选 142252）
- 默认 JWT secret：`komodo-repro-jwt-secret-day028`（ENV `KOMODO_JWT_SECRET`）
- 容器内 MongoDB 无认证，仅监听 `127.0.0.1:27017`（不对外发布）
- 可覆盖的环境变量（`docker run -e KEY=VALUE`）：`KOMODO_INIT_ADMIN_USERNAME`、`KOMODO_INIT_ADMIN_PASSWORD`、
  `KOMODO_JWT_SECRET`、`KOMODO_HOST`、`KOMODO_PORT`、`PERIPHERY_PORT`、`PERIPHERY_LOGGING_LEVEL` 等；
  注意 admin 账号只在 MongoDB 空库首次初始化时创建，数据持久化在容器内 `/data/db`，重启容器沿用旧数据，
  `docker rm` 后重建才会按新的 ENV 重新初始化。

## 5. 一键验证与复现

```bash
cd /home/wsl/chat/komodo_2.3.4
KIT=/home/wsl/yixuan_skills/vul/kit

# 快速冒烟
curl --noproxy '*' -s http://127.0.0.1:19120/version      # -> 2.3.4
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:19120/  # -> 200

# 逐条动态验证（repro-verify 自动抓包/nonce 校验并回写 MANIFEST；需容器运行中）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160101.py --target http://127.0.0.1:19120 \
    --cve CVE-2026-160101 --capture-port 19120 --update-manifest --force
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158827.py --target http://127.0.0.1:19120 \
    --cve CVE-2026-158827 --capture-port 19120 --update-manifest --force
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-150509.py --target http://127.0.0.1:19120 \
    --cve CVE-2026-150509 --capture-port 19120 --update-manifest --force
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-142252.py --target http://127.0.0.1:19120 \
    --cve CVE-2026-142252 --capture-port 19120 --update-manifest --force
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-110631.py --target http://127.0.0.1:19120 \
    --cve CVE-2026-110631 --capture-filter "tcp port 19120 or tcp port 18120" --update-manifest --force
```

- 5 个 PoC 均为纯 Python 标准库、可重复运行（幂等，会清理/恢复自己创建的测试资源与密码）；
  单独手工运行：`python3 poc/<name>.py --target http://127.0.0.1:19120`
  （`cve-2026-110631.py` 另有 `--periphery https://127.0.0.1:18120`，默认即此值）。
- **每条 PoC 都把环境变量 `REPRO_NONCE`（或自身生成的 nonce）带入请求**，供 `repro-verify.sh`
  在 PCAP 中校验 nonce 与本次运行绑定。
- 每条 CVE 的证据：`evidence/CVE-<id>.pcap`（5 个，权限 0600）、`evidence/SHA256SUMS`（5 行）、
  `evidence/MAP.tsv`（抓包 tag / filter 映射）；`MANIFEST.json` 的 `cves[]` 记录
  verdict、nonce、pcap_sha256、pcap_packets、verified_on（=镜像 digest）等。

## 6. 已知现象与坑（不是镜像坏了）

- **首次启动较慢**：entrypoint 先等 mongod 127.0.0.1:27017 就绪，再起 periphery 与 core；启动后 5–15 秒内
  `/version` 才可用。若立刻访问失败，稍等后重试或看 `/var/log/core.log`。
- **HTTP 代理环境变量**：宿主若设置了 `http_proxy` 等，访问 127.0.0.1 必须加 `--noproxy '*'` 或用
  `NO_PROXY=127.0.0.1,localhost`；否则请求会被发往代理。
- **Periphery 自签证书**：8120 端口为 self-signed 证书，curl 需 `-k`，脚本需关闭证书校验。
- **Periphery 默认配置**：未设置 core 公钥/Passkey，采用默认 server 端私钥（`/config/keys/periphery.key`
  于首次启动自动生成），因此 CVE-2026-110631 的未认证握手成立。若手工设置 `PERIPHERY_CORE_PUBLIC_KEYS`，
  该行为会变化（本交付按默认配置验证）。
- **Periphery 终端 API**：首次执行 `ExecuteTerminal` 前需用 `CreateServerTerminal` 创建终端
  （PoC 内 `recreate:"Never"` 可重复使用）。
- **写入 `/app/ui` 为容器内文件**：CVE-2026-160101 覆盖 `/app/ui/index.html` 后 PoC 会恢复原内容；
  若异常中断，重启容器（数据在只读镜像层之外的容器 layer）或用 `docker rm` 重来即可。
- **Deno / Actions 不可用**：瘦身删除了 `deno`、`km`、`starship`，Deno 驱动的 Actions/Procedures 不可用，
  不影响本交付各 CVE 的 HTTP API 路径。
- **无 Docker socket**：Periphery 的 Docker/容器类 API 在单容器内不可用（本交付未用到）。
- **端口 `-P` 重分配**：每次 `docker run -P` 端口都会变，不要硬编码上文的 19120/18120。

## 7. 安全声明

**默认口令弱（admin / ReproPass2026），且 Periphery 默认未固定 Core 公钥即可被未认证握手/命令执行。
本镜像仅供本地隔离实验，严禁暴露到公网或不可信网络。** 启动时请只绑定 `127.0.0.1`（如上文的
`-p 127.0.0.1:<宿主端口>:<容器端口>`）；`-P` 会把端口发布到宿主所有接口，请勿在不可信网络使用。

## 8. 边界：这个环境不展示什么

- 仅覆盖 **Komodo 2.3.4** 这一版本（官方 Core/Periphery 二进制原样）；未实测 < 2.4.0 的其他版本，也未实测
  2.4.0 及以后修复版本的行为。
- 单容器内嵌 MongoDB + Periphery，与官方 compose（独立 mongo 容器、独立 Periphery agent 经 Core
  WebSocket 注册）的拓扑不同；Core↔Periphery 的官方 agent 注册链路未在容器间实测，
  CVE-2026-110631 是直接访问容器 8120 端口复现的。
- 未做跨主机/多节点、Docker socket 挂载、外部 Git 仓库真实同步完成的场景验证：
  CVE-2026-150509 只证明伪造 webhook 可创建 `RunSync` 更新（operator 为 Git Webhook service user），
  未等待/验证 git clone 最终落盘；CVE-2026-160101 走 Resource Sync files-on-host 的
  `WriteSyncFileContents` HTTP API，不经真实 git 同步执行路径。
- CVE-2026-158827 的密码修改实验在验证后已恢复原密码并删除测试 API key；未测试并发/多用户锁定等外围。
- 4 条扩展候选来自 NVD/CVE.org 对 `komodo` 关键词的单跳检索（见
  `docs/CVE-2026-160101-nvd-candidates.md`，含候选原因与是否复现），不是独立来源的二次确认；
  其影响结论以各 `REPORT-CVE-<id>.md` 的实测为准。
- 未对非默认配置（如设置 core 公钥、开启更多认证限制、反向代理/TLS 终止）做对抗测试。

## 9. 文件索引

- `MANIFEST.json`：交付契约（镜像 digest/tar、slimming、5 条 cves 的 verdict/nonce/pcap/verified_on）
- `REPORT-CVE-2026-160101.md`（种子）及 `REPORT-CVE-2026-158827.md`、`REPORT-CVE-2026-150509.md`、
  `REPORT-CVE-2026-142252.md`、`REPORT-CVE-2026-110631.md`（扩展候选）
- `poc/cve-2026-*.py`：5 个 PoC（纯标准库）
- `evidence/CVE-2026-*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `docs/CVE-2026-160101-nvd-candidates.md`：扩展检索候选文档（含检索命令/关键词/渠道/候选结果）
- 构建材料（Dockerfile、Dockerfile.before、entrypoint.sh、lab/control.toml、构建日志）在交付目录之外的
  兄弟目录 `/home/wsl/chat/komodo_2.3.4_build/`
