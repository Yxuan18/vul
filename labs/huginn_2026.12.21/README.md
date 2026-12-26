# Huginn 2026.12.21 —— 漏洞复现交付（repro 镜像 + PoC + 证据）

本交付物针对 Huginn 2026.12.21（受影响版本，< 2026.12.25），复现 1 条种子 CVE
（`CVE-2026-159646`）与 4 条同产品候选 CVE（扩展检索，见
`docs/CVE-2026-159646-nvd-candidates.md`）。逐条结论与证据见 `REPORT-CVE-*.md` 与 `MANIFEST.json`；
状态表见本文件末尾（由 `status.sh --write-readme` 生成，不要手改该区块）。

## 1. 镜像与交付 tar

- 镜像：`huginn:2026.12.21`（本地另有一个带内部前缀的同 digest 标签，交付文档不写该前缀）
- digest：`sha256:4992391aaf155c9785e5517f5d303cb1955dd9f58ce01ca313f7357d516d12f1`
- 外部 tar：**不在**本交付目录内，位于外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar/`；
  默认约定是 sibling `<项目>_artifacts/`）。请在该目录里用 `*.tar` 自发现最新包，
  校验以 `MANIFEST.json` 的 `image.tar_sha256`
  （`7cd89801e2332ad1e11b3b29b8430c3907d056a3afcbd41f4f75965368f6a05a`）与 `image.tar_bytes`
  （`1221028352`）为准；不要依赖 `.tar.sha256` 伴生文件。

```bash
# 1) 导入镜像
docker load -i <外部 tar 目录里的 *.tar>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':2026.12.21$' | head -1)
echo "$IMG"

# 2) 启动（推荐只绑定本机回环；首次启动 40–60s）
docker run -d --name huginn-repro -p 127.0.0.1:34211:3000 "$IMG"
docker port huginn-repro        # 若用 -P，端口每次重新分配，必须现查

# 3) 一键验证：登录页应返回 200
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:34211/users/sign_in   # 200
```

## 2. 默认凭据（镜像内已 seed）

- Web 管理员：`admin@example.com` / 用户名 `admin` / 口令 `password`（`SEED_EMAIL`/`SEED_USERNAME`/
  `SEED_PASSWORD` 环境变量可覆盖；改口令需重建或首次启动前设置）
- 注册邀请码：`try-huginn`（`INVITATION_CODE`，可覆盖；`SKIP_INVITATION_CODE=true` 免邀请码）
- 内含 MariaDB：库 `huginn_production`，账号 `huginn` / `huginn`（`127.0.0.1:3306` 与 socket
  `/app/tmp/sockets/mysqld.sock`），`root` 走 socket 无口令；数据目录 `/app/data/mysql`
- PoC 使用的普通账号（PoC 自动注册/登录）：`alice@example.com` / `alicepassword123`（攻击者）、
  `bob@example.com` / `bobpassword123`（受害者）

## 3. 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- before: **2095535437** 字节（上游单进程镜像 `huginn-single-process:v2026.12.21`）
- after: **1195024229** 字节（节省 900511208 字节，约 43%）
- methods：`flatten-single-layer`, `apt-mariadb-server-core-only`, `prune-nodejs-npm`,
  `prune-gcc-toolchain-headers`, `prune-gem-cache`, `prune-bootsnap-asset-cache`,
  `prune-static-archives-sanitizers`, `prune-docs-python-git`
- 说明：本镜像是**复现用重建镜像**（非固件镜像），允许破坏性裁剪；裁剪后已重新跑全部 CVE 的
  `repro-verify.sh`，`verified_on` 与 `slimming.verified_digest` 均为上述 digest

## 4. 本镜像相对上游的改动（已知现象与此相关）

1. 内嵌 MariaDB（`mariadb-server-core`/`mariadb-client-core`），由入口脚本
   `/usr/local/bin/huginn-entrypoint.sh` 初始化（首次启动执行 `mariadb-install-db`）并启动，然后
   `exec /scripts/init`（建库/迁移/seed/puma）。上游单进程镜像需要额外 MySQL 容器。
2. 后台启动 `bin/threaded.rb`（delayed_job + 调度器，等价上游 compose 的 `threaded` 服务），
   事件传播/AgentReceiveJob 依赖它；日志在容器内 `/app/tmp/worker.log`。
3. 删除了仅构建期需要的内容：`node`/`npm`、gcc 工具链与头文件、git、python、gem 缓存、
   bootsnap/assets 缓存、静态库与 sanitizer 运行库、文档；保留 Ruby 4.0.10、全部 gem 与 `libv8-node`
   （JavaScriptAgent 需要）。
4. 首次启动约 40–60 秒（mariadb 初始化 + `bundle install` 检查 + 迁移 + seed）；容器每次启动都会
   重新 `source /scripts/setup_env`（`bundle install` 为 no-op，耗时数秒），`/app/.env` 首次生成后
   保留在容器层。
5. 删除了 bootsnap/asset 缓存：首次页面请求比上游镜像略慢（随后正常）。
6. 镜像内保留 `curl`（入口脚本用它探测就绪）；已删除 `node`、`python`、`git`（如需要请另配）。
7. 调度器约每 60 秒做一次事件传播（`AgentPropagateJob`）；如需即时传播可在 Agent 上勾选
   `propagate_immediately`（PoC 已用）。
8. 默认 `faraday_backend` 是 `typhoeus`（`WebRequestConcern#faraday_backend` 回退值），这是
   `CVE-2026-159644` 复现所需的环境事实。
9. 容器默认可访问外网（上游行为，例如 Pushbullet/Webhook Agent 会外发请求）；本交付的 PoC 不依赖
   外网（`CVE-2026-159646`/`CVE-2026-159645`/`CVE-2026-159648` 全程本地，`CVE-2026-159644` 只访问
   PoC 在宿主机临时起的重定向服务器）。

## 5. 安全声明（务必阅读）

- 默认口令很弱（`admin`/`password`、DB `huginn`/`huginn`、邀请码 `try-huginn`）——**仅限隔离实验环境**。
- 严禁暴露到公网或不可信网络；用 `-p 127.0.0.1:<端口>:3000` 只绑本机；`-P` 会发布到宿主所有接口。
- 容器内有可执行的 Agent（含 `ShellCommandAgent` 等危险类型，禁用需自行处理），不要给不可信用户。
- 复现过程会创建普通账号并写入 Agent/Scenario，请只在一次性环境中使用。

## 6. 这个环境不展示什么（边界）

- 这是 **repro** 镜像（最小复现环境），不是完整生产部署：单容器内嵌 MariaDB、无 Smokescreen 外发代理、
  无 OAuth provider（因此 `CVE-2026-159647` 的 token 复用影响未验证，判 UNVERIFIED）。
- `CVE-2026-159648`（存储型 XSS）只证明了载荷被存储并下发到受害者页面、且同页 JS 存在 `html:true`
  的 popover sink；宿主机无浏览器运行库，**未在真实浏览器中观察 hover 执行**。
- 所有结论都基于 2026.12.21（受影响版本）；未在修复版本 2026.12.25 上做回归（差异为源码对比）。
- 未做性能/并发/多用户压力测试。

## 7. 快速复跑（全部 CVE）

```bash
# 逐个 PoC（镜像已启动在 127.0.0.1:34211）
for p in poc/cve-*.py; do echo "== $p"; python3 "$p" --target http://127.0.0.1:34211; done

# 严格验证（抓包 + nonce 绑定；例子）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-159646.py --target http://127.0.0.1:34211 \
    --cve CVE-2026-159646 --capture-port 34211 --update-manifest --project .

# 结构门禁
bash "$KIT/scripts/delivery-check.sh" . --tar-dir /home/wsl/chat/docker_tar
```

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159646 | PASS | 414 | evidence/CVE-2026-159646.pcap | poc/cve-2026-159646.py | REPORT-CVE-2026-159646.md | Huginn http://127.0.0.1:34211: Liquid error in PushbulletAgent before_validation made valid? return errors.empty?==true -> alice agent 28 saved with victim agent 27 as source and victim scenario 7; control without Liquid error was 422 'sources must be owned by you'; alice still 404 on victim agent; victim webhook event victim-event-7f3587 propagated into alice's agent (receive error log); nonce=RV-2f86f9c191659e3b8f0af68d |
| CVE-2026-159645 | PASS | 257 | evidence/CVE-2026-159645.pcap | poc/cve-2026-159645.py | REPORT-CVE-2026-159645.md | Huginn http://127.0.0.1:34211: alice WebhookAgent 33 (GET, event_headers=Cookie,Authorization) recorded bob's Cookie and Authorization headers in the event payload; alice read events.json, extracted bob's session cookie (len=487) and replayed it in a new session to reach bob's /agents page (Logout + bob's agents present); control without cookie redirected to /users/sign_in; nonce=RV-1e079557a857bd49b60969b6 |
| CVE-2026-159648 | PASS | 244 | evidence/CVE-2026-159648.pcap | poc/cve-2026-159648.py | REPORT-CVE-2026-159648.md | Huginn http://127.0.0.1:34211: scenario 11 stored & rendered <span class="hover-help" title="<img src=x onerror=alert(1)>"> for victim bob after import (GET /scenarios/11 contains class="hover-help" + title with onerror payload); served JS bundle wires .hover-help popovers with html:true; no browser was available to observe the actual hover execution; nonce=RV-29cd74fd8a18454555073a75 |
| CVE-2026-159644 | PASS | 204 | evidence/CVE-2026-159644.pcap | poc/cve-2026-159644.py | REPORT-CVE-2026-159644.md | Huginn http://127.0.0.1:34211: PostAgent 38 (faraday follow_redirects + typhoeus) PUT to http://172.17.0.1:40807/r/1740f9 -> 307 Location: file:///app/public/cve-2026-159644-1740f9.txt -> libcurl wrote the request body; GET /cve-2026-159644-1740f9.txt returned 200 with proof content 'cve-2026-159644-1740f9-written-by-typhoeus-RV-63b316bac93ec8597cc0f317' (control before trigger = 404); nonce=RV-63b316bac93ec8597cc0f317 |
| CVE-2026-159647 | UNVERIFIED | - | - | poc/cve-2026-159647.py | REPORT-CVE-2026-159647.md | Huginn http://127.0.0.1:34211: alice created agent 40 with service_id=987654321 (nonexistent Service) and it persisted (validate_service_ownership returns early when service is nil) - the authorization-bypass precondition is reproduced; the CVE impact (victim's later Service claims that id, attacker reuses its OAuth token) cannot be exercised here because Services are only creatable via the OAuth callback flow and no provider/Service exists in this sandbox; nonce=RV-b2e696dff17d366506987f17 |

总计 5 条：PASS=4 FAIL=0 UNVERIFIED=1
<!-- STATUS:END -->
