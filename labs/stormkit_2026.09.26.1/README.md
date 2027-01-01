# Stormkit 2026.09.26.1 漏洞复现交付

Stormkit 自托管版（开源核心 `stormkit-io/stormkit-io`，`v2026.09.26.1`）的漏洞复现环境与交付物：
一个可本地启动的 Docker 镜像（API/hosting 服务端 + worker server + 同容器 PostgreSQL 15 + Redis +
本地 mock GitHub API 夹具 + 本地 fixture deployer），以及种子 CVE 的 PoC、证据（PCAP / nonce / SHA256SUMS）与报告。

> 版本说明：本 CVE（CVE-2026-163474，公告范围 `Stormkit < 2026.09.28.1`）在上一轮的 canonical
> `stormkit_2026.09.28.2`（`v2026.09.28.2`）中**已修复、不在受影响范围**，因此按受影响版本
> `v2026.09.26.1`（修复前一版 tag）新建了本 canonical 目录与独立镜像/tar。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163474 | PASS | 162 | evidence/CVE-2026-163474.pcap | poc/cve-2026-163474.py | REPORT-CVE-2026-163474.md | 匿名未签名 POST /app/webhooks/github (X-GitHub-Event: pull_request, base=victim-org/connected-repo head=attacker-org/evil-repo) 返回 HTTP 200 并创建自动部署 deployment=1（branch=evil-branch isAutoDeploy=true）；交给构建 runner 的部署消息含受害者 git access token ghs_legitvictimfixturetoken0001、env var VICTIM_API_TOKEN=fixture-env-secret-0001、checkout_repo=https://github.com/attacker-org/evil-repo.git；未连接仓库 push 与非白名单事件 ping 的未签名请求均 204 不触发部署 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 已验证漏洞

- `CVE-2026-163474`（种子，rank 40 / worker w041）：`POST /app/webhooks/github` 的
  `handlerInboundWebhooks()` 未做认证与签名校验（CWE-306）——匿名未签名 webhook 可触发部署；
  伪造 `pull_request` payload（base=已连接仓库，head=攻击者仓库）会让部署 checkout 攻击者仓库，
  并把受害者 app 的环境变量与 GitHub App installation token 交给构建 runner。
  详见 `REPORT-CVE-2026-163474.md`。

## 交付物清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 digest / tar 校验和 / CVE 的 verdict、evidence、nonce、pcap 校验、瘦身审计 |
| `REPORT-CVE-2026-163474.md` | 结论、前置条件、复现步骤、PCAP 摘要、对照表、未测边界 |
| `poc/cve-2026-163474.py` | 单文件 PoC（仅标准库，把 `REPRO_NONCE` 以 `X-Repro-Nonce` 头带进请求） |
| `evidence/CVE-2026-163474.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` | 真实抓包（162 帧）、校验和与抓包溯源（filter/tag/nonce/时间） |
| `README.md` | 本文件：使用说明与边界声明 |

## 镜像（外部 tar）与导入

镜像以外部 tar 形式交付（不在交付目录内）：

- 位置：`/home/wsl/chat/docker_tar/stormkit_2026.09.26.1_w041.tar`
- 大小 / sha256：`855062528` 字节 / `4f4e67413f7f95b54246497d1a1312dba95d0125b2efec407d707f14da8174ec`
  （以 `MANIFEST.json` 的 `image.tar_bytes` / `image.tar_sha256` 为准；外部目录内无 `.tar.sha256` 伴生文件）
- 镜像 digest（image ID）：`sha256:0d901dc533d202abff102a1576069602c1997208f7053f2341f0fa1d1bf8458f`
  （`MANIFEST.json` 的 `image.digest` 与 `cves[].verified_on` 相同）

导入与校验（拿到 tar 后在受控本机执行）：

```bash
sha256sum stormkit_2026.09.26.1_w041.tar          # 应为 4f4e67413f7f95b54246497d1a1312dba95d0125b2efec407d707f14da8174ec
docker load -i stormkit_2026.09.26.1_w041.tar
docker images | grep stormkit                          # 查看导入后的镜像名:tag
docker image inspect <导入的镜像> --format '{{.Id}}'  # 应为 sha256:0d901dc5...8458f
```

## 启动、端口与默认凭据

```bash
docker run -itdP --name w041-stormkit-seed <导入的镜像>
PORT=$(docker port w041-stormkit-seed 80/tcp | head -1 | cut -d: -f2)
```

- `-P` 会把容器 80/tcp 随机映射到宿主端口，**每次重新运行端口都会变**，用上面的 `docker port` 命令查。
- 就绪等待约 8–20 秒（首次启动跑内嵌 DB 迁移 + geo seed + bootstrap 管理员，然后起 worker server）；
  可用 `curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/auth/providers` 等到返回 200。
- 默认凭据（全部为**测试夹具弱凭据**，可用同名环境变量覆盖，见镜像 ENV）：
  - 管理员：`admin@stormkit.local` / `StormkitRepro!2026`（`STORMKIT_ADMIN_EMAIL` / `STORMKIT_ADMIN_PASSWORD`）
  - Agent API key：`SK_stormkitreprofixture0001`（`STORMKIT_AGENT_API_KEY`；PoC 用它扮演已认证 app owner
    准备受害应用并读取部署列表/日志）
  - PostgreSQL：`127.0.0.1:5432`，库 `stormkit_db`（schema `skitapi`），用户 `stormkit_admin`，口令 `reprofixturepw`（trust 认证，仅容器内）
  - Redis：`127.0.0.1:6379`（容器内）
  - 夹具 GitHub App（受害者）：`GITHUB_APP_ID=100001`、`GITHUB_CLIENT_ID=Iv1.legitvictim0001`、
    `GITHUB_APP_NAME=legit-victim-app`，client secret / webhook secret / RSA 私钥均为夹具值
    （`GITHUB_SECRET`、`GITHUB_WEBHOOK_SECRET`、`GITHUB_PRIV_KEY`；私钥是真实 RSA 夹具密钥，用于让
    GitHub App installation token 流程在本地 mock 上走通，token 值为假 `ghs_legitvictimfixturetoken0001`）
  - 应用密钥：`STORMKIT_APP_SECRET=stormkit-repro-fixture-secret32x`（必须 16/24/32 字节，AES-GCM 加密存储凭据依赖它）
- 容器内服务：PostgreSQL 15、Redis、mock GitHub HTTPS（`127.0.0.1:443`，`/etc/hosts` 把 `api.github.com`
  指到它）、front proxy `:80 → 127.0.0.1:8888`（`Host: api.stormkit.local`）、`stormkit-hosting`、
  `stormkit-workerserver`（消费 Redis 部署队列，调用本地 deployer）。

## 复现（本 CVE）

```bash
# PoC + 抓包一体化验证（nonce 绑定 + PCAP 归档 + MANIFEST 回写）
cd /home/wsl/chat/stormkit_2026.09.26.1
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-163474.py \
     --target "http://127.0.0.1:$PORT" --cve CVE-2026-163474 \
     --capture-port "$PORT" --project . --report REPORT-CVE-2026-163474.md \
     --update-manifest --force
```

PoC 会：建一个连接 `github/victim-org/connected-repo` 的应用并设 env var；
先用未连接仓库 push / ping 事件做对照（204 不触发部署）；
然后匿名发出**未签名**的 `pull_request` webhook（base=已连接仓库，head=`attacker-org/evil-repo`）→ 200，
产生自动部署；再从部署日志确认交给构建 runner 的部署消息包含攻击者 checkout repo、
受害者 git access token 与受害者环境变量。

## 镜像瘦身审计摘要

- `slimming.profile`：`repro-rebuild`（允许重建瘦身；不在原厂 rootfs 上裁剪）
- before / after：`915,864,396` → `847,274,305` 字节（瘦身约 68.6 MB，约 7.5%）
- 手段（`slimming.methods`）：`debian:bookworm-slim` 基础镜像 + `--no-install-recommends`；
  apt lists/doc/man/locale/info 清理；apt 包从完整 `postgresql`/`postgresql-client`/`python3`/`curl`/`openssl`/`vim-tiny`
  收敛到 `postgresql-15`/`redis-server`/`ca-certificates`/`procps`/`unzip`；mock GitHub 用静态 Go 二进制（无 Python 运行时）；
  Go 二进制用 `-s -w` 编译。
- `slimming.verified_digest`：`sha256:0d901dc533d202abff102a1576069602c1997208f7053f2341f0fa1d1bf8458f`（= 最终镜像 digest）

## 已知现象

- 首次启动慢（8–20 秒）：内嵌迁移 + geo seed（约 33 MB）+ bootstrap 管理员 + 起 Postgres/Redis/mock GitHub/front proxy，
  等 `/auth/providers` 返回 200 后 worker server 才起（部署任务的消费与日志回调在 worker 起来后才生效）。
- 本版本环境变量里 `mise` 不存在，启动日志会出现数条 `error adding mise setting ... exec: "mise" not found`，
  属预期（镜像未安装 mise，与漏洞无关）。
- GitHub OAuth 启用时（镜像默认 ENV）`/auth/admin/login` 会返回 400 `OAuth is already enabled`；本 CVE 的 PoC
  不用会话登录，只用 agent API key（`Authorization: Bearer SK_...`）访问 `/v1/*` 公开 API。
- `GET /v1/deployments` 的 JSON `repo` 字段在 `v2026.09.26.1` 返回应用仓库名（SQL 未选 `checkout_repo` 列）；
  部署实际 checkout 仓库看 runner 收到的部署消息（`/v1/deployments/<id>?logs=true` 日志）或数据库
  `skitapi.deployments.checkout_repo`。
- 抓包环境：本机 dumpcap 在 `any` 接口上启动后到真正收包有 1–7 秒延迟，PoC 用 2.5s 预热 + 3s 收尾规避；
  若重跑遇到 0 帧/少帧，换新端口重试即可。抓包状态在 `~/.cache/vuln-repro-capture/`，不在交付目录内。
- 容器不挂卷：删除容器后数据库/部署文件即重置（重建即可复现）。

## 扩展复现

已按 `expand.*` 运行 `nvd-search.sh --seed CVE-2026-163474 --project .`
（`NVD_SEARCH: OK found=3 selected=2 channel=cveorg keyword=stormkit-io`，NVD 网页未解析出链接 → 通道回退 `cveorg`；
脚本不支持 `--exclude-ids-file`，已人工比对 `known_cves.txt`）。2 条候选 `CVE-2026-163473`、`CVE-2026-146835`
均为历史已 PASS 条目（且已在 `stormkit_2026.09.28.2` 交付），按去重约束跳过、未复现；
记录见 `docs/CVE-2026-163474-nvd-candidates.md`。

## 安全声明

- **镜像里的管理员口令、数据库口令、GitHub App 凭据、PEM 私钥与 CA 全是测试夹具弱凭据**，仅用于本地授权的漏洞复现；
  不要用于任何生产/对外环境，不要填入真实凭据。
- 默认 `docker run -P` 会把端口发布到宿主**所有接口**；**严禁把该容器暴露到公网或不可信网络**，只在隔离的受控主机上使用。
- 复现过程不访问真实 GitHub/外网服务：`api.github.com` 在容器内指向本地 mock（自签 HTTPS + 夹具 CA），
  响应里的 `https://github.com/attacker-org/evil-repo.git` 只是部署消息里的字符串，未真正克隆。
- 请只在你有授权的目标上使用这些 PoC；镜像与应用代码版权归 Stormkit 原作者所有，本交付仅为漏洞复现用途。

## 这个环境不展示什么（边界）

- 只验证了受影响版本 `v2026.09.26.1` 的运行时行为；**没有**验证修复版本（`v2026.09.28.1` / `v2026.09.28.2`）的运行时行为，
  修复结论来自上游 commit `4225f90`、CHANGELOG 与源码对照。
- 本地 deployer 是**夹具**（`stormkit-fakedeployer`）：它解密 API 下发的部署消息并回报 runner 实际收到的
  `Client.Repo` / `Client.AccessToken` / `Build.Vars`，**不执行 git clone，也不执行真实构建脚本**；
  「构建脚本拿到环境变量/token」由「构建 runner 收到的部署消息」间接证明。
- 未对 gitlab/bitbucket 路径单独出触发用例（同一 handler 结构相同，但只实测 GitHub 路径）。
- 镜像中 PostgreSQL/Redis 与 API 同容器、无 TLS（`STORMKIT_HTTPS=off`）、GitHub 为 mock、无管理面板前端静态资源；
  与真实自托管部署存在这些差异，复现结论以 HTTP 可观察行为与 PCAP 为准。
- 交付目录中只有本 README / 报告 / MANIFEST / PoC / 证据；构建文件（Dockerfile、源码、日志等）不在交付目录，
  已归档到兄弟目录 `../stormkit_2026.09.26.1_build/`（如需重构建可参考其中的 `docker/`）。
