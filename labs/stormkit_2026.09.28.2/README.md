# Stormkit 2026.09.28.2 漏洞复现交付

Stormkit 自托管版（开源核心 `stormkit-io/stormkit-io`，`v2026.09.28.2`）的漏洞复现环境与交付物：
一个可本地启动的 Docker 镜像（API/hosting 服务端 + 同容器 PostgreSQL 15 + Redis + 本地 mock GitHub API 夹具），
以及种子 CVE 与扩展候选 PoC、证据（PCAP / nonce / SHA256SUMS）与报告。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163473 | PASS | 80 | evidence/CVE-2026-163473.pcap | poc/cve-2026-163473.py | REPORT-CVE-2026-163473.md | 匿名 GET /admin/git/github/callback 用匿名 GET /auth/github 返回的 state JWT 换取 302 github_app_created；风暴前后 /auth/github client_id Iv1.legitvictim0001->Iv1.attacker0001，攻击者签名 webhook 403->204 |
| CVE-2026-146835 | PASS | 114 | evidence/CVE-2026-146835.pcap | poc/cve-2026-146835.py | REPORT-CVE-2026-146835.md | 已认证 app owner 把 env redirectsFile 设为 ../../../../etc/hosts 后 POST /app/deploy 上传 zip，GET /app/6/manifest/12 的 manifest.redirects 返回 /etc/hosts 的 8 行解析结果（含 127.0.0.1 api.github.com / ip6-localnet 等）；默认配置下 manifest 无 redirects |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

- `CVE-2026-163473`（种子）：`GET /admin/git/github/callback` 未认证 + state 可被匿名 `GET /auth/github` 获取
  → 用攻击者自己的 GitHub App 完成 manifest flow 覆盖实例 GitHub 凭据（CWE-306，详见 `REPORT-CVE-2026-163473.md`）
- `CVE-2026-146835`（扩展候选）：已认证 app owner 经 `redirectsFile`/`headersFile` 路径穿越读取 API 服务器文件
  （CWE-22，详见 `REPORT-CVE-2026-146835.md`）；候选检索记录见 `docs/CVE-2026-163473-nvd-candidates.md`

## 交付物清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 digest / tar 校验和 / 每条 CVE 的 verdict、evidence、nonce、pcap 校验、瘦身审计 |
| `REPORT-CVE-2026-163473.md`、`REPORT-CVE-2026-146835.md` | 每条漏洞的结论、前置条件、复现步骤、PCAP 摘要、对照表、未测边界 |
| `poc/cve-2026-163473.py`、`poc/cve-2026-146835.py` | 单文件 PoC（仅标准库，把 `REPRO_NONCE` 以 `X-Repro-Nonce` 头带进请求） |
| `evidence/CVE-*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` | 真实抓包（80 / 114 帧）、校验和与抓包溯源（filter/tag/nonce/时间） |
| `docs/CVE-2026-163473-nvd-candidates.md` | 扩展候选检索与逐条复现结果（含被跳过候选的说明） |
| `README.md` | 本文件：使用说明与边界声明 |

## 镜像（外部 tar）与导入

镜像以外部 tar 形式交付（不在交付目录内）：

- 位置：`/home/wsl/chat/docker_tar/stormkit_2026.09.28.2_w022.tar`
- 大小 / sha256：`646563840` 字节 / `7d9cd039dcb12924ea7159c964e9179b7cda6d134bc3cc8e85bc313f7424b024`
  （以 `MANIFEST.json` 的 `image.tar_bytes` / `image.tar_sha256` 为准；外部目录内无 `.tar.sha256` 伴生文件）
- 镜像 digest（image ID）：`sha256:3b63d2c0317221f8675cb321650147e5e25dafb99d58a26dc867048478d303d0`
  （`MANIFEST.json` 的 `image.digest` 与两条 CVE 的 `verified_on` 相同）

导入与校验（拿到 tar 后在受控本机执行）：

```bash
sha256sum stormkit_2026.09.28.2_w022.tar          # 应为 7d9cd039dcb12924ea7159c964e9179b7cda6d134bc3cc8e85bc313f7424b024
docker load -i stormkit_2026.09.28.2_w022.tar
docker images | grep stormkit                      # 查看导入后的镜像名:tag
docker image inspect <导入的镜像> --format '{{.Id}}'  # 应为 sha256:3b63d2c0...303d0
```

## 启动、端口与默认凭据

```bash
docker run -itdP --name stormkit-repro <导入的镜像>
PORT=$(docker port stormkit-repro 80/tcp | head -1 | cut -d: -f2)
```

- `-P` 会把容器 80/tcp 随机映射到宿主端口，**每次重新运行端口都会变**，用上面的 `docker port` 命令查。
- 就绪等待约 9–20 秒（首次启动跑内嵌 DB 迁移 + geo seed + bootstrap 管理员）；可用
  `curl -sS --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/auth/providers` 等到返回 200。
- 一键验证（种子基线）：`curl -sS --noproxy '*' -i http://127.0.0.1:$PORT/auth/github | head`
  → `HTTP/1.1 307`，`Location: https://github.com/login/oauth/authorize?client_id=Iv1.legitvictim0001&...`（夹具受害者 App，
  GitHub OAuth 已启用时 `/auth/admin/login` 会返回 400 `OAuth is already enabled`，属预期）。
- 默认凭据（全部为**测试夹具弱凭据**，可用同名环境变量覆盖，见镜像 ENV）：
  - 管理员：`admin@stormkit.local` / `StormkitRepro!2026`（`STORMKIT_ADMIN_EMAIL` / `STORMKIT_ADMIN_PASSWORD`），
    仅当 GitHub 集成关闭时可用 `/auth/admin/login` 登录
  - Agent API key：`SK_stormkitreprofixture0001`（`STORMKIT_AGENT_API_KEY`）
  - PostgreSQL：`127.0.0.1:5432`，库 `stormkit_db`，用户 `stormkit_admin`，口令 `reprofixturepw`（trust 认证，仅容器内）
  - Redis：`127.0.0.1:6379`（容器内）
  - 夹具 GitHub App（受害者）：`GITHUB_APP_ID=100001`、`GITHUB_CLIENT_ID=Iv1.legitvictim0001`、`GITHUB_APP_NAME=legit-victim-app`、
    client secret / webhook secret / 私钥均为夹具值（`GITHUB_SECRET`、`GITHUB_WEBHOOK_SECRET`、`GITHUB_PRIV_KEY`）
  - 应用密钥：`STORMKIT_APP_SECRET=stormkit-repro-fixture-secret32x`（必须 16/24/32 字节，AES-GCM 加密存储凭据依赖它）
- 容器内服务：PostgreSQL 15、Redis、mock GitHub HTTPS（`127.0.0.1:443`，`/etc/hosts` 把 `api.github.com` 指到它）、
  front proxy `:80 → 127.0.0.1:8888`（`Host: api.stormkit.local`）、`stormkit-hosting` 前台进程。
- 扩展候选 `CVE-2026-146835` 需要已认证 app owner 会话；容器处于 GitHub OAuth 启用时会挡住 `/auth/admin/login`，
  所以候选复现时用环境变量覆盖把 GitHub 集成置空再启动：

  ```bash
  docker run -itdP --name w022-stormkit-cand \
    --env GITHUB_APP_NAME= --env GITHUB_CLIENT_ID= --env GITHUB_APP_ID= \
    --env GITHUB_SECRET= --env GITHUB_WEBHOOK_SECRET= --env GITHUB_PRIV_KEY= \
    <导入的镜像>
  bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-146835.py \
       --target "http://127.0.0.1:$PORT" --cve CVE-2026-146835 --capture-port "$PORT" --force
  ```

## 镜像瘦身审计摘要

- `slimming.profile`：`repro-rebuild`（允许重建瘦身；不在原厂 rootfs 上裁剪）
- before / after：`693,160,162` → `638,802,489` 字节（瘦身约 54.4 MB，约 7.8%）
- 手段（`slimming.methods`）：`debian:bookworm-slim` 基础镜像 + `--no-install-recommends`；apt lists/doc/man/locale/info 清理；
  去掉构建期工具 `curl`/`openssl`/`vim-tiny`/`python3`；mock GitHub 从 Python 改写成静态 Go 二进制；
  最终镜像仅保留 `postgresql-15`、`redis-server`、`ca-certificates`、`procps`、`unzip`（`file.Unzip` 会 exec `unzip`）。
- `slimming.verified_digest`：`sha256:3b63d2c0317221f8675cb321650147e5e25dafb99d58a26dc867048478d303d0`（= 最终镜像 digest）

## 已知现象

- 首次启动慢（9–20 秒）：内嵌迁移 + geo seed（约 33 MB）+ bootstrap 管理员 + 起 Postgres/Redis/mock GitHub/front proxy；
  还没就绪时请求可能 502/连接重置，等到 `/auth/providers` 返回 200 再测。
- 速率限制：`/auth/admin/login` 为 10/min、burst 2（会 429，PoC 会等 7 秒重试）；`/auth/{provider}` 为 50/min、burst 3。
- GitHub OAuth 启用时（镜像默认 ENV）`/auth/admin/login` 与 `/auth/admin/register` 返回 400 `OAuth is already enabled`，
  这是 Stormkit 的正常行为，不是镜像坏；此时登录走 `/auth/github`。
- 镜像只包含 API/hosting 服务端与 mock GitHub，未构建管理面板前端静态资源（UI 页面可能 404）；漏洞端点全在服务端。
- mock GitHub 夹具只实现 `POST /app-manifests/<code>/conversions`（返回固定攻击者夹具凭据），不是完整 GitHub API。
- 抓包环境：本机 dumpcap 在 `any` 接口上启动后到真正收包可能有 1–7 秒延迟，且停止时若内核缓冲未排空会丢尾部帧；
  两个 PoC 用 `sleep` 预热/收尾规避（种子 2.5s 预热；候选 7s 预热 + 结尾 3s）。重跑抓包若遇到 0 帧/少帧，
  换新端口重试即可。抓包状态在 `~/.cache/vuln-repro-capture/`，不在交付目录内。
- 容器不挂卷：删除容器后数据库/部署文件即重置（重建即可复现）。

## 安全声明

- **镜像里的管理员口令、数据库口令、GitHub App 凭据、PEM 私钥与 CA 全是测试夹具弱凭据**，仅用于本地授权的漏洞复现；
  不要用于任何生产/对外环境，不要填入真实凭据。
- 默认 `docker run -P` 会把端口发布到宿主**所有接口**；**严禁把该容器暴露到公网或不可信网络**，只在隔离的受控主机上使用。
- 复现过程不访问真实 GitHub/外网服务：`api.github.com` 在容器内指向本地 mock（自签 HTTPS + 夹具 CA），
  `github.com` 仅以 307 Location 形式出现在响应里，未真正跳转。
- 请只在你有授权的目标上使用这些 PoC；镜像与应用代码版权归 Stormkit 原作者所有，本交付仅为漏洞复现用途。

## 这个环境不展示什么（边界）

- 只验证了受影响版本 `v2026.09.28.2` 的运行时行为；**没有**验证修复版本（`v2026.09.29.1` / `v2026.12.07.1`）的运行时行为，
  修复结论来自上游 commit/advisory 与源码对照（种子做了 `v2026.09.28.2` vs `v2026.09.29.1` 源码 diff）。
- 种子漏洞的 GitHub 端是本地 mock：证明了 callback 未认证 + 匿名可获取 state → 凭据被覆盖（OAuth client_id 切换、
  webhook secret 校验 403→204），但**没有**走真实 GitHub App 注册/安装/OAuth 授权/仓库克隆/构建的完整业务链。
- 候选 `CVE-2026-146835` 只实测了 `redirectsFile` 向量读取 `/etc/hosts`（Netlify 行解析），
  `headersFile` 向量未单独出触发用例；未做权限边界矩阵（其他已登录用户角色）、未测二进制/JSON 目标文件。
- 镜像中 PostgreSQL/Redis 与 API 同容器、无 TLS（`STORMKIT_HTTPS=off`）、GitHub 为 mock、无 UI 静态资源；
  与真实自托管部署存在这些差异，复现结论以 HTTP 可观察行为与 PCAP 为准。
- 交付目录中只有本 README / 报告 / MANIFEST / PoC / 证据 / docs；构建文件（Dockerfile、源码、日志等）不在交付目录，
  已归档到兄弟目录 `../stormkit_2026.09.28.2_build/`（如需重构建可参考其中的 `docker/`）。
