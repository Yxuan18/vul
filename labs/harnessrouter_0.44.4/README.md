# HarnessRouter 0.44.4 —— CVE-2026-159334 复现环境

最小工作流复现镜像（`role=repro`）：官方 HarnessRouter 0.44.4 镜像里的自托管 Console
（Next.js standalone，`/app/ui`，逐字节原样复制）装在 `node:22-slim` 底座上，以
`node server.js` 直接启动——即**不经过官方镜像 entrypoint**、也不设置 `HR_AUTH_PASSWORD` 的
启动形态。这正是 CVE-2026-159334 的漏洞条件：Console 回落到仓库 README 公开的默认凭据
`harnessrouter` / `harnessrouter`，远程攻击者用默认口令即可登录 Console 并拿到会话 cookie；
会话签名 key 同样由该公开口令派生，因此还能离线伪造 cookie。

## 镜像与 tar

- 镜像：`harnessrouter:0.44.4`（digest `sha256:9e7e470d11ab7c7f5fd7877670e5072d36a46b4a081de335f633d7fa0157c789`）
- 外部 tar：在交付目录之外的 `/home/wsl/chat/docker_tar/`（文件名为 `*.tar`；`tar_sha256` / `tar_bytes`
  以 `MANIFEST.json` 的 `image` 字段为准，交付目录内不含任何 tar）
- 校验与导入（tar 名自发现，不写死）：

```bash
sha256sum /home/wsl/chat/docker_tar/*harnessrouter*0.44.4*.tar   # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i /home/wsl/chat/docker_tar/*harnessrouter*0.44.4*.tar
docker images --format '{{.Repository}}:{{.Tag}}  {{.ID}}  {{.Size}}' | grep harnessrouter
```

- 导入后本地可能得到带仓库前缀的同 ID 标签（`<registry>/harnessrouter/harnessrouter:0.44.4`），
  与本项目声明的 `harnessrouter:0.44.4` 是同一镜像（ID/digest 相同），用上面的 `docker images` 查即可。

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许重建瘦身）
- before_bytes：2069814528（官方 `harnessrouter/harnessrouter:0.44.4` 镜像，含 LibreOffice / ffmpeg /
  中文字体 / gateway / runner / skills 等全套组件）
- after_bytes：286707459（`harnessrouter:0.44.4`，`node:22-slim` 底座 + 官方镜像原样 `/app/ui` 66MB）
- methods：`multi-stage-rebuild`、`slim-node-base`、`drop-unrelated-components`、`single-runtime-stage`
- 瘦身镜像即本漏洞的验证镜像：`slimming.verified_digest` 等于镜像 digest，`repro-verify.sh` 在其上复跑 PoC PASS

## 启动

```bash
docker run -d -P --name harnessrouter-159334-repro harnessrouter:0.44.4
docker port harnessrouter-159334-repro 3000/tcp     # 取宿主端口（-P 每次重新分配，端口不固定）
```

- 容器内服务监听 3000/tcp（Next.js standalone，Console 进程 `node server.js`）
- **默认凭据**：用户名 `harnessrouter`、口令 `harnessrouter`（仓库 README 公开的默认值；本镜像故意不运行官方
  entrypoint 完成口令轮换，这就是漏洞条件）。**默认口令很弱，仅用于本地复现；`-P` 会把端口发布到宿主所有接口，
  严禁暴露公网或不可信网络。**
- 可选环境变量：`HR_AUTH_PASSWORD`（给 Console 换口令；不给就是上述默认值）、`HR_AUTH_USER`、`PORT`
  （容器内默认 3000）；本镜像不含 gateway / runner / entrypoint，只有 Console。

## 一键验证

```bash
P=$(docker port harnessrouter-159334-repro 3000/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:$P/login        # 200 登录页
curl --noproxy '*' -s http://127.0.0.1:$P/api/selfhost/session                       # 401 {"detail":"sign in to continue"}
python3 poc/cve-2026-159334.py --target http://127.0.0.1:$P                          # 末行 REPRO_VERDICT: PASS ...
```

完整抓包验证（生成 nonce 并用 `lo` 抓包，回写 MANIFEST；`--force` 覆盖旧 pcap）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159334.py \
  --target http://127.0.0.1:$P --cve CVE-2026-159334 \
  --capture-port $P --iface lo --max-secs 120 --update-manifest --force
# 末行应为 REPRO_VERIFY: PASS
```

## 已知现象（不是坏了）

- **必须 `--iface lo`**：容器端口经 docker-proxy 在宿主环回转发，抓 `lo` 才能看到请求；用 `any` 时在
  WSL2 上极易 0 帧。
- 登录失败（错误口令）的 401 响应有约 400ms 的固定延迟（`ui/src/app/api/selfhost/login/route.ts` 的
  brake），不是卡死。
- 本镜像**没有 gateway/runner**，Console 里除了登录/会话/个人资料等功能外的页面可能报后端不可达；
  这与本 CVE 的判定无关（漏洞只在 Console 登录门禁）。
- 容器首次启动后约 1 秒内完成 Next.js 启动（日志 `✓ Ready in ~260ms`），若马上 curl 偶得连接拒绝，重试即可。

## 边界声明（这个环境不展示什么）

- **官方镜像经 entrypoint 启动的默认部署不会接受 `harnessrouter`/`harnessrouter`**：`docker/entrypoint.sh`
  首启会把默认口令替换为 `/data/selfhost-initial-password` 里的随机口令，并导出由真实凭据派生的
  `HR_SESSION_KEY`。本 CVE 的 0.44.5 修复点（提交 `ad67abb6`）正是「未经 entrypoint、未设口令的 Console 不再
  接受公开默认值」。因此本环境只复现「Console 不经 entrypoint 启动且未设 `HR_AUTH_PASSWORD`」这一确认场景；
  `< 0.37.15` 旧镜像直接接受默认口令的问题（GHSA-r37g-f5m3-523c）不在本镜像验证范围内。
- 不覆盖 0.44.5 修复版对照、不覆盖 Console 其它接口、不覆盖 gateway / runner。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159334 | PASS | 119 | evidence/CVE-2026-159334.pcap | poc/cve-2026-159334.py | REPORT-CVE-2026-159334.md | 未认证访问 /api/selfhost/session 401、访问 / 307→/login、错误口令登录 401（对照组均被拒）；公开默认凭据 harnessrouter/harnessrouter 登录 POST /api/selfhost/login 返回 200 {"ok":true} 并下发 hr_selfhost 会话 cookie；携该 cookie 重放 /api/selfhost/session 200 user=harnessrouter、/api/selfhost/profile 200 usingDefaultPassword=true、/ 页面 200；且以公开默认口令派生的签名 key 离线伪造的会话 cookie 同样被接受（200），错误 key 伪造与篡改 cookie 均 401。 nonce=RV-66bd52c18998575111bbd58d |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
