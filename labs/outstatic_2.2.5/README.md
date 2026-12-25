# Outstatic 2.2.5 —— 复现镜像 + CVE-2026-158278 复现交付

本目录是交付根目录。包含一个自包含的 **Outstatic 复现镜像**（`role=repro`）与一条漏洞复现三件套
（PoC / PCAP / 报告）。镜像里同时跑：

| 容器端口 | 内容 |
|---|---|
| `3000` | Next.js 16.2.11 宿主应用 + **outstatic 2.2.5**（受影响，`/api/outstatic/media/*`） |
| `3001` | 同一应用 + **outstatic 2.2.6**（上游修复对照，commit `79fc5b4d…`） |
| `443`（仅容器内 `127.0.0.1`） | mock GitHub：`github.com` / `api.github.com` / `raw.githubusercontent.com`，同时充当"攻击者仓库" |
| `/usr/bin/chromium` 156 + `/opt/ost-lab/harness/xss_browser.js` | 受害者 headless 浏览器（puppeteer-core） |

- 种子 `CVE-2026-158278`（CVSS 3.1 9.3 CRITICAL，CWE-79）：Outstatic 1.5.0-canary.0 至 2.2.5 的
  `/api/outstatic/media/*` 路由把从 GitHub 取回的文件**无 Content-Type / CSP / X-Content-Type-Options**
  直接返回，且不限制为站点配置的仓库；已登录编辑者（`provider=github`）点开攻击者仓库里的 HTML/SVG
  链接即在该站点源执行脚本，可读 `/api/outstatic/user` 拿到 session 与 repo-scoped GitHub token。
  2.2.6 修复：`getMediaHeaders()`（扩展名推 Content-Type、`nosniff`、CSP sandbox、非媒体类型
  `attachment`）、`isConfiguredRepository()`（只服务配置仓库）、`parseMediaPath()`（拒绝穿越段）。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-158278.md` —— 漏洞复现报告（含 PCAP 逐请求摘要、对照表、边界）
- `poc/cve-2026-158278.py` —— 可独立运行的 PoC（真实 OAuth 登录流程 + 容器内 headless Chromium 扮演
  受害者；末行 `REPRO_VERDICT:`；20 项断言）
- `evidence/CVE-2026-158278.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-158278-nvd-candidates.md` —— NVD / CVE.org 扩展检索候选文档
- 顶层 `*.tar` —— 镜像交付物（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158278 | PASS | 300 | evidence/CVE-2026-158278.pcap | poc/cve-2026-158278.py | REPORT-CVE-2026-158278.md | Outstatic 2.2.5 /api/outstatic/media/* XSS confirmed: signed-in editor session (real GitHub OAuth flow, login=editor) opening /api/outstatic/media/attacker/evil-repo/main/poc-RV-13e1f6c89a85d4f58fc85e11.html got HTTP 200 from the app origin with NO Content-Type, NO CSP and NO X-Content-Type-Options (body = attacker HTML, 1725 bytes byte-identical); headless Chromium executed the injected script (title='XSS-RV-13e1f6c89a85d4f58fc85e11-AUTHED-200-TOKEN-YES-EXFIL-200'), read session login=editor and repo-scoped token=gho_labEditorR... from same-origin /api/outstatic/user and exfiltrated nonce+token (mock-GitHub log shows leak-RV-13e1f6c89a85d4f58fc85e11-tok-...); 2.2.6 controls: attacker path 403 Forbidden, configured-repo HTML served application/octet-stream + nosniff + CSP sandbox + attachment and browser executed nothing; unauthenticated request 401; nonce=RV-13e1f6c89a85d4f58fc85e11 (20/20 checks) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'outstatic:2.2.5$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `outstatic:2.2.5` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动（复现环境）

```bash
GW=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')   # 通常 172.17.0.1
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'outstatic:2.2.5$' | head -1)
docker rm -f outstatic-cve158278 2>/dev/null || true
docker run -d --name outstatic-cve158278 \
  -p 127.0.0.1:18425:3000 -p 127.0.0.1:18426:3001 \
  -p $GW:18425:3000 -p $GW:18426:3001 \
  "$IMG"
# 约 3~5 秒后出现 "[lab] ready"
docker logs outstatic-cve158278 | tail -8
```

- 端口固定映射为 `18425`（2.2.5）/ `18426`（2.2.6）；若宿主端口被占用，改成任意空闲端口并在
  PoC/抓包过滤器里同步替换（或改用 `-p 127.0.0.1:0:3000` + `docker port` 现查——注意 `-P`/`:0:` 每次
  重新分配端口）。
- 同时发布到 docker bridge 网关 `$GW` 才能让容器内浏览器经网关访问应用，使**浏览器自己**的请求
  落入宿主抓包（见报告 §5.1）；如网关不是 `172.17.0.1`，用上面的 `$GW` 自动取值即可。
- 启动后就绪标志：`docker logs` 出现 `[lab] ready`（`start.sh` 对两个应用的 `/` 轮询，有界等待）。

### 实验环境内置的"账号/密钥"（可 `-e` 覆盖）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `OST_GITHUB_ID` / `OST_GITHUB_SECRET` | `lab-github-client-id` / `lab-github-client-secret-…` | 本地 GitHub OAuth 配置（mock GitHub 校验） |
| `OST_TOKEN_SECRET` | `ost-lab-token-secret-0123456789…` | session cookie（JWE）派生密钥，两个应用共享 |
| `OST_REPO_OWNER` / `OST_REPO_SLUG` / `OST_REPO_BRANCH` | `editor` / `editor-site` / `main` | 站点"配置仓库"（2.2.6 只允许它） |

- 编辑者身份：mock GitHub 用户 `editor`（Eva Editor，`editor@lab.test`），其 OAuth 下发的
  repo-scoped token 为 `gho_labEditorRepoScopedToken0123456789abcdef`（固定假值）。
- **没有登录表单**：登录走 Outstatic 原生 OAuth 流程
  （`GET /api/outstatic/login` → `github.com/login/oauth/authorize` → `GET /api/outstatic/callback?code=&state=`）。
  PoC 在 Python 侧走完整流程并拿到 `ost_token`；真实浏览器里它本应带 `Secure` 属性只在 HTTPS 下发，
  本实验是 HTTP，所以 harness 用 CDP 以同值注入 cookie（`secure=false`）。

### "攻击者"内容怎么放

mock GitHub 的 raw 内容根是容器内 `/opt/ost-lab/gh-content/<owner>/<repo>/<branch>/<path>`：

```bash
# 例：把任意 HTML 放进"攻击者仓库"
docker exec -i outstatic-cve158278 sh -c 'cat > /opt/ost-lab/gh-content/attacker/evil-repo/main/demo.html' <<'EOF'
<!doctype html><html><body><script>document.title='XSS-EXEC'</script></body></html>
EOF
```

对应的"GitHub raw"地址就是
`https://raw.githubusercontent.com/attacker/evil-repo/main/demo.html`，
Outstatic 的媒体链接是 `http://<站点>/api/outstatic/media/attacker/evil-repo/main/demo.html`
（2.2.5 若站点配置了 `OST_GITHUB_*` 且编辑者已登录，会以 200 无 Content-Type 返回该 HTML）。

## 一键验证（PoC）

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd <项目根>                                  # 容器已启动、看到 [lab] ready
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158278.py \
  --target http://127.0.0.1:18425 --cve CVE-2026-158278 --project . \
  --capture-filter "tcp port 18425 or tcp port 18426" --iface any \
  --timeout 280 --update-manifest
# 末行 REPRO_VERIFY: PASS（本次 300 帧，nonce 写入 MANIFEST）
docker rm -f outstatic-cve158278
```

只看结论不抓包：

```bash
REPRO_NONCE=RV-manual python3 poc/cve-2026-158278.py --target http://127.0.0.1:18425
```

PoC 会自动发现同容器 2.2.6 对照端口（`docker port` 3001/tcp），无需 `--fixed`；找不到容器时可用
`--container <名字>` 或用 `OUTSTATIC_LAB_CONTAINER` 环境变量指定。

## 镜像构成（与上游的差异）

- 基础镜像 `node:22-bookworm-slim`（经本机镜像加速器拉取）；`apt-get install chromium openssl
  ca-certificates fonts-liberation procps` → Debian bookworm-security 的 Chromium **156.0.8078.159**。
- 两个 Next.js **16.2.11** standalone 应用（`/lab/app-2.2.5`、`/lab/app-2.2.6`）：
  只有 `app/api/outstatic/[[...ost]]/route.js`（官方挂载写法：`export const GET/POST = OutstaticApi.GET/POST`）、
  首页 `app/page.js` 与 `/outstatic` 占位页；依赖分别为 npm 官方 `outstatic@2.2.5` / `outstatic@2.2.6`
  （`next 16.2.11`、`react/react-dom 19.2.4`，与上游 `apps/dev/package.json` 一致）。
  没有安装完整 Outstatic 仪表盘 UI（不影响本次漏洞路径）。
- `/opt/ost-lab/gh-stub.js`：容器内 mock GitHub（HTTPS 127.0.0.1:443，自签 CA，`/etc/hosts` 把
  `github.com` / `api.github.com` / `raw.githubusercontent.com` 指向 127.0.0.1；`start.sh` 追加 hosts）。
  提供 OAuth token 交换、`/user`、`/user/emails`、`/repos/<o>/<r>`、`/repos/<o>/<r>/collaborators/<login>`（204）、
  raw 文件（HTML 按真实 GitHub 那样标 `text/plain`）。`/attacker/exfil/**` 视为攻击者收集端点（回 200
  并写 `/opt/ost-lab/logs/gh-stub.jsonl`）。
- `/opt/ost-lab/harness/xss_browser.js`：puppeteer-core 驱动 `/usr/bin/chromium`（headless、`--no-sandbox`），
  注入 `ost_token` cookie、访问 URL、记录请求/响应头、`document.title`、`window.__xss`，末行输出 JSON。
- `/opt/ost-lab/start.sh`：拉起 mock GitHub + 两个应用，就绪后打印 `[lab] ready`。
- 构建材料归档在兄弟目录 `outstatic_2.2.5_build/docker/`（`Dockerfile`、`install_deps.sh`、`app/`、
  `lab/`、`harness/`、`gh-content/`）。
- 未改动宿主网络/路由/iptables/docker 配置；未用 `--privileged`/`--cap-add`/`--device`/`--network host`；
  未注册 binfmt。

## 已知现象（不是坏了）

- 15~60 秒内首次响应偏慢：standalone Next 首请求会编译/预热路由；`start.sh` 已轮询就绪后才打印
  `[lab] ready`。
- 2.2.6 上打开配置仓库的 `.html` 媒体链接会**触发下载**（`Content-Disposition: attachment`），
  headless Chromium 报 `net::ERR_ABORTED`——这是修复后的正确行为，不是报错。
- `/api/outstatic/version` 在未带有效会话时返回 401（所以就绪探测用 `/`）；`/api/outstatic/media/*`
  无会话返回 401，都是上游行为。
- 构造镜像时 npm 偶发 `ECONNRESET`；镜像内 `install_deps.sh` 已带重试（第 4 次回退 npmmirror 源）。
- 容器重启后 mock GitHub 访问日志 `/opt/ost-lab/logs/gh-stub.jsonl` 会追加（不自动清空）；需要干净
  日志时 `docker exec outstatic-cve158278 sh -c ': > /opt/ost-lab/logs/gh-stub.jsonl'`。

## 安全声明

- 本镜像仅供本地隔离实验：内置弱/固定凭据、mock GitHub（私签 CA）、无鉴权的容器内服务。
  **只能在本机回环/隔离网络使用，严禁暴露到公网或不可信网络**；用完 `docker rm -f outstatic-cve158278`。
- 端口只发布到 `127.0.0.1` 与 docker bridge 网关，不要改成 `0.0.0.0` 对外。

## 边界（这个环境不展示什么）

- 只展示 GitHub OAuth（`provider=github`，自托管）路径；不展示 Outstatic Pro / magic-link 代理模式。
- 只展示 HTML 的浏览器执行；SVG 未做浏览器实测。只测 2.2.5（受影响）与 2.2.6（修复对照）。
- 编辑者会话是通过**真实 OAuth 流程**拿到 token 后由 harness 注入浏览器（HTTP 下 `Secure` cookie 的
  实验折中，见报告 §3）；攻击者 HTML 通过容器内 mock GitHub 提供，不访问真实 GitHub。
- 详细边界与未测项见 `REPORT-CVE-2026-158278.md` §7。
