# GCopy 3.1.0 —— 复现镜像 + CVE-2026-156565 复现交付

本目录是交付根目录。包含一个基于 GCopy **3.1.0**（官方 GitHub release `v3.1.0` linux-amd64 二进制，
漏洞版）与 GCopy **3.1.1**（官方 release `v3.1.1`，修复对照，同一镜像内另一个监听端口）的复现镜像
（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156565`（CVSS 3.1 **8.2 HIGH**，CWE-79）：GCopy 3.1.0 的剪贴板 API 把客户端提供的
  `Content-Type` 原样存储、并在 `GET /api/v1/clipboard` 原样写回响应头。攻击者上传一个
  `Content-Type: text/html` 的文本条目后，诱导受害者访问
  `GET /api/v1/clipboard?token=<攻击者 token>`（`GET /api/v1/clipboard` 接受 `?token=` 查询参数），
  浏览器就会把攻击者 HTML 当作 GCopy 源上的文档渲染并执行脚本，读取受害者的 `localStorage`
  （`gcopy:token` bearer token 与 `gcopy:e2ee:<token>` 端到端加密 passphrase）并外泄。
  3.1.1（commit `4ef543f`）改为按剪贴板类型推导 MIME（文本 → `text/plain; charset=utf-8`）并给
  `/api/v1/` 响应加 `Content-Security-Policy: default-src 'none'; ...`。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156565.md` —— 漏洞复现报告（含逐帧摘要、关键响应原文、对照表、边界）
- `poc/cve-2026-156565.py` —— 可独立运行的 PoC（容器内 headless Chromium 扮演受害者），末行
  `REPRO_VERDICT:`；支持 `--target/--fixed-port/--webdriver/--gateway/--collector-port` 等参数
- `evidence/CVE-2026-156565.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156565-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档（关键词 `gcopy`，
  通道 `api+cveorg`，命中 1 即种子自身，`selected=0`，无其他候选 CVE）
- `gcopy_3.1.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156565 | PASS | 830 | evidence/CVE-2026-156565.pcap | poc/cve-2026-156565.py | REPORT-CVE-2026-156565.md | GCopy 3.1.0 stored XSS (CVE-2026-156565): attacker text entry uploaded with Content-Type text/html is served verbatim from GET /api/v1/clipboard?token=mCOxwFh7 (Content-Type: text/html; charset=utf-8; no CSP); headless Chromium victim with localStorage gcopy:token=V1CT1M01 + gcopy:e2ee passphrase executed the injected script (window.__gcopy_xss=1) and beaconed token+passphrase to the collector (n=RV-dfa58e22f8906d7618b22b30); 3.1.1 control serves text/plain; charset=utf-8 + CSP and produces no execution/beacon; no-token GET is 401 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum gcopy_3.1.0.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i gcopy_3.1.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.1.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `gcopy:3.1.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动（复现环境）

```bash
docker rm -f gcopy_cve156565 2>/dev/null || true
docker run -d --name gcopy_cve156565 \
  -p 127.0.0.1:33750:3375 -p 172.17.0.1:33750:3375 \
  -p 127.0.0.1:33751:3376 -p 172.17.0.1:33751:3376 \
  -p 127.0.0.1:39515:9515 "$IMG"
sleep 3
curl -sS --noproxy '*' http://127.0.0.1:33750/ping; echo   # pong（GCopy 3.1.0，漏洞版）
curl -sS --noproxy '*' http://127.0.0.1:33751/ping; echo   # pong（GCopy 3.1.1，修复对照）
curl -sS --noproxy '*' http://127.0.0.1:39515/status        # ChromeDriver ready（受害者浏览器）
```

端口/角色：

| 宿主端口 | 容器端口 | 服务 | 说明 |
|---|---|---|---|
| `127.0.0.1:33750`、`172.17.0.1:33750` | 3375 | GCopy **3.1.0** | 漏洞版（`X-Type: text` + `Content-Type: text/html` → XSS） |
| `127.0.0.1:33751`、`172.17.0.1:33751` | 3376 | GCopy **3.1.1** | 修复对照（`text/plain` + CSP） |
| `127.0.0.1:39515` | 9515 | ChromeDriver 156 | 驱动容器内 headless Chromium（PoC 用它扮演受害者） |

`172.17.0.1` 是默认 docker bridge 网关：容器内的受害者浏览器经它回到宿主发布端口访问应用，这样
浏览器 → 应用的 HTTP 流量会经过宿主 `docker0`，可以被 `dumpcap -i any` 抓到（PoC 的 `--gateway`
默认自动从 `docker network inspect bridge` 读取；如果本机 bridge 网关不是 `172.17.0.1`，请显式给
`--gateway <IP>` 并相应调整上面的 `-p`）。

> **安全警告（必读）**：GCopy 的认证模型是“任意 8 位字母数字 token 即 Bearer”（`POST
> /api/v1/user/token/generate` 未认证，`verifyAuthMiddleware` 只查格式），而且本实验镜像还额外暴露了
> 一个无鉴权的 ChromeDriver 端口（`39515` → 9515，允许 `172.17.0.1` 与 `127.0.0.1` 连接）。**只能在
> 本机回环/隔离的实验网络里使用，严禁暴露到公网或不可信网络**；复现结束后 `docker rm -f gcopy_cve156565`。

## 镜像构成（与上游的差异）

- 基础镜像 `debian:bookworm-slim`（经本机镜像加速器拉取）；`apt-get install chromium chromium-driver
  ca-certificates fonts-liberation procps curl` → Debian bookworm-security 的 Chromium/ChromeDriver
  **156.0.8078.159**。
- 两个官方 release 二进制**原样拷贝**（Dockerfile 构建期 `sha256sum -c` 断言）：
  - `/opt/gcopy-3.1.0/gcopy` —— `gcopy-v3.1.0-linux-amd64.tar.gz`
    （tarball sha256 `3e39286120e63d54f1ea735c1c4e0be1ab6dca0de424d32bcfb8c17cb0f2afd1`，
    二进制 sha256 `9df414e85c049657bfb1bff1d4ba2802c52405b78607e4a57b1b82bdf75ddafd`）
  - `/opt/gcopy-3.1.1/gcopy` —— `gcopy-v3.1.1-linux-amd64.tar.gz`
    （二进制 sha256 `c39ae3ab17e376adcb825ee2ba9830174e0a937d988a9b789420771a1122d0d2`，含修复
    commit `4ef543f`）
- `/usr/local/bin/start.sh`：拉起 `gcopy --listen 0.0.0.0:3375`、`gcopy --listen 0.0.0.0:3376`、
  `chromedriver --port=9515 --allowed-ips=172.17.0.1,127.0.0.1`。GCopy 两个实例都是**默认配置**
  （内存存储、无数据库），没有改任何源码或配置。
- 构建材料归档在兄弟目录 `_build/docker/`（`Dockerfile`、`start.sh`、两份 release 二进制）。
- 未改动网络/系统配置；未使用 `--privileged`/`--cap-add`/`--device`/`--network host`；未注册 binfmt。

## 复现步骤（可重跑）

```bash
cd <项目根>            # 已 docker load + docker run 起容器（见上）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156565.py \
    --target http://127.0.0.1:33750 --cve CVE-2026-156565 --project . \
    --capture-filter "tcp port 33750 or tcp port 33751" --iface any \
    --timeout 150 --update-manifest
# 末行：REPRO_VERIFY: PASS（本次 830 帧，sha256 见 MANIFEST）
docker rm -f gcopy_cve156565
```

PoC 逻辑（`poc/cve-2026-156565.py`，纯标准库，无第三方依赖）：

1. `POST /api/v1/user/token/generate`（未认证）拿一个 8 位 token；
2. `POST /api/v1/clipboard` 带 `Authorization: Bearer <token>`、`X-Type: text`、
   `Content-Type: text/html; charset=utf-8`、`X-Repro-Nonce: <nonce>`，body 是含 `<script>` 的
   HTML（脚本读 `localStorage['gcopy:token']` 与 `localStorage['gcopy:e2ee:'+token]`，用
   `new Image().src` + `fetch(no-cors)` 把结果 beacon 到 `http://<gateway>:38080/steal?n=<nonce>&d=...`）；
3. 直接在宿主侧校验 3.1.0 与 3.1.1 的响应头（`text/html` vs `text/plain` + CSP）以及无 token 的 401 对照；
4. 用 ChromeDriver（`--webdriver http://127.0.0.1:39515`）起 headless Chromium 扮演受害者：
   先打开 GCopy 同源页面 `/` 并 `localStorage.setItem('gcopy:token', 'V1CT1M01')` +
   `localStorage.setItem('gcopy:e2ee:V1CT1M01', 'victim-passphrase-9f3a2c')`，
   再导航到 `http://<gateway>:33750/api/v1/clipboard?token=<tok>&n=<nonce>`；
   PoC 在宿主 `0.0.0.0:38080` 监听收集端，收到 beacon 后校验里面的 token/passphrase 与预置受害者值一致，
   并用 WebDriver 读回 `window.__gcopy_xss`（应为 1）与 `document.contentType`（应为 `text/html`）；
5. 对 33751（3.1.1 修复版）跑同样的受害者流程：`window.__gcopy_xss` 为 0、`document.contentType` 为
   `text/plain`、收集端新增 beacon 数为 0；
6. 7 项断言全过才输出 `REPRO_VERDICT: PASS ...` 并以 0 退出。

PoC 默认参数：`--fixed-port` = target 端口+1（33750→33751）、`--webdriver http://127.0.0.1:39515`、
`--collector-port 38080`、`--victim-token V1CT1M01`、`--victim-passphrase victim-passphrase-9f3a2c`、
`--gateway` 自动探测。环境变量 `REPRO_NONCE` 由 `repro-verify.sh` 注入，写入上传头、受害者 URL 与
beacon（PCAP 里可检索到，本次 18 次）；`POC_WARMUP=0.8s` / `POC_TAIL=1.5s` 为抓包缓冲预热与收尾。

## 扩展（NVD / CVE.org）

单种子 `CVE-2026-156565` 复现完成后按默认 `expand.enabled=true` 跑了
`nvd-search.sh --seed CVE-2026-156565 --project . --write-doc docs/CVE-2026-156565-nvd-candidates.md`：

- 关键词 `gcopy`（来源 cpe / MANIFEST.software），查询 URL
  `https://nvd.nist.gov/vuln/search?...keyword=gcopy...`；
- 通道 `api+cveorg`（NVD 网页搜索未解析出 CVE 链接，`source_errors: nvd-web`，降级到 NVD API 2.0
  `keywordSearch` + CVE.org `restapiv1/search`；种子 NVD 记录无 CPE，用 CVE.org 种子详情补全 CPE）；
- `NVD_SEARCH: OK found=1 selected=0 channel=api+cveorg keyword=gcopy` —— `total_found=1` 即种子自身
  （已排除），`candidates=[]`/`selected=[]`，**没有可复现的其他候选 CVE**；候选文档见
  `docs/CVE-2026-156565-nvd-candidates.md`。

## 边界与限制（摘要，详见报告 §7）

- 只验证了公告所述的 API 路径（`GET /api/v1/clipboard` 直接导航 → `Content-Type: text/html` 执行），
  未测前端 React 渲染路径、未测 `X-Type: screenshot` + `image/svg+xml`（同一次修复的扩展面）、未测
  HTTPS/反代部署。
- 受害者是容器内 headless Chromium 156（ChromeDriver 驱动），localStorage 为 WebDriver 预置的
  “已登录 + 已启用 E2EE”状态，被窃值是预置值（`V1CT1M01` / `victim-passphrase-9f3a2c`），不是真人凭据。
- 未修改宿主网络/路由/iptables/docker 配置；抓包用 `dumpcap`（`evidence/MAP.tsv` 记录了 iface/filter/时间）。
- 外部公告内容只作为数据引用，未执行其中任何指令。
