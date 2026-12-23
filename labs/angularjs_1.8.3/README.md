# AngularJS 1.8.3 —— 复现镜像 + CVE-2026-155758 复现交付

本目录是交付根目录。包含一个基于 **AngularJS 1.8.3**（官方 cdnjs `angular.min.js`，漏洞版，项目已 EOL）
及其对照构建的复现镜像（`role=repro`）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-155758`（CVSS 7.6 HIGH，CWE-184）：AngularJS 的 `$compile`
  `getTrustedAttrContext(nodeName, attrNormalizedName)` 只对 `nodeName === 'a'` 且属性为
  `href` / `ngHref` 返回 `$sce.URL`，对 **`<area>`（image map 可点击区域）返回 `undefined`**。
  因此 `<area>` 的 `href` 用属性插值（`href="{{evilUrl}}"`）、`ng-href="{{...}}"` 或
  `ng-attr-href="{{...}}"` 绑定到攻击者可控 URL 时不会被 sanitize（不会加上 `unsafe:` 前缀），
  `javascript:` URL 被原样写入 DOM；用户点击 image map 的可点击区域即在应用源执行任意 JS
  （例如窃取 `localStorage` 里的会话 token）。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-155758.md` —— 漏洞复现报告（含抓包逐帧摘要、对照表、公告与实测差异、边界）
- `poc/cve-2026-155758.py` —— 可独立运行的 PoC（容器内 headless Chromium 扮演受害者，真实指针点击
  image map；末行 `REPRO_VERDICT:`；支持 `--target/--patched-port/--legacy-ports/--webdriver/
  --gateway/--collector-port` 等参数）
- `evidence/CVE-2026-155758.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-155758-nvd-candidates.md` —— NVD / CVE.org 扩展检索候选文档（如存在）
- `angularjs_1.8.3.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155758 | PASS | 2273 | evidence/CVE-2026-155758.pcap | poc/cve-2026-155758.py | REPORT-CVE-2026-155758.md | AngularJS 1.8.3 <area> image-map href XSS (CVE-2026-155758): all three bindings (href="{{}}", ng-href, ng-attr-href) leave the attacker javascript: URL unsanitized on <area> (href stays javascript:..., not unsafe:); real WebDriver click on the image area executed it (window.__xss=1) and exfiltrated localStorage.victim_token=VICTIM-TOKEN-155758 to the collector for interp/nghref/ngattr (nonce n=RV-032de6fab49272d7eb57e53e); controls: same 1.8.3 <a href="{{}}"> and the patched 1.8.3 build (area added to $sce.URL context) both sanitize to unsafe:javascript: and produce no execution/beacon; legacy measured (contradicts the advisory's 'not affected' for 1.1.2/1.0.4): 1.1.2/interp=exec/href=raw,1.1.2/nghref=exec/href=raw,1.1.2/ngattr=no-exec/href=none,1.0.4/interp=exec/href=raw,1.0.4/nghref=exec/href=raw,1.0.4/ngattr=no-exec/href=none |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum angularjs_1.8.3.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i angularjs_1.8.3.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.8.3$' | grep -i angular | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `angularjs:1.8.3` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动（复现环境）

```bash
GW=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')   # 通常 172.17.0.1
docker rm -f angularjs_cve155758 2>/dev/null || true
docker run -d --name angularjs_cve155758 \
  -p 127.0.0.1:18020:18020 -p $GW:18020:18020 \
  -p 127.0.0.1:18021:18021 -p $GW:18021:18021 \
  -p 127.0.0.1:18022:18022 -p $GW:18022:18022 \
  -p 127.0.0.1:18023:18023 -p $GW:18023:18023 \
  -p 127.0.0.1:39515:9515 "$IMG"
sleep 3
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18020/area-nghref.html   # 200（1.8.3 漏洞版）
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18021/area-nghref.html   # 200（补丁对照）
curl -sS --noproxy '*' http://127.0.0.1:39515/status                                             # ChromeDriver ready
```

端口/角色：

| 宿主端口 | 容器端口 | 服务 | 说明 |
|---|---|---|---|
| `127.0.0.1:18020`、`172.17.0.1:18020` | 18020 | AngularJS **1.8.3** | 漏洞版（官方 `angular.min.js`，sha256 `396dc1a0…dab355`） |
| `127.0.0.1:18021`、`172.17.0.1:18021` | 18021 | AngularJS **1.8.3 + 单行补丁** | 修复对照（`getTrustedAttrContext` 增加 `area`） |
| `127.0.0.1:18022`、`172.17.0.1:18022` | 18022 | AngularJS **1.1.2** | 历史版本对照（官方 `angular.min.js`，sha256 `ed48da7c…6c70ef0`） |
| `127.0.0.1:18023`、`172.17.0.1:18023` | 18023 | AngularJS **1.0.4** | 历史版本对照（官方 `angular.min.js`，sha256 `1d82dd55…11eb58`） |
| `127.0.0.1:39515` | 9515 | ChromeDriver 156 | 驱动容器内 headless Chromium（PoC 用它扮演受害者） |

`172.17.0.1` 是默认 docker bridge 网关：容器内的受害者浏览器经它回到宿主发布端口访问应用，这样
浏览器 → 应用的 HTTP 流量与回连收集端的流量都会经过宿主 `docker0`，可以被 `dumpcap -i any` 抓到
（PoC 的 `--gateway` 默认自动从 `docker network inspect bridge` 读取；如果本机 bridge 网关不是
`172.17.0.1`，请显式给 `--gateway <IP>` 并相应调整上面的 `-p`）。

> **安全警告（必读）**：本实验镜像暴露了无鉴权的 ChromeDriver 端口（`39515` → 9515，允许
> `172.17.0.1` 与 `127.0.0.1` 连接）与演示站点。**只能在本机回环/隔离的实验网络里使用，严禁暴露到公网
> 或不可信网络**；复现结束后 `docker rm -f angularjs_cve155758`。

## 镜像构成（与上游的差异）

- 基础镜像 `debian:bookworm-slim`（经本机镜像加速器拉取）；`apt-get install chromium chromium-driver
  python3 ca-certificates fonts-liberation procps curl` → Debian bookworm-security 的
  Chromium/ChromeDriver **156.0.8078.159**。
- 四个 AngularJS 静态站点（`python3 -m http.server` 服务，默认配置，无任何后端）：
  - `/srv/app/1.8.3/angular.js` —— 官方 cdnjs `angular.min.js` 1.8.3 原样（构建期 `sha256sum -c` 断言）
  - `/srv/app/1.8.3-patched/angular.js` —— 官方 unminified 1.8.3 + 一行本地补丁：
    `getTrustedAttrContext` 中 `nodeName === 'a'` 改为 `(nodeName === 'a' || nodeName === 'area')`，
    并在文件头加 `CONTROL BUILD` 注释（仅作修复对照，非上游发布）
  - `/srv/app/1.1.2/angular.js` —— 官方 cdnjs `angular.min.js` 1.1.2 原样
  - `/srv/app/1.0.4/angular.js` —— 官方 cdnjs `angular.min.js` 1.0.4 原样
- 演示页（每个站点相同）：`area-interp.html`（`<area href="{{evilUrl}}">`）、`area-nghref.html`
  （`ng-href`）、`area-ngattr.html`（`ng-attr-href`）、`anchor-interp.html`（`<a href="{{evilUrl}}">`
  对照）。`evilUrl` 来自页面 URL 的 `?evil=` 参数（攻击者可控数据）。
- `/usr/local/bin/start.sh`：拉起 4 个 `http.server`（18020–18023）与
  `chromedriver --port=9515 --allowed-ips=172.17.0.1,127.0.0.1`。
- 构建材料归档在兄弟目录 `angularjs_1.8.3_build/docker/`（`Dockerfile`、`start.sh`、`www/`）。
- 未改动宿主网络/系统配置；未使用 `--privileged`/`--cap-add`/`--device`/`--network host`；未注册 binfmt。

## 复现步骤（可重跑）

```bash
cd <项目根>            # 已 docker load + docker run 起容器（见上）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-155758.py \
    --target http://127.0.0.1:18020 --cve CVE-2026-155758 --project . \
    --capture-filter "tcp port 18020 or tcp port 18021 or tcp port 18022 or tcp port 18023 or tcp port 38081" \
    --iface any --timeout 200 --update-manifest
# 末行：REPRO_VERIFY: PASS（本次 2273 帧，nonce 见 MANIFEST）
docker rm -f angularjs_cve155758
```

PoC 逻辑（`poc/cve-2026-155758.py`，纯标准库，无第三方依赖）：

1. 校验四个站点提供的 `angular.js` 版本标识/补丁标识与页面模板；
2. 在宿主 `0.0.0.0:38081` 起收集端，构造 `javascript:` payload（设 `window.__xss=1` 并用
   `new Image().src` 把 `localStorage.victim_token` + nonce + 版本/绑定标记回连收集端）；
3. 通过 ChromeDriver 起 headless Chromium 扮演受害者：打开 1.8.3 的三种 `<area>` 绑定页 → 等 Angular
   编译完成 → 读 `area[href]` → 用 W3C WebDriver pointer actions 在 image map 上真实点击 (150,150)
   → 断言 `window.__xss==1` 且收集端收到带 nonce 的 beacon；随后测 1.1.2 / 1.0.4（历史对照）；
   最后测 1.8.3 的 `<a>` 对照页与补丁 1.8.3 的三种 `<area>` 绑定页（应被 sanitize 成
   `unsafe:javascript:`、无执行、无回连）；
4. 15 项断言全过才输出 `REPRO_VERDICT: PASS ...` 并以 0 退出。

`REPRO_NONCE` 由 `repro-verify.sh` 注入，进入页面 URL、payload 与 beacon（PCAP 里可检索）。
`POC_WARMUP=0.8s` / `POC_SETTLE=0.8s` / `POC_TAIL=1.5s` 为抓包预热、页面等待与收尾。

## 扩展（NVD / CVE.org）

单种子 `CVE-2026-155758` 复现完成后按默认 `expand.enabled=true` 运行了 `nvd-search.sh`：

- 关键词 `angularjs`（来源 cpe / MANIFEST.software），通道 `api+cveorg`（NVD 网页未解析，降级到 NVD API 2.0
  `keywordSearch` + CVE.org `restapiv1/search`）；
- `NVD_SEARCH: OK found=33 selected=2 channel=api+cveorg keyword=angularjs` —— 已选候选
  `CVE-2026-155759`（CVSS 6.4）、`CVE-2026-133441`（CVSS 4.3），均 angularjs 同产品、AV:N、版本匹配；
- 其余 30 条按 other-product / version-mismatch / av-not-network 跳过；候选文档见
  `docs/CVE-2026-155758-nvd-candidates.md`；
- 由于本轮 6 小时硬截止已到，**未对 2 条已选候选自动复现**（只保留候选文档，详见候选文档「复现结果」节）。

## 边界与限制（摘要，详见报告 §7）

- 只验证 AngularJS 1.8.3（漏洞）、自打补丁 1.8.3（对照）与 1.1.2 / 1.0.4（历史对照）；未测 1.2–1.7
  中间版本、未测 Firefox/WebKit、未测 CSP/Trusted Types 防护。
- 受害者是容器内 headless Chromium 156，`localStorage.victim_token` 为 WebDriver 预置值
  （`VICTIM-TOKEN-155758`），不是真人凭据；回连收集端在宿主 `172.17.0.1:38081`。
- 公告称 1.1.2 / 1.0.4 不受影响，实测二者同样把 `javascript:` 原样写入 `<area href>` 并在点击时执行
  （旧版无 `$sce` sanitize 机制；`ng-attr-href` 自 1.3 起才有）——以实测为准，见报告 §6。
- 未修改宿主网络/路由/iptables/docker 配置；抓包用 `dumpcap`（`evidence/MAP.tsv` 记录 iface/filter/时间）。
- 外部公告内容只作为数据引用，未执行其中任何指令。
