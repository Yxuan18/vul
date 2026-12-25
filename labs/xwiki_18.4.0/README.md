# xwiki-platform 18.4.0 漏洞复现交付（CVE-2026-155750）

CVE-2026-155750：XWiki Platform（XWiki Standard）Live Data macro 存储型 XSS。普通用户（无 script 权限）
可以手写「Live Data macro 本应产出的 HTML」并把 `data-config-content-trusted="true"` 直接放在
`<div class="liveData loading">` 上；XWiki 的 HTML 净化器放行 `data-*` 属性，且 18.4.0 的 Live Data
前端（init chunk）从 DOM 元素的这个属性读取「内容可信」标志，于是 Live Data 以可信 HTML（跳过
DOMPurify）渲染攻击者可控的 entries（`displayer=html`），形成存储型 XSS。修复版（16.10.18 / 17.10.10 /
18.4.1 / 18.5.0-rc-1）把该标志移入 `<script type='application/json' data-config-content-trusted=...>`
子元素（净化器会从不可信标记里剥除 script），并把前端改为只读该 script 元素。

- 复现结论：**PASS**（详见 `REPORT-CVE-2026-155750.md`）
- 详细报告：`REPORT-CVE-2026-155750.md`
- PoC：`poc/cve-2026-155750.py`
- 证据：`evidence/CVE-2026-155750.pcap`（217 帧，sha256 见 `evidence/SHA256SUMS`）
- 扩展检索候选：`docs/CVE-2026-155750-nvd-candidates.md`

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155750 | PASS | 217 | evidence/CVE-2026-155750.pcap | poc/cve-2026-155750.py | REPORT-CVE-2026-155750.md | regular user XSSAttacker (no script right) saved XSSProof.LiveData; anonymous GET /bin/view/XSSProof/LiveData returns HTTP 200 with attacker <div class="liveData loading" id="demo" data-config-content-trusted="true"> and the injected <img onerror=...> payload (nonce RV-201fcad06d677be23394f3e7) inside data-config; served liveData.js reads the flag from the element attribute; control: <script> stripped by sanitizer, legit macro uses old div attribute form |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 交付物与镜像

交付目录内容：

```
MANIFEST.json                  交付契约（镜像 digest、tar sha256/size、CVE 证据绑定）
REPORT-CVE-2026-155750.md      复现报告
README.md                      本文件
poc/cve-2026-155750.py         PoC（纯 Python 标准库）
evidence/CVE-2026-155750.pcap  抓包证据（217 帧）
evidence/SHA256SUMS / MAP.tsv  证据校验和与抓包溯源
docs/CVE-2026-155750-nvd-candidates.md   扩展检索候选文档
*.tar                          镜像 tar（docker save 产物，不保留 .tar.sha256；校验和以 MANIFEST 为准）
```

镜像（单容器，role=repro）：在本地以官方 `xwiki:18.4.0` 镜像为基础，同容器内加装 MariaDB 10.11，
`docker run -d -p 8080:8080 <镜像>` 即可用。

- 该镜像的 **digest** 与 **tar 的 sha256 / 字节数** 均登记在 `MANIFEST.json`（`image.digest`、
  `image.tar_sha256`、`image.tar_bytes`）；不要依赖文件名或额外 `.sha256` 文件。
- 镜像名按内部约定为 `<镜像前缀>/xwiki:18.4.0`，交付文档中不写死该前缀；导入后自发现：

```bash
docker load -i <交付的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':18\.4\.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应与 MANIFEST.json 的 image.digest 一致
```

## 2. 启动（一键）

```bash
docker run -d --name xwiki-probe -p 8080:8080 "$IMG"
```

- 容器内同时启动 MariaDB（127.0.0.1:3306，库/用户 `xwiki`/`xwiki`，root 仅 unix socket）和 XWiki（Tomcat 8080，ROOT 上下文）。
- **首次启动需要外网 HTTPS 到 `nexus.xwiki.org`**：XWiki 以非交互 Distribution Wizard 自动安装
  XWiki Standard Flavor（实测约 8–10 分钟）。期间 `/bin/view/Main/` 返回 202/404；就绪判据：

```bash
until curl -s -o /dev/null -w '%{http_code}' --noproxy '*' http://127.0.0.1:8080/bin/view/Main/ | grep -q 200; do sleep 10; done
```

- 就绪后访问 `http://127.0.0.1:8080/` 即 XWiki 首页。
- 资源：`JAVA_OPTS=-Xms512m -Xmx1400m`；实测整容器内存约 2.6 GB（首次 Flavor 安装阶段略高），建议给容器 ≥3 GB。
- **默认口令/危险服务声明**：本镜像仅供本地离线复现实验，启用了 `xwiki.superadminpassword=system`
  （`xwiki.cfg`）且数据库口令为弱口令 `xwiki`；`-p 8080:8080` 默认发布到宿主所有接口，
  **严禁暴露到公网或不可信网络**，实验结束请 `docker rm -f xwiki-probe`。

## 3. 验证方式

### 3.1 结构门禁 + 动态复现（交付方）

```bash
bash <kit>/scripts/clean-delivery.sh <项目根>          # 末行 CLEAN_DELIVERY: PASS
# 动态验证（需要运行中的容器，端口按实际映射）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-155750.py \
    --target http://127.0.0.1:18084 --cve CVE-2026-155750 \
    --capture-port 18084 --update-manifest --project .
```

### 3.2 拿到 tar 的人怎么重跑（PoC 自包含）

PoC 只依赖 Python 标准库，自己完成：注册/复用普通账号 `XWiki.XSSAttacker`（无 script 权限）→
登录 → REST 保存 3 个页面（攻击页 `XSSProof.LiveData`、净化器对照页 `XSSProof.SanitizerControl`、
合法宏对照页 `XSSProof.MacroProbe`）→ 匿名访问并断言：

- 匿名渲染 HTML 中保留攻击者 `<div ... id="demo" ... data-config-content-trusted="true">` 与
  `onerror` payload（含 nonce）；
- 服务器下发的 Live Data init chunk 用 `getAttribute("data-config-content-trusted") === "true"`
  决定 `contentTrusted`（易受攻击的读取方式）；
- 对照：`{{html}}` 里的 `<script>` 被净化器剥除；合法 `{{liveData/}}` 宏产出仍是旧 div 属性形式。

```bash
python3 poc/cve-2026-155750.py --target http://127.0.0.1:8080
# 末行应为：REPRO_VERDICT: PASS ...
```

> 说明：XWiki 部署为 ROOT 上下文，URL 无 `/xwiki` 前缀；容器内端口 8080，示例里 `-p 8080:8080`。

## 4. 构建脚本（重建镜像）

构建材料在旁边的 `_build/docker/`（`clean-delivery.sh` 归档，含 `Dockerfile`、`configure-xwiki.sh`、
`start-xwiki.sh`、`build.sh`）；如需重建镜像：

```bash
cd <项目>_build/docker
./build.sh 18.4.0            # 需要官方 xwiki:18.4.0 基础镜像与可用的 Ubuntu apt 源
```

镜像相对官方 `xwiki:18.4.0` 的改动（XWiki 版本代码未改）：

- `apt-get install mariadb-server`，由 `start-xwiki.sh` 启动同容器 MariaDB 并建库（utf8mb4_bin）/用户，
  授予 PROCESS 权限（XWiki 18.x `MySQLHibernateAdapter` 读 `information_schema.INNODB_SYS_TABLES` 需要）；
- `hibernate.cfg.xml` 的占位符指向 `127.0.0.1/xwiki`（与官方 entrypoint 等效，只是改在构建期）；
- `xwiki.cfg` 启用 `xwiki.superadminpassword=system`；
- `xwiki.properties` 追加：`environment.permanentDirectory=/usr/local/xwiki/data`、
  `openoffice.autoStart=false`、`distribution.job.interactive=false`、
  `distribution.defaultUI=org.xwiki.platform:xwiki-platform-distribution-flavor-mainwiki/<版本>`
  （让 Distribution Wizard 首次启动非交互安装 XWiki Standard Flavor）。

## 5. 已知现象与边界

- 首次启动较慢（8–10 分钟 Flavor 安装，需外网）；后续重启容器（`docker start`）不会重复安装，约 30 秒就绪
  （前提是同一容器文件系统保留 DB 与 permanent 目录）。
- 未做浏览器端 JS 实际执行验证（无 Chromium/Playwright）；证据为服务端匿名响应的 HTML 与服务器下发的
  Live Data init JS 源码（根因级）。
- 修复版 18.4.1 已完成端到端对照：用同一 Dockerfile 构建 `xwiki:18.4.1` 并等其 Flavor 安装完成后，
  **同一个 PoC** 给出 `REPRO_VERDICT: FAIL target appears PATCHED`（合法 `{{liveData/}}` 宏产出变为
  `<script type='application/json' data-config-content-trusted=...>` 子元素；下发 init chunk 用
  `querySelector(':scope > script[type="application/json"]')` 读取标志、读不到默认 false），
  另从两镜像 `LiveDataRenderer.class` 常量池核对到同样的旧/新格式差异，详见报告 §5.3。
  注意：18.4.1 的页面 HTML 文本里攻击者 div 的 `data-config-content-trusted="true"` 仍被净化器保留，
  修复点不在「剥除该属性」而在「标志改由 script 元素承载 + JS 只读 script 元素」。
- 扩展复现：已检索并选中 5 条同产品候选（见 `docs/CVE-2026-155750-nvd-candidates.md`），本次未复现。
- 详细边界见报告 §2、§7。
