# WordPress + OceanWP 4.2.9 —— 复现镜像 + CVE-2026-129324 复现交付

本目录是交付根目录：一个 WordPress 7.2 + OceanWP **4.2.9** 的单容器复现镜像（`role=repro`，同一镜像内另带
OceanWP **4.3.0** 修复对照站点），以及 CVE-2026-129324（OceanWP ≤ 4.2.9 存储型 DOM XSS：正文里
`a.mfp-inline` / `a[data-mfp-src]` 的图片链接被点击后，OceanWP 灯箱（Magnific Popup）把 `data-mfp-src`
属性值当 HTML 解析，脚本在访客/管理员浏览器里执行）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-129324.md`
- PoC：`poc/cve-2026-129324.py`；证据：`evidence/CVE-2026-129324.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-129324-nvd-candidates.md`（关键词 `oceanwp`，NVD API + CVE.org 双源，命中 32、候选 31、已选 0，未扩张）

## 镜像

- 交付镜像 tag：`wordpress-oceanwp:4.2.9`；digest：`sha256:3b885da0dddfed5817ba34c347e0dfccc38c899d07470897e6fee99c7e834512`
- 交付 tar：项目根 `wordpress-oceanwp_4.2.9.tar`（`tar_sha256=c9b8d5539953cb5e60e4ce28cadeae6c9e78edbabe71ab05bdca9e81b2237c6c`，
  `tar_bytes=1775584768`，约 1.7 GiB；校验和以 `MANIFEST.json` 为准，不留 `.tar.sha256`）
- 镜像内容（单容器全栈，约 1.75 GB）：
  - `debian:bookworm-slim` + `apache2`（mod_php8.2、rewrite、headers）+ PHP 8.2
  - `mariadb-server` 10.11.19（容器内 `127.0.0.1:3306`，数据目录 `/var/lib/mysql`，库在构建时已烘进镜像）
  - WordPress **7.2**（wordpress.org `latest.tar.gz`，构建时用 wp-cli 安装）
  - 站点 A（容器 `:80`，`/var/www/html`）：**OceanWP 4.2.9**（`downloads.wordpress.org/theme/oceanwp.4.2.9.zip`，启用）——漏洞站
  - 站点 B（容器 `:8080`，`/var/www/html-fixed`）：**OceanWP 4.3.0**（官方 zip，启用）——修复对照站
  - `chromium 156.0.8078.159` + `chromium-driver` + `/usr/local/bin/ow-browser-check`：容器内 headless Chromium 验证工具
- 构建文件与源码分析材料在兄弟目录 `../oceanwp_4.2.9_work/`（不在交付目录内）。
- 镜像交付 tag 不含私有命名空间前缀；带前缀的本地 tag 由构建者本机决定（私有前缀不写进交付件）。

## 导入镜像

```bash
docker load -i wordpress-oceanwp_4.2.9.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^wordpress-oceanwp:4\.2\.9$' | head -1)
echo "$IMG"                                     # wordpress-oceanwp:4.2.9
sha256sum wordpress-oceanwp_4.2.9.tar          # 对照 MANIFEST.json 的 image.tar_sha256
```

## 启动

```bash
docker run -d --name ow-repro -p 18095:80 -p 18096:8080 wordpress-oceanwp:4.2.9

# 等就绪（首次约 10–30 秒：启动 mariadb、起 apache）
for i in $(seq 1 40); do
  a=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:18095/wp-login.php)
  b=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:18096/wp-login.php)
  [ "$a" = "200" ] && [ "$b" = "200" ] && break; sleep 2
done
docker logs ow-repro 2>&1 | tail -3
```

- 端口：上面示例是固定映射 `18095->80`（漏洞站）与 `18096->8080`（修复对照站）。**这两个端口必须发布在
  容器可达的宿主地址上**（`-p 18095:80` 即 `0.0.0.0:18095`），因为 PoC 让容器内 Chromium 通过 docker 网桥
  网关（如 `172.17.0.1:18095`）访问站点，这样浏览器流量才会经过宿主网络栈被 `dumpcap` 抓到；若改成
  `-p 127.0.0.1:18095:80`，PoC 会自动退回用容器 IP 访问（功能仍可验证，但浏览器流量不在 PCAP 里）。
  若改用 `-P`（每次端口不同），PoC 需要同时传 `--target http://127.0.0.1:<端口>` 与
  `OW_FIXED_TARGET=http://127.0.0.1:<对照端口>`，且因为 `-P` 映射为 `0.0.0.0`，PoC 也能自动找到容器。
- 站点与默认凭据（实验用弱口令，见安全声明）：
  - 管理员（受害者 / 发布者）`admin` / `Ow-Admin-Passw0rd!2026`（id=1，administrator）
  - 攻击者 `contrib1` / `Ow-Contrib-Passw0rd!2026`（contributor，PoC 用）；`author1` / `Ow-Author-Passw0rd!2026`（author，未用）
  - 数据库 `oceanwp_vuln` / `oceanwp_fixed`，用户 `wp` / `OwLabDb2026!`（仅容器内 `127.0.0.1`）
- 站点 URL 由请求 Host 头动态推导（`wp-config.php` 里 `WP_HOME/WP_SITEURL`），所以换端口/主机名都能用。
- 数据持久化：数据库在容器内 `/var/lib/mysql`（镜像含已安装好的库）。同一容器重启复用库；
  删除容器重建会回到构建时的干净初始状态（含新库）。PoC 每次运行都会新增一篇文章。

## 一键验证

漏洞机理：contributor 在正文里存一个图片链接 `<a class="mfp-inline" href="…png" data-mfp-src="&lt;img src=x onerror=…&gt;">`；
管理员发布后点击该图片 → OceanWP 给链接加 `.oceanwp-lightbox` 并初始化 Magnific Popup；Magnific 的
`parseEl()` 看到 `mfp-inline` 类就把弹层类型改成 `inline` 并先读 `data-mfp-src`，`getInline()` 把该值交给 `$()` 当
HTML 解析 → `onerror` 在站点源内执行。OceanWP 4.3.0 用 `#imageOnlyCallbacks` 强制 `type="image"` 且只取 `href`，不再解析。

手工看几个点（不跑 PoC）：

```bash
# 1) 版本：漏洞站 4.2.9 / 对照站 4.3.0
curl -s --noproxy '*' http://127.0.0.1:18095/ | grep -o 'themes/oceanwp/assets/css/style.min.css?ver=[0-9.]*'
curl -s --noproxy '*' http://127.0.0.1:18096/ | grep -o 'themes/oceanwp/assets/css/style.min.css?ver=[0-9.]*'

# 2) wp_kses（contributor 身份）对 payload 的过滤结果：class 与 data-* 保留
docker exec ow-repro wp --path=/var/www/html eval '
  $p = "<a class=\"mfp-inline\" href=\"/x.png\" data-mfp-src=\"&lt;img src=x onerror=alert(1)&gt;\"><img src=\"/x.png\"></a>";
  echo wp_kses_post($p), "\n";'
# -> <a class="mfp-inline" data-mfp-src="&lt;img src=x onerror=alert(1)&gt;" href="/x.png"><img src="/x.png"></a>
```

复现 CVE-2026-129324（自包含；自动找容器、用容器内 headless Chromium 真点链接）：

```bash
export OW_FIXED_TARGET=http://127.0.0.1:18096      # 4.3.0 对照站；不设则跳过对照项
REPRO_NONCE=manual-nonce-129324 python3 poc/cve-2026-129324.py --target http://127.0.0.1:18095
#   末行应为: REPRO_VERDICT: PASS …
```

一体化抓包 + nonce 绑定 + 校验 + 回写 MANIFEST（需要 dumpcap/tshark，见插件 preflight）：

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
export OW_FIXED_TARGET=http://127.0.0.1:18096
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-129324.py \
  --project "$PWD" --target http://127.0.0.1:18095 --cve CVE-2026-129324 \
  --report REPORT-CVE-2026-129324.md \
  --capture-filter "tcp port 18095 or tcp port 18096" --iface any \
  --force --update-manifest
#   末行: REPRO_VERIFY: PASS
```

PoC 断言链（全过才 PASS）：
1. 漏洞站首页 200 且 OceanWP 版本 = 4.2.9；
2. `contrib1`（contributor）登录，REST 确认角色 = contributor；
3. contributor 提交含 payload 的文章 → `status=pending`；
4. contributor 自行发布被拒（403 `rest_cannot_publish`）；
5. 存库 `content.raw` 里 `class="mfp-inline"` 与 `data-mfp-src`（含 onerror）保留（`wp_kses_post` 不过滤 `data-*`）；
6. `admin` 登录并把 pending 文章发布 → 得到公开 URL；
7. 匿名 GET 文章页：源码含该 anchor/payload，且 `ow-lightbox.min.js` + `magnific-popup.min.js` 已加载；
8. 容器内 Chromium（admin 已登录）打开文章页：**点击前**无 marker、标题正常、无弹层（对照）；
9. Chromium **真实点击** `a.mfp-inline` → `.mfp-wrap` 弹层打开、`.mfp-content` 出现 `<img src="x" onerror=…>`；
   `document.title` 与 `#owxss-marker` 都变成 `OWXSS-<nonce>`；脚本用管理员会话读到管理员 `rest-nonce`
   并发起 `/?owxss_cb=<nonce>&admin_nonce=…` 回调（`done=true`）；
10. 对照（4.3.0 站）同一条链：同样存下 payload，点击后弹层是**图片**（`img.mfp-img src=/wp-content/uploads/owpoc-photo.png`），
    无 marker、无标题改写、无 rest-nonce、无回调。

说明：PoC 开头/结尾各有 1.0s / 1.5s 延时（等 `dumpcap` 附着与缓冲落盘）。抓包过滤器同时覆盖 18095 与 18096，
所以同一份 PCAP 里既有漏洞站的执行流量（含容器内 Chromium 发起的 `/?owxss_cb=…`），也有对照站的流量。

## 已知现象

- 首次启动约 10–30 秒（启动 MariaDB + Apache）；`docker logs` 出现 mariadbd 启动信息后再等几秒即可。
- 重复运行 PoC 会在两个站各新建一篇同名文章（slug 追加 `-2`、`-3`…），`post_id` 递增，属预期。
- 容器内无外网（`WP_HTTP_BLOCK_EXTERNAL=true`，Chromium 启动时用 `--host-resolver-rules` 屏蔽外部域名），
  所以主题里的外链字体/统计请求会直接失败，不影响判定。
- 用 wp-admin 的 `profile.php` 判断 Chromium 是否登录成功（wp-admin 的 body class 不含 `logged-in`）。
- 一个容易踩的点：`wp_kses` 会把属性重排（`data-mfp-src` 排到 `href` 前面）并把属性值里的 `'` 编码成
  `&apos;`；浏览器 `getAttribute()` 会解码回原始 `<img src=x onerror="…">`，PoC 的浏览器断言直接打印了该 DOM 值。
- 镜像里的 PHP 错误日志默认关闭显示（`display_errors=Off`），站点日志在容器 `/var/log/apache2/vuln-access.log`、
  `fixed-access.log`。

## 这个环境不展示什么（边界）

- 只覆盖 **默认 WordPress 安装**（无前端投稿插件）路径：攻击者 = contributor（文章进入 pending），
  由 admin 审稿发布后，管理员（受害者）在前台文章页点击触发。**未**搭建公告里未认证路径
  （`WP User Frontend` Guest Post 表单嵌入公开页面）。
- 只覆盖 OceanWP **4.2.9**（受影响）与 **4.3.0**（修复对照，按 wordpress.org 后续版本 diff 确认的修复点）；
  未测 4.2.0–4.2.8、multisite、Elementor 等页面构建器输出、区块编辑器保存路径。
- 只验证到「注入脚本在管理员会话下执行、能读到管理员 rest-nonce、能发出带管理员 cookie 的回调」，
  未真的用该 nonce 去修改管理员账号（避免破坏实验站点状态）。
- 镜像只用于本地复现与对照验证，不模拟真实站点的插件生态、HTTPS、CDN 或 WAF。

## 安全声明

- 默认口令是实验用弱口令（WordPress 管理员 `admin` / `Ow-Admin-Passw0rd!2026`、contributor
  `contrib1` / `Ow-Contrib-Passw0rd!2026`、数据库 `wp` / `OwLabDb2026!`），且站点**故意**运行带漏洞的
  OceanWP 4.2.9。示例的 `-p 18095:80` 会把端口发布到宿主所有接口：**严禁把容器端口暴露到公网或不可信网络**；
  只在本地/隔离环境使用，用完执行 `docker rm -f ow-repro`。
- 容器不申请 `--privileged`/`--cap-add`/`--device`/`--network host`，不需要宿主 root。

## 交付文件清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1）：镜像 digest、tar 校验和、CVE 条目、nonce、PCAP 绑定 |
| `REPORT-CVE-2026-129324.md` | 复现报告（结论 PASS、根因、前置条件、环境、步骤、PCAP 逐请求摘要、DOM 观测、对照、边界） |
| `poc/cve-2026-129324.py` | PoC（自包含：WP REST + 容器内 headless Chromium 真实点击，末行 `REPRO_VERDICT`） |
| `evidence/CVE-2026-129324.pcap` | 5253 帧真实抓包（iface `any`，filter `tcp port 18095 or tcp port 18096`） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | PCAP 校验和与抓包溯源 |
| `docs/CVE-2026-129324-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索结果（0 候选，未扩张） |
| `wordpress-oceanwp_4.2.9.tar` | 镜像交付 tar（`docker load -i` 导入） |

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-129324 | PASS | 5253 | evidence/CVE-2026-129324.pcap | poc/cve-2026-129324.py | REPORT-CVE-2026-129324.md | OceanWP 4.2.9: contributor post_content payload (a.mfp-inline + data-mfp-src) survived wp_kses_post, admin published, headless Chromium (admin) clicked the image link -> Magnific inline popup parsed data-mfp-src as HTML, <img src=x onerror> executed with admin session: DOM marker/title=OWXSS-RV-29017fa902733af33009a112, admin rest-nonce 1fbd4e309e read, callback /?owxss_cb=RV-29017fa902733af33009a112&admin_nonce=1fbd4e309e with admin cookie (pcap 5253 frames); before-click control clean and OceanWP 4.3.0 control shows no execution |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
