# WonderCMS 3.7.1 漏洞复现环境（CVE-2026-160826 种子 + CVE-2026-160192 扩展）

本目录是 WonderCMS 3.7.1 的 Docker 复现环境与证据交付包：一个可离线导入的镜像（debian:bookworm-slim +
Apache 2.4 + PHP 8.2，单容器）、种子 CVE 与扩展候选 CVE 的 PoC / PCAP / 报告，以及 `MANIFEST.json` 索引契约。
所有结论以 `MANIFEST.json` 与 `repro-verify.sh` 的动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | WonderCMS 3.7.1（上游官方 release `wondercms-371.zip`，sha256 `5d3a4d42a335c329479df1aced16532cd56c870493d482e4d21997ab33308d29`；`index.php` sha256 `865bb0ab30042352dbde23a6c1beeb62b64082add24ea38360464728e0f96aac`） |
| 镜像标签 | `wondercms:3.7.1`（无厂商前缀，沿用本轮既有项目惯例；配置的 `image_prefix` 仅用于命名约定，交付文本不出现该字面量） |
| 镜像 digest | `sha256:12e1eb4f94e2589900901e0a3fb2bd97471921a977367348a68a3ab07201dc89` |
| 镜像体积 | 216,899,917 字节 |
| 瘦身审计 | `profile=repro-rebuild`，before 524,254,999 → after 216,899,917 字节（-58.6%）：`slim-base`（debian:bookworm-slim + 发行版 apache2/php8.2 取代 500MB 的 `php:8.2-apache` 基础镜像与 PHPIZE_DEPS 工具链）、多阶段构建（dbgen 阶段只为生成 `data/database.js`）、`--no-install-recommends` + 同层清理 apt lists/doc/man/locale/info、删除 Apache 默认 index.html |
| 外部 tar | 不在交付目录内，位于外部 tar 目录（本机 `/home/wsl/chat/docker_tar`；默认 sibling `<项目>_artifacts` 未使用）；sha256/字节数见 `MANIFEST.json` 的 `image.tar_sha256`（`ad149f4994d83d3a8b5c3a9ddc209d9a9937f4d9b84186ca3b61fdf3ac86ce03`）/`tar_bytes`（`222699008`） |

导入与校验（自发现外部目录里与 MANIFEST 哈希匹配的 tar，不依赖文件名）：

```bash
cd /home/wsl/chat/docker_tar
sha256sum *.tar      # 与 MANIFEST.json image.tar_sha256 比对：ad149f4994d83d3a8b5c3a9ddc209d9a9937f4d9b84186ca3b61fdf3ac86ce03
stat -c%s *.tar      # 与 image.tar_bytes 比对：222699008
docker load -i <上面哈希与字节数都匹配的那个 tar>
docker image inspect wondercms:3.7.1 --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:12e1eb4f94e2589900901e0a3fb2bd97471921a977367348a68a3ab07201dc89，Size = 216899917
```

## 2. 启动与端口

```bash
docker run -itd --name wondercms-w009 \
  -p 127.0.0.1::80 wondercms:3.7.1
docker port wondercms-w009 80/tcp       # 取映射的宿主端口 P（-p 127.0.0.1::80 随机分配；-P 则发布到所有接口）
curl -s --noproxy '*' "http://127.0.0.1:P/" | grep -o 'WonderCMS Lab[^<]*' | head -1
# 期望 200，HTML 含 <title>WonderCMS Lab - Home</title>
```

- 单容器：Apache 2.4（80，`mod_rewrite` + `AllowOverride All`）+ PHP 8.2（`mbstring`/`zip`/`curl`，WonderCMS 最低要求）。
- **`-P` 每次随机分配端口**，必须 `docker port <容器名>` 现查；访问宿主端口必须 `--noproxy '*'`（PoC 内部已禁用代理）。
- 应用目录 `/var/www/html`，数据目录 `/var/www/html/data`（`www-data` 可写）；容器入口 `apache2ctl -DFOREGROUND`。

## 3. 默认凭据与实验状态

- 登录入口：`http://127.0.0.1:P/loginURL`（等价 `http://127.0.0.1:P/index.php?page=loginURL`）
- 管理员口令（实验室弱口令，**仅限本地靶场**）：`wonder123`
- 站点名：`WonderCMS Lab`；主题 `sky`；首页内容为 `createDb()` 生成的默认内容。
- 镜像构建期用 WonderCMS 自己的 `Wcms` 类生成了 `data/database.js`（与首次安装结构一致），并把管理员口令哈希设为上面的弱口令——用于种子 CVE-2026-160826 的「弱口令可爆破」前提。
- **扩展 CVE-2026-160192（首次安装口令泄露）需要首次安装状态**：在同一镜像的新容器里删掉预置 `data/database.js`（和可能生成的 `cache.json`）后，第一次 `GET /` 会触发 `createDb()`，把新生成的随机口令写进公开首页；复现步骤见 `REPORT-CVE-2026-160192.md` §4：
  ```bash
  docker exec <容器名> rm -f /var/www/html/data/database.js /var/www/html/data/cache.json
  ```

## 4. 漏洞与结论

| CVE | 类型 | 一句话 | 报告 |
|---|---|---|---|
| CVE-2026-160826（种子） | CWE-307 无登录频率限制/锁定 | 未认证连续 30 次错误口令 POST /loginURL 均正常评估（0 次 429/Retry-After/锁定，约 20 次/秒），第 31 次猜测弱口令 `wonder123` 即登录成功接管管理员，并可用管理员权限改站点标题 | `REPORT-CVE-2026-160826.md` |
| CVE-2026-160192（扩展） | CWE-200 敏感信息泄露（GHSA-v8xq-w57m-4v6v） | 首次安装 `createDb()` 把管理员口令明文写进公开首页；未认证 `GET /` 读到口令即可登录管理员；3.7.1 登录后仍不清理该段落 | `REPORT-CVE-2026-160192.md` |

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160826 | PASS | 972 | evidence/CVE-2026-160826.pcap | poc/cve-2026-160826.py | REPORT-CVE-2026-160826.md | WonderCMS 3.7.1 loginAction 无频率限制/锁定：未认证连续 30 次错误口令 POST /loginURL 全部返回 302→/loginURL（0 次 429/Retry-After/锁定），共 1.55s（均 51.5ms，19.4 次/秒，前5均 50.9ms vs 后5均 51.7ms，无退避）；同一客户端第 31 次猜测弱口令即登录成功（302→/，无锁定），取得管理员会话进入 adminPanel 并持 CSRF token；登录后 POST siteTitle=WCMS-ADMIN-RV-08fe38766047b0225fe396ef 匿名 GET / 可见（匿名携带同 token 的 POST 被忽略）；对照单个错误口令 302→/loginURL + Wrong password. 且未登录；nonce=RV-08fe38766047b0225fe396ef |
| CVE-2026-160192 | PASS | 256 | evidence/CVE-2026-160192.pcap | poc/cve-2026-160192.py | REPORT-CVE-2026-160192.md | WonderCMS 3.7.1 首次安装状态：未认证 GET / 返回 createDb() 写入公开首页的"<p>Your password for editing everything is: <b>P</b></p>"（8 位口令 P，页面披露）；用页面披露的 P POST /loginURL 即 302→/ 并取得管理员会话（adminPanel/Logout/CSRF token），无需任何认证；管理员登录后匿名 GET / 仍显示同一口令段落（3.7.1 不清理，3.7.2 才修复）；登录后 POST siteTitle=WCMS-160192-ADMIN-RV-aba23b5f5e7e9d06fa470e7b 匿名 GET / 可见（匿名携带同 token 的 POST 被忽略）；对照错误口令 302→/loginURL + Wrong password. 且未登录；nonce=RV-aba23b5f5e7e9d06fa470e7b |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 5. 复现与验证

- 每条漏洞的三件套：`poc/cve-<id>.py`、`evidence/CVE-<id>.pcap`、`REPORT-CVE-<id>.md`；MANIFEST 条目含 nonce、PCAP sha256/帧数、`verified_on`（= 镜像 digest）。
- 重新验证（PoC 通过 `REPRO_NONCE` 把 nonce 带进每个请求的 `X-Repro-Nonce` 头；验证器核对 PCAP 含本次 nonce）：

```bash
# 种子 CVE-2026-160826（使用预置弱口令环境，容器端口 P）
REPRO_NONCE=<nonce> python3 poc/cve-2026-160826.py --target http://127.0.0.1:P
# 扩展 CVE-2026-160192（先在容器里删除 data/database.js/cache.json 还原首次安装状态）
docker exec <容器名> rm -f /var/www/html/data/database.js /var/www/html/data/cache.json
REPRO_NONCE=<nonce> python3 poc/cve-2026-160192.py --target http://127.0.0.1:P
```

- 交付前的验证记录：`repro-verify.sh ... --update-manifest` 两次均 `REPRO_VERIFY: PASS`；结构门禁 `clean-delivery.sh <项目> --tar-dir /home/wsl/chat/docker_tar` 末行 `CLEAN_DELIVERY: PASS`（详见 `MANIFEST.json` 与各报告 §5）。

## 6. 已知现象（不是镜像坏了）

1. **未登录访问 `/loginURL` 返回 HTTP 404**（页面仍是完整登录表单）——WonderCMS 的 `notFoundResponse()` 对非页面 slug 置 404，这是上游行为；`POST /loginURL` 正常处理登录。
2. **已登录管理员页面首次渲染较慢（约 3.5–10.4 秒）**——WonderCMS 每次管理员渲染会尝试联网检查主题/插件缓存与核心更新（`raw.githubusercontent.com`，curl connect timeout 5s / timeout 30s）；离线或慢网时会多等几秒才出页面。PoC 单请求超时设 90 秒以兼容。与漏洞无关。
3. **默认首页仍保留 `Your password for editing everything is: <b>...</b>` 段落（显示的是构建期最初生成的随机口令，而不是 `wonder123`）**——镜像用 `createDb()` 生成 `database.js` 后把口令哈希改成了弱口令 `wonder123`，首页文本里的旧口令已无效。这是种子环境预置的结果；复现 CVE-2026-160192 时需要按 §3 删除 `database.js` 还原首次安装状态，那时页面显示的是真正有效的新口令。
4. 管理员页面/主题 CSS 有少数 CDN 引用（jsdelivr），离线浏览器打开时样式可能不完整，不影响 HTTP 层复现。

## 7. 安全声明

- **镜像默认管理员口令是弱口令 `wonder123`**，且 CVE-2026-160192 的复现状态会直接把管理员口令显示在首页；**仅限本地隔离靶场使用，严禁把容器端口暴露到公网或不可信网络**。
- `docker run -P` 会把端口发布到宿主所有接口；请使用 `-p 127.0.0.1::80` 只绑定回环。
- 复现结束后用 `docker rm -f <容器名>` 清理容器；不要在本机安装/运行来自外部的脚本。

## 8. 扩展复现

- 种子完成后按配置（`expand.enabled=true`、`max_candidates=5`、单跳）用 `nvd-search.sh` 检索：keyword=`wondercms`，最终通道 `api+cveorg`（NVD API + CVE.org；NVD 网页搜索解析失败、NVD 种子详情超时由 CVE.org 种子详情回退），`found=36`、`selected=1`（CVE-2026-160192），其余候选因 version-mismatch / other-product / av-not-network / no-cvss 被跳过。
- 候选文档：`docs/CVE-2026-160826-nvd-candidates.md`（含候选表与「复现结果」节）。CVE-2026-160192 已复现（PASS）；未尝试/被跳过的候选 ID 只出现在候选文档正文，未创建文件。
- 注：本机 `nvd-search.sh` 不支持任务要求的 `--exclude-ids-file` 参数（argparse 报错 rc=2），已按 brief 记录偏差并人工核对 `known_cves.txt`、run 队列与所有 `MANIFEST.json`：CVE-2026-160192 此前未 PASS、未被认领，无误复现已 PASS 候选。

## 9. 这个环境不展示什么（边界）

- 只有受影响版本 **3.7.1**；未构建 3.7.2 修复版做动态对照（修复内容据上游 PR #411/#414/#415 静态核对，见各报告 §7/§8）。
- CVE-2026-160826 的前提是**弱/复用口令**；强随机口令不能靠此词表爆破。
- CVE-2026-160192 复现依赖**首次安装状态**（已安装且首页被编辑过的站点不会泄露口令）；公告提到的站点搜索回显口令未在本环境验证。
- 未覆盖分布式多 IP / 反向代理 / 多管理员 / 改密流程等扩展场景；仅候选文档记录的检索候选之外未再扩展（单跳）。
