# xwiki-blog-application_9.15.9 —— XWiki Blog Application 9.15.9 漏洞复现环境

本目录是 XWiki Blog Application 9.15.9（运行在 XWiki Platform 18.3.0 + XWiki Standard Flavor 18.3.0 上）的
可复现漏洞环境交付物，包含 3 条已复现（PASS）的 CVE 及其 PoC / PCAP / 报告。

## 交付物

| 文件/目录 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 tag/digest/体积/tar 校验和/瘦身审计 + 每条 CVE 条目（nonce、pcap sha256/帧数、verified_on）；**校验和以这里为准** |
| `REPORT-CVE-2026-161496.md` | 种子 CVE：Blog.BlogPostsMigration 页面未转义文档引用（BLOG-258） |
| `REPORT-CVE-2026-161909.md` | 扩展候选：Blog.BlogSheet 标题 Velocity 求值 RCE（BLOG-265） |
| `REPORT-CVE-2026-155698.md` | 扩展候选：博客布局宏 reference 参数注入 guest RCE（BLOG-255） |
| `poc/cve-*.py` | 三条 CVE 的可独立运行 PoC（纯 Python 标准库） |
| `evidence/CVE-*.pcap` + `SHA256SUMS` + `MAP.tsv` | 抓包证据与校验 |
| `docs/CVE-2026-161496-nvd-candidates.md` | 扩展检索候选清单与复现结果 |

外部镜像 tar 不在交付目录内：由交付方放在外部 tar 目录（本次为 `/home/wsl/chat/docker_tar/`，文件名含
`xwiki-blog-application-9.15.9`，可用 `ls /home/wsl/chat/docker_tar/*.tar` 找到），其 sha256/字节数见
`MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`。

## 镜像

- 镜像名：`xwiki-blog-application:9.15.9`（`docker load -i <tar>` 后 `docker images | grep xwiki-blog-application` 可查到；`MANIFEST.json` `image.tag` 也是该名）
- 镜像 digest：`sha256:8d4e5925a5ac9a4fab72d6e2cae54eb348a301a65f21e169f83aa03983cfa310`（1,949,958,237 字节）
- 内容：Tomcat 10.1.55 + JRE 21 + XWiki Platform 18.3.0 WAR + XWiki Standard Flavor 18.3.0 + **XWiki Blog Application 9.15.9**（扩展页面 93 页 + `application-blog-api-9.15.9.jar`）+ 内嵌 MariaDB 10.11（数据库已初始化，含博客扩展数据）+ 管理员 `XWiki.Admin`
- 瘦身审计（`MANIFEST.json` `image.slimming`）：`profile=repro-rebuild`，`before_bytes=2216587372`（docker commit 原始镜像）→ `after_bytes=1949958237`（`docker export` + OCI 单层重建）；methods 见 MANIFEST；`verified_digest` 与镜像 digest 一致

### 导入与启动

```bash
docker load -i <外部 tar 文件>                      # 例：docker load -i /home/wsl/chat/docker_tar/xwiki-blog-application-9.15.9.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'xwiki-blog-application:9.15.9$' | head -1)
docker run -d --name xwiki-blog-verify -p 127.0.0.1:18197:8080 "$IMG"
# 约 20~30 秒后 /bin/view/Main/ 返回 200（首次启动含 HSQL/MariaDB 启动与 Solr 初始化）
```

- 容器内服务端口为 `8080`；上面示例映射到宿主 `127.0.0.1:18197`。
- 若改用 `-P`，**每次运行会重新分配随机宿主端口**，请用 `docker port xwiki-blog-verify 8080` 现查。

### 默认凭据（仅本地测试用，均为弱口令）

| 账号 | 口令 | 权限 |
|---|---|---|
| `Admin`（XWiki.Admin） | `XwikiAdminPass2026` | XWikiAdminGroup（admin + programming） |
| `superadmin` | `system`（`xwiki.superadminpassword`） | 超级管理员 |
| MariaDB | 用户 `xwiki` / 口令 `xwiki`（库 `xwiki`） | 仅容器内 127.0.0.1 |
| `BlogAttacker` | `BlogAttacker-Passw0rd!` | 普通注册用户（PoC 运行时自动注册，非镜像预置） |

### 一键验证

```bash
# 环境就绪
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18197/bin/view/Main/     # 期望 200

# 三条漏洞依次验证（repro-verify 会写 evidence/<CVE>.pcap，建议每次用新容器）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-161496.py --target http://127.0.0.1:18197 \
     --cve CVE-2026-161496 --project . --capture-port 18197
bash <kit>/scripts/repro-verify.sh poc/cve-2026-161909.py --target http://127.0.0.1:18197 \
     --cve CVE-2026-161909 --project . --capture-port 18197 --force
bash <kit>/scripts/repro-verify.sh poc/cve-2026-155698.py --target http://127.0.0.1:18197 \
     --cve CVE-2026-155698 --project . --capture-port 18197 --force
# 每条末行应为 REPRO_VERIFY: PASS
```

三条 PoC 也都可以脱离 repro-verify 独立干跑（`python3 poc/cve-<id>.py --target http://127.0.0.1:18197`），末行打印
`REPRO_VERDICT: PASS|FAIL|UNVERIFIED ...`。

## 已知现象（不是镜像坏了）

- 启动日志会有一条 `Invalid extension [org.xwiki.contrib.blog:application-blog-ui/9.15.9] ... No compatible extension is installed for dependency [org.xwiki.contrib:macro-job-2.2.2]` 警告：`macro-job`（Blog 扩展 UI 依赖）未安装，只影响 Blog.Migration 管理 UI 的异步任务按钮，不影响本目录三条漏洞的触发路径。
- 启动/运行日志有大量 XWiki 的 `Active Installs ping` 403 警告与 Tomcat `webresources.Cache` 缓存不足警告（无外网/默认缓存配置），属正常噪声。
- 首次 `/bin/view/...` 请求可能较慢（XWiki 初始化 Solr/渲染缓存），等 20~30 秒即可。
- `CVE-2026-161496` 的 Groovy 载荷写入 webroot 文件 `/resources/blogpoc.txt` 的内容会出现两次（页面名在 `[[label>>target]]` 中重复），以及 `Blog.BlogPostsMigration` 迁移页为 hidden 页，需管理员（`Admin`/`superadmin`）查看才出现列表。
- 本镜像的 Tomcat JSP 引擎没有初始化 `JspFactory`（`JasperInitializer` 对 ROOT webapp 未生效），访问任何 `.jsp` 会返回 HTTP 500 `JspFactory.getDefaultFactory() is null`；这与本目录漏洞无关，请不要用它来在容器里放 JSP。

## 安全声明

- 镜像包含弱默认口令（见上表）与 `superadmin` 弱口令，**仅可用于本机/隔离实验环境**，严禁暴露到公网或不可信网络。
- `-p 8080:8080` 会监听宿主所有接口；建议一律用 `-p 127.0.0.1:<port>:8080`。
- 实验结束后请 `docker rm -f xwiki-blog-verify` 清理容器。
- 三条 PoC 以 `BlogAttacker`（或匿名 guest，CVE-2026-155698）身份在**本容器内**创建页面/对象、写入 webroot 文件（CVE-2026-161496）；目标容器数据会因此改变，这是预期行为。

## 这个环境不展示什么（边界）

- 只覆盖受影响版本 **Blog Application 9.15.9**（运行在 XWiki 18.3.0 上）；**未**在修复版（9.15.10 / 9.15.11）上做动态对照，修复结论依据各 CVE 公告与对应 commit 的源码级对比。
- CVE-2026-161496 仅演示到「Groovy 任意代码执行 + root 进程写入 webroot 文件（HTTP 可读回运行时标记）」，**未**演示 OS shell 命令（页面名不能含 `.`、本环境 Groovy 5 无 command-chain、Tomcat JSP 引擎未初始化）；其上游公开 PoC（BLOG-258）同样只做 Groovy `println` 计算标记。真实 shell 输出由另两条候选（CVE-2026-161909 / CVE-2026-155698）演示。
- CVE-2026-155698 仅以 `blogPostLayoutCards` 实测；其余 4 个 layout 宏与 `blogpostlist` 为同源同形 sink（同一 commit 修复），未逐一实测。
- 单 wiki、单容器、内嵌 MariaDB；未测多 wiki/farm、未测外部数据库、未测其它语言/皮肤。
- 镜像为 `role=repro` 的最小复现环境，不是完整生产部署的镜像；扩展以「XAR 导入 + API jar」安装（Extension Manager 的等价物）。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161496 | PASS | 1589 | evidence/CVE-2026-161496.pcap | poc/cve-2026-161496.py | REPORT-CVE-2026-161496.md | attacker BlogAttacker planted blog post Sandbox.<X]]{{async}}{{groovy}}...{{/async}}[[Y name> with Blog.BlogPostClass object; admin GET /bin/view/Blog/BlogPostsMigration rendered the injected async groovy macro (marker BLG_WROTE_7387 in asyncrenderer output) and wrote /resources/blogpoc.txt (HTTP 200, body 'BLG_RCE_7387BLG_RCE_7387') into the web root; baseline before planting had no macro and HTTP 404; benign control post listed without macro; anonymous view denied |
| CVE-2026-161909 | PASS | 1302 | evidence/CVE-2026-161909.pcap | poc/cve-2026-161909.py | REPORT-CVE-2026-161909.md | regular edit-only user BlogAttacker added a Blog.BlogClass object to Sandbox.BlogTitleProof whose title calls $xwiki.parseGroovyFromString; viewing the page made admin-authored Blog.BlogSheet evaluate it (Velocity programming-right context) and run ProcessBuilder sh -c 'id; hostname': page title returned BLOG-TITLE-RCE-B64-<base64> = 'uid=0(root) gid=0(root) groups=0(root)\n6661f7059383'; direct {{groovy}} on the attacker page was refused; benign title rendered plain without marker; page absent before (404) |
| CVE-2026-155698 | PASS | 416 | evidence/CVE-2026-155698.pcap | poc/cve-2026-155698.py | REPORT-CVE-2026-155698.md | anonymous guest POSTed text to sheet=CKEditor.HTMLConverter with blogPostLayoutCards reference close + {{async}}{{groovy}} payload; response (HTTP 200) contained the executed macro output 'BLOG_RCE_7387 uid=0(root) gid=0(root)' (runtime marker + real id/gid/hostname output); benign reference and direct {{groovy}} controls had no marker; Blog.BlogPostLayoutCards is the unescaped 9.15.9 page |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
