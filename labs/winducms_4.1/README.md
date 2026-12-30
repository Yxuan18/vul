# Windu CMS 4.1 漏洞复现环境（CVE-2026-133670 种子）

本目录是 JCD Windu CMS 4.1 的 Docker 复现交付包：可离线导入的镜像（Debian bookworm-slim + Apache 2.4 + PHP 8.2 + 应用自带 SQLite，单容器）、
种子 CVE-2026-133670 的 PoC / PCAP / 报告，以及 `MANIFEST.json` 索引契约。
所有结论以 `MANIFEST.json` 与 `repro-verify.sh` 的动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | Windu CMS 4.1（厂商公开免费包 `windu_4.zip`，last-modified 2022-12-06，sha256 `e8d6ffcce6f0f8761c997cfb3184132eb95931c41b6800f2631ec80d567db5ff`） |
| 镜像标签 | `winducms:4.1`（交付文本不写镜像前缀字面量；本机另有同 digest 的前缀别名标签） |
| 镜像 digest | `sha256:03ad22a2dbcfe047f08b7681ba7dfa4610f43e84761ffde77dfa263da1b40da7` |
| 镜像体积 | 286,262,098 字节 |
| 瘦身审计 | `profile=repro-rebuild`，before 330,316,882 → after 286,262,098 字节：多阶段构建（`seed` 阶段用应用自身类完成已安装状态）、`slim-base`（debian:bookworm-slim + 发行版 apache2/php8.2）、`--no-install-recommends` + 同层清理 apt lists/doc/man/locale/info、删除 Apache 默认 index.html、`COPY --chown` 避免额外 chown 复制层 |
| 外部 tar | 不在交付目录内，位于外部 tar 目录（本机 `/home/wsl/chat/docker_tar`）；sha256/字节数见 `MANIFEST.json` 的 `image.tar_sha256`（`5ffacd485a46a1cab81dbcc903b3aea9c10aed5ce64a837b15bb93537f97f879`）/`tar_bytes`（`294220800`） |

导入与校验（自发现外部目录里与 MANIFEST 哈希匹配的 tar，不依赖文件名）：

```bash
cd /home/wsl/chat/docker_tar
sha256sum *.tar      # 与 MANIFEST.json image.tar_sha256 比对：5ffacd485a46a1cab81dbcc903b3aea9c10aed5ce64a837b15bb93537f97f879
stat -c%s *.tar      # 与 MANIFEST.json image.tar_bytes 比对：294220800
docker load -i <上面哈希与字节数都匹配的那个 tar>
docker image inspect winducms:4.1 --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:03ad22a2dbcfe047f08b7681ba7dfa4610f43e84761ffde77dfa263da1b40da7，Size = 286262098
```

## 2. 启动与端口

```bash
docker run -itd --name windu-lab -p 127.0.0.1::80 winducms:4.1
docker port windu-lab 80/tcp       # 取映射的宿主端口 P
curl -s --noproxy '*' "http://127.0.0.1:P/" | grep -o '<title>[^<]*' | head -1
# 期望 200，<title>Windu CMS Lab
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:P/admin/login/"
# 期望 200
```

- **`-P`/`-p …::80` 每次随机分配端口**，必须 `docker port <容器名>` 现查；访问宿主端口必须 `--noproxy '*'`（PoC 内部已禁用代理）。
- 单容器：Apache 2.4（`mod_rewrite` + `AllowOverride All`）+ PHP 8.2（`sqlite3`/`mbstring`/`curl`/`gd`/`xml`）；应用目录 `/var/www/html`，SQLite 库 `/var/www/html/data/database/database.sqlite`（`www-data` 可写）。
- 容器入口 `apache2ctl -DFOREGROUND`；无需 `--privileged`/`--cap-add`/`--device`/`--network host`。

## 3. 默认凭据与实验状态

- 管理后台：`http://127.0.0.1:P/admin/login/`
- 管理员账号（lab 预置，**仅限本地靶场**）：`admin@example.com` / 口令 `windulab123`
- 站点名 `Windu CMS Lab`；时区 `Europe/Warsaw`；主题 `Violet`；语言默认 `pl`（390）
- 构建设置：`config install=1`、`salt`、管理员账号，等价于 `/admin/install/` 网页向导落库结果。
  **跑过 PoC 后管理员口令会被改为 `WinduLab#2026!`**（PoC 可重复执行，重置流程不依赖旧口令；如需恢复初始口令直接重建容器即可）。

## 4. 漏洞与结论

| CVE | 类型 | 一句话 | 报告 |
|---|---|---|---|
| CVE-2026-133670（种子） | CWE-338 可预测 PRNG | `generate::randomCode()` 用 `srand((int)$sec + ((int)$usec*100000))`（整秒时间）生成密码重置 token 与登录会话 cookie；未认证触发 `forgotPassword` 后，在 ±2s seed 窗口复现 MT19937 命中 32 字符 token → 改管理员口令 → 登录进入 `/admin/`（账号接管），并可由登录时间预测 `login/pass` cookie（会话劫持） | `REPORT-CVE-2026-133670.md` |
| CVE-2026-57311（扩展） | CWE-434 上传类型不校验 | 已登录管理员 `POST /fileServerJsUpload/0/` 上传 `.php`（`baseFile::save()` 取文件名扩展名、无白名单）→ `data/files/php/…` 被 Apache 执行 → RCE；未登录被拒 | `REPORT-CVE-2026-57311.md` |
| CVE-2026-136758（扩展） | CWE-22 路径穿越任意写 | `POST /admin/do/themes/editAjaxSuccess/<theme>/` 的 `tpldir`/`tpl` 未校验：`tpldir=../../files` + `tpl=x.php` + `themeContent=<?php …?>` 写到 `data/files/x.php` 并执行 → RCE | `REPORT-CVE-2026-136758.md` |
| CVE-2026-57309（扩展） | CWE-89 未认证盲 SQL 注入 | `GET /do/rate/<bucket>/<ekey>/<rate>/` 把 `X-Forwarded-For` 原样拼进 `ratesDB::checkUnique()` 的 `createIp='…'` → 布尔盲注 oracle（`Już oceniałeś`=true / `Dziękujemy za ocenę`=false），可按位盲提取 `log.sqlite` 数据（`sqlite_version()`=3.40.1） | `REPORT-CVE-2026-57309.md` |
| CVE-2026-57310（扩展） | CWE-916 弱口令哈希 | `usersDB::saltPassword()` = `sha1(sha1(md5(sha1(md5(interleave(reverse(pw), static salt))))))`（全站单一静态 salt）；用 57309 盲注从 `log.sqlite` 读出 salt 与 admin 哈希 → 44 条小字典第 38 条还原弱口令 → 登录管理员后台 | `REPORT-CVE-2026-57310.md` |
| CVE-2025-59116（扩展） | CWE-204 用户枚举 | 未认证 `POST /admin/login/forgotPassword/`：已注册邮箱 → 302 `?mi=admin.message.receive.email`（「Odbierz email…」），不存在 → 302 `?mn=admin.message.user.not.exist`（「Użytkownik nie istnieje」）；登录表单本身消息一致（对照） | `REPORT-CVE-2025-59116.md` |

- 扩展候选来自 `docs/CVE-2026-133670-nvd-candidates.md`（NVD 不可达，CVE.org 通道，关键词 `windu-cms`，命中 15、候选 14、选中 5，全部已复现 PASS）；
  其余候选因 over-limit / no-cvss 只记在候选文档正文，未创建文件。

一键验证（每条 PoC 同用 `--target`；抓包复验用 `repro-verify.sh`，见各报告 §4）：

```bash
P=$(docker port windu-lab 80/tcp | sed 's/.*://')
for f in poc/cve-*.py; do python3 "$f" --target "http://127.0.0.1:$P"; done
# 每条末行 REPRO_VERDICT: PASS ...
```

## 5. 已知现象（不是镜像坏了）

- **PHP 8.2 兼容性**：厂商 Windu 4.1 官方支持 PHP 8.0/8.1；本镜像用 Debian bookworm 的 PHP 8.2.37。Windu 4.1 的
  `cron::day()/week()/month()`（由首页请求触发）会因 `lang::read()` 的 `LANG` 常量未定义抛
  `Uncaught Error: Undefined constant "LANG"`，让那次首页请求返回 500 或空响应。镜像构建期已预置
  `data/log/systemchecked.tmp` 与 `data/log/cron/{hour,day,week,month}-*.log` 标记文件，正常复现期间不触发；
  跨小时/跨周后第一次首页请求可能跑一次 hour cron（实测正常返回 200）。**与漏洞机制无关。**
- **无 sendmail**：容器里没有 `/usr/sbin/sendmail`，`mail::send()` 会失败但不抛异常（日志里有
  `sh: 1: /usr/sbin/sendmail: not found`）；重置 token 在发信前已写入 `session` 表，PoC 不需要收信。
- **密码重置失败提示**：邮箱不存在时 `forgotPassword` 提示 `admin.message.user.not.exist`；存在时
  提示 `admin.message.receive.email`（可用于确认管理员邮箱）。
- **重置 token 只能用 3 次**（`usesNum=3`，`sessionDB->get` 每次 usesCheck 递减），且绑定发起请求的
  `insertIp`（`ipCheck=true`）—— 找回请求与兑换 token 必须来自同一 IP。
- **PoC 输出里不含密码**，只打印 token 与 cookie 片段；重复运行会追加 session 行与访问日志，属正常。

## 6. 安全声明与边界

- **默认口令弱**（`admin@example.com` / `windulab123`），且演示 PoC 会把口令改成已知值；仅限本地隔离靶场，
  严禁暴露公网或不可信网络（默认 `-P` 会把端口发布到宿主所有接口，建议始终 `-p 127.0.0.1::80`）。
- 环境不展示什么：
  - 未在 Windu 5.0.0–5.0.11 上实测（旧包已不在厂商分发；Wayback 唯一 windu-5.zip 快照为 5.0.23，已修复）。
    CVE 记录受影响区间为 0 ≤ v < 5.0.12，本镜像用同厂商 4.1 原包（含同一脆弱函数与两条受影响路径）。
  - 未覆盖 MySQL 安装路径、Windu 5 的 MCP/更新器/许可证等功能。
  - 「会话劫持」演示为时间窗口预测同一次登录生成的 `login`/`pass` cookie，不是跨浏览器真实受害者会话。
  - 详见 `REPORT-CVE-2026-133670.md` §7。

## 7. 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-133670 | PASS | 558 | evidence/CVE-2026-133670.pcap | poc/cve-2026-133670.py | REPORT-CVE-2026-133670.md | Windu 4.1 generate::randomCode() 以整秒时间戳为 seed：未认证 forgotPassword 后，在 seed 窗口 1798576438..1798576442 复现 MT19937 命中 32 字符重置 token（seed=1798576440），用该 token 设置新管理员口令并登录进入 /admin/（Admin Panel, admin@example.com）；另由登录前后 seed 窗口预测 login/pass 会话 cookie 直接进入 /admin/ |
| CVE-2026-57311 | PASS | 118 | evidence/CVE-2026-57311.pcap | poc/cve-2026-57311.py | REPORT-CVE-2026-57311.md | Windu 4.1 /fileServerJsUpload 不校验上传类型：未登录被拒；以 lab 管理员登录后上传 probe.php 返回 http://127.0.0.1:32339/data/files/php/a/abyaga.php，访问该 URL 被 Apache 执行并回显 WINDU_UPLOAD_OK_42（任意 PHP 上传 → RCE） |
| CVE-2026-136758 | PASS | 138 | evidence/CVE-2026-136758.pcap | poc/cve-2026-136758.py | REPORT-CVE-2026-136758.md | Windu 4.1 editAjaxSuccess() 未校验 tpldir/tpl：未登录被拒（302 登录页）；管理员会话下 POST tpldir=../../files&tpl=trav_6373f551.php 写到 data/files/trav_6373f551.php，GET 该 URL 被 Apache 执行并回显 WINDU_TRAVERSAL_OK_42（路径穿越任意文件写 → RCE） |
| CVE-2026-57309 | PASS | 1066 | evidence/CVE-2026-57309.pcap | poc/cve-2026-57309.py | REPORT-CVE-2026-57309.md | Windu 4.1 未认证 GET /do/rate/imagesDB/<首页图片ekey>/0/：普通 X-Forwarded-For 头首次 positive、再次 negative（对照）；X-Forwarded-For 注入 x' OR (SELECT CASE WHEN (1=1) THEN 1 ELSE 0 END) OR 'a'='b → true=negative / 1=0=false=positive，按位盲提取 sqlite_version()=3.40.1，并条件检索 sqlite_master 含 rates 表（未认证盲 SQL 注入，log.sqlite） |
| CVE-2025-59116 | PASS | 176 | evidence/CVE-2025-59116.pcap | poc/cve-2025-59116.py | REPORT-CVE-2025-59116.md | Windu 4.1 (revision 2145) 未认证用户枚举：POST /admin/login/forgotPassword/ 对已注册邮箱 admin@example.com → 302 ?mi=admin.message.receive.email（登录页「Odbierz email…」），对不存在邮箱 nosuch_8ca25e90@example.com → 302 ?mn=admin.message.user.not.exist（「Użytkownik nie istnieje」）；对照：登录表单对两种账号均回 admin.message.loginerror（不泄露） |
| CVE-2026-57310 | PASS | 9350 | evidence/CVE-2026-57310.pcap | poc/cve-2026-57310.py | REPORT-CVE-2026-57310.md | Windu 4.1 口令哈希 = sha1(sha1(md5(sha1(md5(interleave(reverse(pw), static-salt))))))，static salt=tmpddjvffphxvkaqfwkkynxqxcsxnvhf（全站单一值）与 admin 哈希 3262f9b6a2a7a0acbd33cfddbd66abce90945e1f 均由 CVE-2026-57309 未认证盲 SQLi 从 log.sqlite 读出；离线字典 38 条命中还原 admin 弱口令（已用其登录 /admin/login/ → 302 /admin/check/ 证实） |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
