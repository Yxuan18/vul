# iCagenda 4.0.18 漏洞复现交付（CVE-2026-154499）

本目录是 **CVE-2026-154499**（Joomla 扩展 iCagenda 3.2.0–4.0.18 的 Autologin 认证绕过：
审批邮件把管理员用户名 + 存储的密码哈希写进登录链接，`plg_system_ic_autologin` 对任何
`icu`+`icp` 匹配的请求直接登录，无过期/单次限制，管理员应用同样生效，CWE-836，CVSS 4.0
9.2 CRITICAL）的可复现环境 + 证据。每条结论写在 `REPORT-<ID>.md`，本文件只做导航。

## 目录

| 路径 | 说明 |
|---|---|
| `icagenda_4.0.18.tar` | 镜像 tar（约 996 MB，`docker load -i` 导入） |
| `MANIFEST.json` | 交付契约（镜像 digest、tar sha256/字节数、CVE 结论、nonce、pcap） |
| `REPORT-CVE-2026-154499.md` | 复现报告（结论 **PASS**，含判定依据、对照、边界） |
| `poc/cve-2026-154499.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT: …`） |
| `evidence/CVE-2026-154499.pcap` | 548 帧抓包（含本次 nonce 与全部关键请求/响应） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-154499-nvd-candidates.md` | 自动扩展检索（NVD/CVE.org）的候选记录 |
| `_build/`（清洗后生成的兄弟目录） | 构建脚本（`docker/Dockerfile`、`setup.sh`、`fixtures.sql`）、下载的官方包等非交付物 |

## 镜像

- 导入（校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，没有伴生 `.tar.sha256`）：
  ```bash
  sha256sum icagenda_4.0.18.tar      # 应为 c170f8447a7bd63d6b81d9575e42940b8655a87a9640a5618b56c0de557c4c03
  stat -c%s icagenda_4.0.18.tar      # 应为 1044293120
  docker load -i icagenda_4.0.18.tar
  docker images | grep icagenda      # 查导入后的镜像名：icagenda:4.0.18
  ```
  镜像 tag 为 `icagenda:4.0.18`（构建时也按内部约定打了 `<prefix>/icagenda:4.0.18` 的本地 tag，
  两者 digest 相同；`<prefix>` 见 `config.json` 的 `image_prefix`）。镜像 digest：
  `sha256:c2b5e131c70d18491dbc5716faa958149374b9515b92286c7f4968a1e6886c8f`。
- 内容：`debian:bookworm-slim` + Apache 2.4.72 + PHP 8.2.37（mod_php）+ MariaDB 10.11.19，
  Joomla 5.4.12 官方完整包，iCagenda **4.0.18**（官方 `package-icagenda-core-4-0-18.zip`，**未改动**）
  与 iCagenda **4.0.19**（官方修复版，对照）。数据库随镜像落盘，无需外部 DB。
- 两个站点（同一镜像、两个 Apache 监听）：

  | 容器端口 | DocumentRoot | iCagenda | 数据库 | 用途 |
  |---|---|---|---|---|
  | 80 | `/var/www/html` | **4.0.18** | `joomla` | 受害目标（默认参数：`auto_login=1`、`approvalGroups=["8"]`、`submitAccess=["2"]`） |
  | 8080 | `/var/www/html-fixed` | **4.0.19** | `joomla_fixed` | 修复版对照（token 单次登录） |

  两个站点的夹具：前台菜单 `500` = Events（`index.php?option=com_icagenda&view=events`）、
  `501` = Submit an Event（`index.php?option=com_icagenda&view=submit`）；iCagenda 分类 `1` = Events；
  用户 `admin`（Super Users）与 `submitter`（Registered）。
- 启动（建议只绑 127.0.0.1；端口可自选）：
  ```bash
  docker run -d --name icagenda-lab -p 127.0.0.1:18120:80 -p 127.0.0.1:18121:8080 icagenda:4.0.18
  docker port icagenda-lab        # 若用 -P，端口每次重新分配，必须用 docker port 现查
  ```
  启动后约 10 秒才可用（entrypoint 先起 MariaDB 并等就绪，再起 Apache）。容器内不申请任何特权，
  不需要 `--privileged` / `--network host` / 额外 `--cap-add`。
- 默认凭据（实验用，**弱口令**，请勿原样用于任何对外环境）：
  - Joomla 超级管理员：`admin` / `Admin#ICagenda2026`（后台 `/administrator/`，两站相同）
  - 前台注册用户（用于触发审批邮件）：`submitter` / `Submitter#2026`
  - 数据库：库 `joomla`（对照站 `joomla_fixed`），用户 `joomla` / `ICagendaLab2026`（仅 127.0.0.1）

### 实验用邮件 sink（重要）

为了让“攻击者已拿到审批邮件”这一攻击前提（CVSS 4.0 `AT:P`）在实验室里可重放，Joomla 的
`mailer=sendmail` 指向实验脚本：目标站 `/usr/local/bin/ic-mailcap` → 追加写入
`/var/www/html/mail/outbox.eml`；对照站 `/usr/local/bin/ic-mailcap-fixed` →
`/var/www/html-fixed/mail/outbox.eml`。两文件都在各自 DocumentRoot 内，可通过
`GET /mail/outbox.eml` 读取（每封原始邮件用 `===ICAGENDA-MAIL-BEGIN===` / `===ICAGENDA-MAIL-END===`
包起来）。**这是仅用于实验室的装置**，不是 iCagenda 或 Joomla 的行为。

## 一键验证

```bash
# 1) 服务可用（两站首页 + 后台 200）
docker run -d --name icagenda-lab -p 127.0.0.1:18120:80 -p 127.0.0.1:18121:8080 icagenda:4.0.18
sleep 10
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18120/index.php     # 200
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18121/index.php     # 200
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18120/administrator/ # 200

# 2) 一条命令看完整漏洞链（提交活动 → 审批邮件泄漏管理员密码哈希 → 直接用链接/哈希登管理员）
REPRO_NONCE=RV-demo-0001 python3 poc/cve-2026-154499.py \
    --target http://127.0.0.1:18120 --control http://127.0.0.1:18121
#   末行：REPRO_VERDICT: PASS ...
```

带 nonce 绑定与抓包的严格复现（在交付目录里跑；需要本机 `dumpcap`）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-154499.py --cve CVE-2026-154499 \
    --target http://127.0.0.1:18120 \
    --capture-filter "tcp port 18120 or tcp port 18121" --iface lo \
    --project . --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

手动复现要点（不看 PoC 也能复核）：
1. 以 `submitter` 登录前台（`/index.php?option=com_users&view=login`，表单带隐藏 CSRF token）；
2. `GET /index.php?option=com_icagenda&view=submit&Itemid=501` 拿 token，POST `task=submit.submit`
   （`jform[title]`、`jform[catid]=1`、`jform[dates][dates0][date]=2026-12-30 10:00:00`、
   `jform[consent][consent_tos]=tos`、`itemID=501` 等）；
3. `GET /mail/outbox.eml` 解 base64 邮件 → `Approve link` 里带 `?icu=admin&icp=$2y$10$…`；
4. 用**全新无 Cookie** 会话打开该链接 → `joomla_user_state=logged_in`，`com_users&view=profile`
   显示 `Administrator`；再把同一 `icu/icp` 发到 `/administrator/index.php?icu=admin&icp=<哈希>`
   → 管理面板出现 “Global Configuration”，`option=com_users&view=users` 列出用户；
5. 对照：篡改哈希/未知用户名 → 不登录；修复版 8080 同一请求 → 不登录，其审批邮件是单次 `ict` token。

## 已知现象（不是坏了）

- 容器启动需要 ~10 秒（MariaDB 先起）；HEALTHCHECK 20–30 秒内变 healthy。首访 Joomla 首页可能略慢。
- Joomla 登录后有时会看到 “The security token did not match” 提示：这是 Joomla 对 “POST 登录
  后的 303 落地页（`index.php/component/users?task=user.login`）被当成一次 GET 触发 token 校验”
  的固有行为；登录本身是成功的（`joomla_user_state=logged_in`、profile 页面有用户信息）。
- 审批邮件里的 SEF 链接形如 `http://<host>:<port>/index.php/events/<别名>?icu=…&icp=…`
  （Joomla 默认 `sef=1, sef_rewrite=0`，不需要 `.htaccess`）。
- 4.0.18 的 `notificationManagerEmail()` 依赖“至少有一个 `view=events` 前台菜单项”（用来取 Itemid），
  所以夹具里加了 `500` Events 菜单；没有它审批邮件会因 `$itemid_array[0]` 不存在而报错。
- 4.0.18 的密码哈希是 PHP `password_hash()` 的 `$2y$10$…`（60 字符）；插件用 SQL
  `password = '<icp>'` 与 `users.password` 比较，而该列是 `utf8mb4_unicode_ci`（大小写不敏感），
  所以**只改哈希大小写仍会匹配**（对照里因此改成把一位换成数字）。
- 镜像里的 `submitter`/`admin` 是构建时用 `php cli/joomla.php user:add` 创建的，用户 id 每次
  安装会不同（本次 `admin`=333、`submitter`=334，对照站 566/567 一带）；PoC 不硬编码 id，
  从邮件链接里取 `icu`。
- 容器 `docker restart icagenda-lab` 会重置为一个干净数据库状态（数据在镜像里），旧的 outbox.eml 仍然保留
  （追加写入；PoC 用本次 nonce 匹配对应邮件）。

## 安全声明

- 镜像里的口令（`admin` / `Admin#ICagenda2026`、`submitter` / `Submitter#2026`、DB `ICagendaLab2026`）
  是**实验弱口令**，没有任何加固。
- 这是一个**故意存在认证绕过的靶场镜像**：**严禁**把 80 / 8080 端口暴露到公网或不可信网络；
  建议按上面的命令只绑定 `127.0.0.1`，用完 `docker rm -f icagenda-lab`。
- 默认不要用 `docker run -P`（它会发布到宿主所有接口）。
- 实验用邮件 sink 会让 `/mail/outbox.eml` 可被读取（仅实验室用途），不要在任何真实环境照搬。

## 边界：这个环境不展示什么

- 只证明了 iCagenda **4.0.18 免费版**在 Joomla 5.4.12 + PHP 8.2 + MariaDB 默认参数下的
  认证绕过；修复版 4.0.19 对同一 `icu/icp` 请求不登录、其邮件用单次 token。
- 没有验证 iCagenda 3.2.0–3.9.x（未取得官方包）、Pro 版、Joomla 4.x、PHP 其它版本、
  启用 MFA 的账号，也没有验证“攻击者如何拿到审批邮件”的真实渠道（属于攻击前提）。
- 详见 `REPORT-CVE-2026-154499.md` 的 §2（前置条件）与 §7（没测/边界）。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-154499 | PASS | 548 | evidence/CVE-2026-154499.pcap | poc/cve-2026-154499.py | REPORT-CVE-2026-154499.md | frontend submission mailed approval link with icu=admin and bcrypt icp=$2y$10$...; opening the leaked link yielded an administrator site session and the same icu/icp pair authenticated /administrator/ (user list exposed) and stayed reusable; tampered hash and patched 4.0.19 rejected the same request, 4.0.19 mail used a single-use ict token |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
