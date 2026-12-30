# Unmark 2026.1 —— 复现镜像 + CVE-2026-161347 / CVE-2026-161348 复现交付

本目录是交付根目录：一个 Unmark **2026.1** 单容器漏洞复现镜像（`role=repro`），以及
种子 CVE-2026-161347 与其扩展候选 CVE-2026-161348 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-161347.md`、`REPORT-CVE-2026-161348.md`
- PoC：`poc/cve-2026-161347.py`、`poc/cve-2026-161348.py`
- 证据：`evidence/CVE-2026-161347.pcap`、`evidence/CVE-2026-161348.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-161347-nvd-candidates.md`

## 漏洞一句话

- **CVE-2026-161347（种子，CWE-89，CVSS 9.1）**：Unmark < 2026.2 的
  `application/core/Plain_Controller.php::getUserInfo()` 把请求里的 `user_token` 参数（`clean()` 只做
  `strip_tags`/`html_entity_decode`，未转义）直接拼进 `users.user_token = '<raw>'` 查询。任何带
  `user_token` 的请求都被 `isAPI()` 视为 API 请求并**免会话/免 CSRF**；`' OR user_id=1 -- -` 直接冒充
  任意用户读其私有书签；2026.1 的 `database-sample.php` 默认 `db_debug=TRUE` 会把 MariaDB 错误
  （含 `extractvalue` 的 XPATH 报错文本）渲染到 HTTP 响应里，从而可 error-based 读任意表
  （`users.password` 哈希、`tokens.token_value`）。配合未认证 `POST /tools/forgotPassword`（只需
  `X-Requested-With` + 同源 `Referer`）生成重置令牌、再 `POST /tools/resetPassword` + `POST /login`，
  实现**未认证账号接管**。2026.2（commit `ab3b5943500a26ac1a8cbb78f5942341ed5fbd7e`）改为
  `$this->db->escape($this->user_token)` 并默认 `db_debug=FALSE`。
- **CVE-2026-161348（扩展候选，CWE-639，CVSS 7.1）**：`Marks::edit()` 在请求省略
  `title`/`label_id`/`notes` 时走 `$mark = $this->user_marks->readComplete($mark_id)`，只按顺序主键
  `users_to_mark_id` 查询、不校验归属；普通登录用户 `POST /mark/edit/<别人的 id>` 即可读别人的私有
  书签（标题/URL/notes），带 `tags=` 还能给别人的书签打标签。2026.2 增加了
  `users_to_marks.user_id = <session user_id> AND users_to_mark_id = ...` 的归属校验。

## 镜像

- 交付镜像 tag：`unmark:2026.1`
- digest：`sha256:df1cf27d6186dc9859c8eeea6b154119fa69d26f0bdad49faa57f996acf4c180`
- 大小：271,925,551 字节（瘦身前 baseline 734,017,333 → 最终 271,925,551；
  `profile=repro-rebuild`，methods：`slim-base-debian-bullseye-slim+distro-php7.4`、
  `mariadb-server-core-only`、`no-install-recommends+drop-PHPIZE_DEPS-layer`、
  `same-layer-apt-cleanup+drop-docs-man-locale`）
- 外部 tar：`/home/wsl/chat/docker_tar/unmark_2026.1_w021.tar`，279,653,376 字节，
  sha256 `f04a605e80aaa8dce907a9ae3d16656449446c1780ea934db2e379240ec51b95`（与 `MANIFEST.json` 的
  `tar_sha256`/`tar_bytes` 一致；校验和以 MANIFEST 为准，无 `.tar.sha256` 伴生文件）
- 来源/构成：`cdevroe/unmark` 官方 tag `2026.1`（commit `0f9238a899115bee59d077c93c5daca665d7cad8`）
  源码原样，未改应用逻辑；只在构建期加了 `application/config/database.php`（来自仓库自带
  `database-sample.php`，只把 `hostname` `unmark_mysql`→`127.0.0.1`）、Apache `AllowOverride All`、
  `SetEnv CI_ENV production`、`/entrypoint.sh` 与 `/seed.sql`。构建材料归档在兄弟目录
  `../unmark_2026.1_build/`（`src-2026.1/`、`docker/`）。
- 镜像名不带 `image_prefix` 前缀，沿用既有项目交付惯例（交付文本/文件名/MANIFEST 不含该字面量）。

### 容器内服务与 lab 数据

| 项 | 值 |
|---|---|
| 端口 | 80/tcp（HTTP；明文） |
| 启动命令 | 镜像 ENTRYPOINT `/entrypoint.sh`：初始化 MariaDB 数据目录 → 起 `mariadbd`（127.0.0.1:3306 + unix socket）→ 建库 `unmark`/用户 `unmarkuser` → 首次启动跑应用自带迁移（`php index.php migrations latest`）并导入 `/seed.sql` → 起 Apache 前台 |
| 运行栈 | Debian 11 (bullseye-slim) + Apache 2.4.54 + PHP 7.4.33（mod_php，mysqli/mbstring/curl/xml）+ MariaDB 10.5.23（`mariadb-server-core-10.5`） |
| 数据库 | 库 `unmark`，用户 `unmarkuser` / `unmarkpass`（MySQL root 无口令，仅 unix socket） |
| 应用账号 1 | `victim@unmark.local` / `VictimPassw0rd!`（user_id=1，普通用户，2 条私有书签：`Private - Bank Vault Codes`，notes=`confidential: vault code 0000-1234-5678`；`Private - Personal Diary`） |
| 应用账号 2 | `attacker@unmark.local` / `AttackerPassw0rd!`（user_id=2，普通用户，1 条书签 `My Public Bookmark`） |
| 数据位置 | `/var/lib/mysql`（镜像内，无 VOLUME；删容器即丢数据，下次启动重新迁移+种子） |

种子数据来自 `/seed.sql`（合成夹具，见 `../unmark_2026.1_build/docker/seed.sql`）。

## 导入镜像

```bash
# tar 在交付目录之外的外部目录 docker_tar/；校验和以 MANIFEST.json 的 tar_sha256/tar_bytes 为准
cd /home/wsl/chat/docker_tar
sha256sum unmark_2026.1_w021.tar   # f04a605e80aaa8dce907a9ae3d16656449446c1780ea934db2e379240ec51b95
docker load -i unmark_2026.1_w021.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':2026\.1$'   # 找到 unmark:2026.1
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name unmark-w021-repro -p 127.0.0.1:18081:80 unmark:2026.1
# 约 3-4 秒就绪（等 entrypoint 初始化 MariaDB + 迁移 + 种子）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/   # 200
# 用 -P 时宿主端口每次重新分配，用 `docker port <容器名>` 现查
```

## 一键验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/unmark_2026.1

# 种子 CVE-2026-161347（未认证 SQLi → 读私有书签/令牌/哈希 → 账号接管）
python3 poc/cve-2026-161347.py --target http://127.0.0.1:18081
# 末行应为 REPRO_VERDICT: PASS ...
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161347.py \
    --target http://127.0.0.1:18081 --cve CVE-2026-161347 \
    --capture-port 18081 --update-manifest
# 末行应为 REPRO_VERIFY: PASS

# 扩展候选 CVE-2026-161348（登录普通用户后 /mark/edit 越权）
python3 poc/cve-2026-161348.py --target http://127.0.0.1:18081
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161348.py \
    --target http://127.0.0.1:18081 --cve CVE-2026-161348 \
    --capture-port 18081 --update-manifest

# 收尾
docker rm -f unmark-w021-repro
```

预期：两个 PoC 的对照 + 触发检查全部 `[PASS]`；`repro-verify` 会自动抓包（`dumpcap`，`iface=any`，
`tcp port 18081`）、校验 PCAP 含本次 nonce 并回写 `MANIFEST.json`。交付证据的 PCAP 与 MANIFEST
nonce 对应见各自报告 §5.1。

## 已知现象 / 非直觉的坑

- **邮件没有配置（镜像无 MTA）**：`POST /tools/forgotPassword` 与 `POST /tools/resetPassword` 的
  JSON 响应都是 `{"success":false}`，但数据库写入（`tokens` 行创建、`users.password` 更新）在发信
  **之前**已经完成。判定改密成功要看随后 `/login` 是否成功，而不是看响应里的 `success`（上游
  `Plain_Email` 把 `send()` 的结果直接当 `success`）。
- **PoC 会真的改受害者口令**：`cve-2026-161347.py` 用窃取的令牌把 `victim@unmark.local` 的密码
  改成 `Hijack3dPassw0rd!<随机 hex>`。这是账号接管的实证；重复跑仍可（每次 forgotPassword 新建令牌）。
  想要原始数据：`docker rm -f` 容器重新 `docker run`（新 `/var/lib/mysql` → 重新种子）。
- **抓包要留出启动/落盘时间**：dumpcap 打印 `Capturing on 'any'` 后立刻打流量会漏包（实测 0 帧）；
  两个 PoC 默认开头/结尾各 sleep 1s（`POC_WARMUP` / `POC_TAIL` 可调）。手工抓包时先
  `capture-pcap.sh start …` 再稍等约 1 秒跑 PoC。
- **`CI_ENV=production` 仍会显示 SQL 错误页**：`display_errors` 关了，但 2026.1 的
  `database-sample.php` 默认 `db_debug=TRUE`，CodeIgniter 的 `show_error()` 照样把
  `Error Number / 错误文本 / 失败 SQL` 渲染出来——这正是 error-based 读取的通道（2026.2 改成
  `db_debug=FALSE`）。
- **URL 里 JSON 的斜杠被转义**：`/marks` 与 `/mark/edit` 的 JSON 把 `/` 编码成 `\/`
  （如 `https:\/\/vault.internal.example\/vault`），按原始 URL 字面量匹配会失败。
- **`user_token` 参数决定是否走 API 分支**：带 `user_token` 的请求不建会话、`csrf_valid` 直接为
  true（`generateCSRF()`），所以登录后的 `/mark/edit` 等请求不能带 `user_token`（会变成 API 分支，
  `redirectIfNotInternalAJAX` 会拦），必须用登录页取到的 session cookie + `csrf_token`。
- **与真实安装的差异**：数据库为 MariaDB 10.5（上游 compose 用 MySQL 8.0）；明文 HTTP；未装邮件；
  `ENVIRONMENT=production`；`/var/lib/mysql` 不落卷。
- **`-P` 会发布到宿主所有接口**：验证请用 `-p 127.0.0.1:<端口>:80`。

## 这个环境不展示什么（边界）

- 只复现 2026.1 受影响版本；**没有**在本镜像里跑 2026.2 补丁版本的对照（修复只按上游 commit
  `ab3b5943500a26ac1a8cbb78f5942341ed5fbd7e` 的 diff 核对）。
- 未覆盖其它 SQL 拼接点/越权端点（`Marks::info()` 等未作为本 CVE 范围验证）。
- 种子数据是合成夹具（2 个账号、3 条书签、1 个标签），与真实站点数据无关。
- 未测试 MySQL 8.0 的行为差异；未测试 HTTPS/nginx。

## 安全声明

**本镜像的账号口令、书签数据都是合成测试夹具，且默认口令弱。不要把镜像发布到公网或不可信网络，
只在本机 `127.0.0.1` 验证；验证完 `docker rm -f unmark-w021-repro`。**

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161347 | PASS | 404 | evidence/CVE-2026-161347.pcap | poc/cve-2026-161347.py | REPORT-CVE-2026-161347.md | Unmark 2026.1 CVE-2026-161347: unauth GET /marks?user_token=' OR user_id=1 -- - returned the victim's 2 private bookmarks (notes 'confidential: vault code 0000-1234-5678'), invalid token -> 403; POST /tools/forgotPassword + extractvalue SQLi leaked users.password hash '$6$rounds=5000$...' and the fresh 64-hex tokens.token_value; POST /tools/resetPassword + /login (new password) succeeded and session GET /marks returned the victim's bookmarks -> account takeover. |
| CVE-2026-161348 | PASS | 180 | evidence/CVE-2026-161348.pcap | poc/cve-2026-161348.py | REPORT-CVE-2026-161348.md | Unmark 2026.1 CVE-2026-161348: authenticated attacker@unmark.local (users_to_mark_id 3 only) POSTed /mark/edit/1 with just csrf_token -> JSON returned victim@unmark.local's private bookmark 'Private - Bank Vault Codes' / https://vault.internal.example/vault / notes 'confidential: vault code 0000-1234-5678'; adding tags= also attached a tag to the victim's mark; controls: no-csrf -> 600, /mark/edit/9999 -> errors 3, attacker's own /marks never lists the victim bookmark. |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
