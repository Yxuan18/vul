# rConfig Core 8.3.8 —— 合并复现镜像 + 4 条 CVE 复现交付

本目录是交付根目录，包含一个自包含的 **rConfig Core 8.3.8 合并复现镜像**（`role=repro`，单镜像 digest）
与 4 条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-158271` 登录页 Vue 模板注入 XSS（存储型 banner / 反射型 password-reset token）
- `CVE-2026-158270` SocialiteController::redirect() SAML2 metadata 下载禁用 TLS 校验
- `CVE-2026-159437` Log Viewer 缺授权：任意已认证标准用户读 `storage/logs/access.log` 里的 REST API token 并建/删管理员
- `CVE-2026-159435` 未审批 SSO 账号经 `ResetPasswordController` 密码重置直接建立已认证会话（认证旁路）

四条漏洞在**同一个最终合并镜像 digest** 上由 `repro-verify.sh` 逐条重新验证（新 PCAP），结论均为 PASS。

| 容器端口 / 组件 | 内容 |
|---|---|
| `80`（宿主 `127.0.0.1` 随机端口，`docker port` 现查） | Apache 2.4 + PHP 8.5.14 运行 **rConfig Core 8.3.8**（上游 release tag `core-8.3.8`，Laravel 13 + Vue 3），文档根 `/var/www/html/rconfig/public` |
| `3306`（容器内 `127.0.0.1`） | MariaDB；启动时自动迁移并写入默认管理员与默认 banner |
| `6379`（容器内 `127.0.0.1`） | Redis（predis；漏洞路径不依赖它，SESSION/CACHE 用 file 驱动） |
| `https://127.0.0.1:8443` | 攻击者 IdP metadata 主机（自签证书 `idp.attacker.test`），CVE-2026-158270 / 159435 用 |
| `/usr/bin/chromium` + `/opt/rconfig-lab/harness/xss_browser.js` | 容器内 headless Chromium（puppeteer-core）扮演受害者浏览器，CVE-2026-158271 用 |
| `/opt/rconfig-lab/{fixed,orig}` + `apply-fix.sh` / `revert-fix.sh` | CVE-2026-158270 / 158271 对照组：可逆地套用上游修复文件（core-8.3.9 / core-8.3.10） |
| `/opt/rconfig-lab/cve159437/` + `apply-fix.sh` / `revert-fix.sh` | CVE-2026-159437 对照组：可逆地把 Log Viewer 改成 Admin-only（`AppServiceProvider::logViewerAuthCheck()`） |
| `storage/logs/access.log` | Apache 访问日志（入口脚本按官方 `docker/supervisord.conf` 的语义把 Apache stdout 重定向到此文件，Log Viewer 可读），CVE-2026-159437 用 |

- **CVE-2026-158271**（CVSS 3.1 9.3，CWE-1336）：登录页把服务端文本当 Vue 模板编译——已认证用户经
  `PATCH /api/settings/banner/1` 存 `{{ … }}` 表达式；未认证攻击者可用 `/password/reset/<token>` 链接注入；
  上游 core-8.3.10 修复（`v-pre` + 静态 `token` 属性）。
  → `REPORT-CVE-2026-158271.md` / `poc/cve-2026-158271.py` / `evidence/CVE-2026-158271.pcap`（142 帧）
- **CVE-2026-158270**（CVSS 3.1 7.4，CWE-295）：`SocialiteController::redirect()` 用
  `new Client(['verify' => false])` 下载 SAML2 IdP metadata；上游 core-8.3.9 修复。
  → `REPORT-CVE-2026-158270.md` / `poc/cve-2026-158270.py` / `evidence/CVE-2026-158270.pcap`（49 帧）
- **CVE-2026-159437**（CVSS 3.1 7.5，CWE-863）：Log Viewer 授权回调只检查 `Auth::check()`，任意已认证
  标准账号可经 `/log-viewer` API 读取 `storage/logs/access.log`，而官方 Docker 部署把 Apache 访问日志写进
  该文件、外部 REST API 接受 `?apitoken=` 查询参数并以 Admin 身份执行。
  → `REPORT-CVE-2026-159437.md` / `poc/cve-2026-159437.py` / `evidence/CVE-2026-159437.pcap`（367 帧）
- **CVE-2026-159435**（CWE-288 认证机制旁路）：未审批 SSO 账号（`is_socialite=1, is_socialite_approved=0`）
  可走标准密码重置流程，`POST /password/reset` 在改密后直接 `guard()->login()` 建立已认证会话，绕过管理员审批。
  → `REPORT-CVE-2026-159435.md` / `poc/cve-2026-159435.py` / `evidence/CVE-2026-159435.pcap`（239 帧）

交付契约与证据：

- `MANIFEST.json` —— 同一合并镜像 digest / 瘦身审计 / tar_sha256 / tar_bytes、4 条 CVE 条目、nonce、PCAP sha256 与帧数
- `REPORT-CVE-2026-158271.md`、`REPORT-CVE-2026-158270.md`、`REPORT-CVE-2026-159437.md`、`REPORT-CVE-2026-159435.md` —— 复现报告
- `poc/cve-2026-158271.py`、`poc/cve-2026-158270.py`、`poc/cve-2026-159437.py`、`poc/cve-2026-159435.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-158271.pcap`、`evidence/CVE-2026-158270.pcap`、`evidence/CVE-2026-159437.pcap`、`evidence/CVE-2026-159435.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-158271-nvd-candidates.md`、`docs/CVE-2026-159437-nvd-candidates.md`、`docs/CVE-2026-159435-nvd-candidates.md` —— 未执行扩展检索的说明

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158271 | PASS | 142 | evidence/CVE-2026-158271.pcap | poc/cve-2026-158271.py | REPORT-CVE-2026-158271.md | rConfig Core 8.3.8 sign-in pages compile server text as Vue templates: stored banner (PATCH /api/settings/banner/1) and unauthenticated /password/reset/<token> both executed injected JS in headless Chromium on /login and /password/reset (data-xss=RV-61544b5070cfb11218f73f1a, script read the page's meta csrf-token and fetched /api/auth/providers?xss=RV-61544b5070cfb11218f73f1a, same-origin fetch observed by the in-container victim browser harness; host-side PCAP carries the PoC's API traffic with the nonce); default-banner control and upstream 8.3.10-template control executed nothing (17/17 checks) |
| CVE-2026-158270 | PASS | 49 | evidence/CVE-2026-158270.pcap | poc/cve-2026-158270.py | REPORT-CVE-2026-158270.md | rConfig Core 8.3.8 SocialiteController::redirect() fetched SAML2 IdP metadata from https://127.0.0.1:8443 with TLS verification disabled: the host's self-signed cert for idp.attacker.test is rejected by a verifying curl (exit 60) yet GET /auth/redirect/saml2 answered HTTP 302 Location=https://idp.attacker.test/sso (SAMLRequest for the attacker IdP, metadata download logged by the lab IdP); upstream 8.3.9 controller control: HTTP 500 and no metadata fetch (9/9 checks) |
| CVE-2026-159437 | PASS | 367 | evidence/CVE-2026-159437.pcap | poc/cve-2026-159437.py | REPORT-CVE-2026-159437.md | rConfig Core 8.3.8: standard user (role User, std-c4e8dc10@lab.test) read the REST API token (6c438201...c510) from storage/logs/access.log through the Log Viewer API (GET /log-viewer/api/files + /log-viewer/api/logs 200, no role check in AppServiceProvider::logViewerAuthCheck) and replayed it as ?apitoken= on /api/v1/users to create and then delete an Admin account (evil-c4e8dc10@lab.test, role Admin, logged in and passed admin-only /api/users) while its own session was refused (403/401) and the Admin-only Log Viewer control flipped 200->403; 22/22 checks |
| CVE-2026-159435 | PASS | 239 | evidence/CVE-2026-159435.pcap | poc/cve-2026-159435.py | REPORT-CVE-2026-159435.md | rConfig Core 8.3.8: an unapproved SSO account (is_socialite=1, is_socialite_approved=0, role User) requested a password reset, POST /password/reset returned 302 /dashboard and the resulting session read GET /api/user/profile 200 (email=sso-9b00ba61@lab.test, is_socialite=1, is_socialite_approved=0) although POST /login with the same credentials is refused by LoginController and the reversible ResetPasswordController is_socialite_approved patch blocks the same flow; 18/18 checks |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像（合并构成）

- 镜像 tag：`rconfig:8.3.8_merged`（digest `sha256:dba009da4e49bf60fa484a4c86a987697c7c7b2c6d3f951034ed59f83ac6eb45`，role=repro）。
  4 条 CVE 的 `verified_on` 都指向该 digest。
- 合并构成（最小合并，不改应用代码，不伪造证据）：
  - 以 base 8.3.8 镜像（含容器内 headless Chromium / Node harness 与 lab IdP `https://127.0.0.1:8443`，
    已做 flatten-export-import 扁平化）为基础；
  - 从 r2 镜像补入它独有的 6 个 lab 支撑文件（与应用代码无关）：
    1. `/usr/local/bin/entrypoint.sh` —— 按官方 `docker/supervisord.conf` 语义把 Apache stdout/stderr
       重定向到 `storage/logs/access.log` / `error.log`（CVE-2026-159437 所需）；
    2. `/opt/rconfig-lab/rconfig.env` —— 增加 `SANCTUM_STATEFUL_DOMAINS`（适配随机宿主端口）；
    3. `/opt/rconfig-lab/cve159437/{AppServiceProvider.orig.php,AppServiceProvider.fixed.php,apply-fix.sh,revert-fix.sh}`
       —— CVE-2026-159437 的可逆对照组补丁材料。
  - 两镜像的 `/var/www/html/rconfig/{app,routes,config,resources,public,storage}`、`/etc/apache2` 等应用文件
    逐一哈希比对一致；r2 瘦身时移除的 Chromium/Node/GCC 未采用（保留 Chromium/Node/IdP 以复现 158271/158270）。
- 瘦身审计：`image.slimming`（profile `repro-rebuild`，由 `slim-audit.sh` 在重新验证之后写入）：
  `before_bytes` 取 base 镜像瘦身前原始构建大小 2,002,084,864 字节（base 镜像自身 flatten-export-import
  瘦身记录），`after_bytes` 为最终合并镜像 `docker image inspect` 实测大小 1,880,725,413 字节；
  合并相对 base 镜像只增加约 44KB，`verified_digest` = 最终 digest。
- 镜像 tar 在交付目录之外（本机为 `/home/wsl/chat/docker_tar/rconfig_8.3.8_merged.tar`），
  sha256/字节数登记在 `MANIFEST.json`（`image.tar_sha256` / `image.tar_bytes`）。

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
python3 -c "import json;m=json.load(open('MANIFEST.json'));print(m['image']['tar_sha256'], m['image']['tar_bytes'], m['image']['digest'])"
sha256sum <外部 tar 目录>/rconfig_8.3.8_merged.tar

# 2) 导入
docker load -i <外部 tar 目录>/rconfig_8.3.8_merged.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':8.3.8_merged$' | head -1); echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"     # 应等于 MANIFEST.json 的 image.digest
```

说明：本地构建标签带一个私有命名空间前缀（见 `docker images` 与 tar 内 RepoTags），`MANIFEST.json` 的
`image.tag` 只记录 `rconfig:8.3.8_merged` 这一段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动（复现环境）

四条 CVE 用同一镜像的**独立干净容器**分别复现；为不把弱口令实验环境暴露到其它接口，只发布到宿主回环：

```bash
docker run -d -p 127.0.0.1::80 --name rconfig-cve-158271 "$IMG"
P=$(docker port rconfig-cve-158271 80/tcp | head -1 | sed 's/.*://'); echo "host port=$P"
```

- `-p 127.0.0.1::80` 由 Docker 分配随机宿主端口且**只绑 `127.0.0.1`**，务必用 `docker port` 现查（下文记为 `<PORT>`）。
- 首次启动约 20–60 秒：入口脚本初始化 MariaDB、跑 90 多个迁移、生成 `APP_KEY`、缓存配置、启动 Apache
  与 lab IdP。用探测轮询就绪（不是固定 sleep）：
  ```bash
  until curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/login" | grep -q 200; do sleep 2; done
  ```
- 访问宿主机映射端口必须加 `--noproxy '*'`（或禁用代理）。

### 默认凭据

| 项 | 值 |
|---|---|
| rConfig 管理员 | `admin@domain.com` / `admin`（上游迁移写入的默认账号，**未改**） |
| MariaDB | 库 `rconfig`，用户 `rconfig` / `rconfig_lab_pw`，仅容器内 `127.0.0.1:3306` |
| Redis | 无密码，仅容器内 `127.0.0.1:6379` |

这些凭据是实验室弱口令，**严禁暴露到公网或不可信网络**（见下"安全声明"）。

### 一键验证

```bash
curl --noproxy '*' -o /dev/null -w '/login=%{http_code}\n' "http://127.0.0.1:$P/login"
curl --noproxy '*' "http://127.0.0.1:$P/api/auth/providers"
#   {"microsoft":false,"okta":false,"google":false,"saml2":true,"saml2_display_name":"Lab IdP"}
curl --noproxy '*' -o /dev/null -w 'anon /log-viewer/api/files=%{http_code}\n' "http://127.0.0.1:$P/log-viewer/api/files"   # 403
curl --noproxy '*' -o /dev/null -w 'anon /api/v1/apitest=%{http_code}\n' "http://127.0.0.1:$P/api/v1/apitest"              # 401
curl --noproxy '*' -s -o /dev/null -D - "http://127.0.0.1:$P/auth/redirect/saml2" | grep -E '^HTTP|^Location'
#   HTTP/1.1 302 Found
#   Location: https://idp.attacker.test/sso?SAMLRequest=...      <- CVE-2026-158270 触发点
```

跑漏洞复现（PoC 会自己 `docker exec` 到容器做可逆对照配置 / 驱动容器内 Chromium / 读 lab IdP 日志）：

```bash
REPRO_NONCE=RV-manualtest01 python3 poc/cve-2026-158271.py --target http://127.0.0.1:$P --container rconfig-cve-158271
REPRO_NONCE=RV-manualtest02 python3 poc/cve-2026-158270.py --target http://127.0.0.1:$P --container rconfig-cve-158271
REPRO_NONCE=RV-manualtest03 python3 poc/cve-2026-159437.py --target http://127.0.0.1:$P --container rconfig-cve-158271
REPRO_NONCE=RV-manualtest04 python3 poc/cve-2026-159435.py --target http://127.0.0.1:$P --container rconfig-cve-158271
```

正式验证（抓包 + nonce 绑定 + 回写 MANIFEST；`<kit>` 指 vul 插件脚本目录，不在交付目录内）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158270.py --target http://127.0.0.1:$P \
    --cve CVE-2026-158270 --project . --capture-port $P --iface lo --force --update-manifest --timeout 200
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159437.py --target http://127.0.0.1:$P \
    --cve CVE-2026-159437 --project . --capture-port $P --iface lo --force --update-manifest --timeout 300
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159435.py --target http://127.0.0.1:$P \
    --cve CVE-2026-159435 --project . --capture-port $P --iface lo --force --update-manifest --timeout 240
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158271.py --target http://127.0.0.1:$P \
    --cve CVE-2026-158271 --project . --capture-port $P --iface lo --force --update-manifest --timeout 400
```

- 因为宿主端口只发布在 `127.0.0.1`，抓包在 `lo` 上按 `tcp port <PORT>` 过滤；PoC 的每个 HTTP 请求都带
  `X-Repro-Nonce` 头，PCAP 原始字节可检索本次 nonce。
- CVE-2026-158271 的受害者 Chromium 在容器内回环访问 Apache（`http://127.0.0.1`），其 beacon 不经过宿主网卡，
  由容器内 harness 断言；宿主 PCAP 记录 PoC 自身的 API 请求（含 nonce）。
- PoC 的 `--container` 默认会按宿主端口从 `docker ps --filter publish=<PORT>` 自动发现容器名；也可显式指定。
- 归档 PCAP 已存在时需 `--force` 覆盖；`--nonce` 可显式复用原 nonce。

## 已知现象（不是坏的）

- **启动慢**：首次启动要跑完所有迁移（约 20–60 秒），期间 `/login` 可能是 500/连接失败，属正常。
- **Apache 启动日志里的 `AH00558: Could not reliably determine the server's fully qualified domain name`**：
  无害警告。
- **`Login | rConfigV8 Core - NCM` 标题被 SPA 路由接管**：页面挂载后 `document.title` 会变成路由标题，
  所以 158271 PoC 用 `document.documentElement.dataset.xss` 与浏览器请求（beacon）做判定，不看 `title`。
- **SAML2 metadata 被 Laravel Cache 缓存**（`Cache::forever`）：手动复现 `GET /auth/redirect/saml2`
  连续两次只有第一次会真的访问 metadata 主机。158270 PoC 每次触发前都会 `php artisan cache:clear`。
- **随机端口与 Sanctum stateful 源**：`/opt/rconfig-lab/rconfig.env` 设置
  `SANCTUM_STATEFUL_DOMAINS="localhost,localhost:*,127.0.0.1,127.0.0.1:*,::1"`，因为 Sanctum 的
  stateful 判定按 `host:port` 匹配，而 lab 用随机宿主端口发布 80。
- **Log Viewer 的签名下载接口**在随机端口下会 403（`APP_URL=http://localhost` 与访问 host:port 不一致）；
  取日志请用 `/log-viewer/api/logs` JSON 接口。
- **Apache 访问日志**在 `storage/logs/access.log`（root 0644，www-data 可读），与官方
  `docker/supervisord.conf` 的 `[program:apache2]` 行为一致。
- **lab 邮箱 sink（CVE-2026-159435）**：PoC 在容器内起 `127.0.0.1:1025` 的 SMTP sink（邮件落
  `/var/log/labmail/*.eml`）并把 `settings.mail_host/port` 指过去，代表攻击者自己的收件箱。该改动只在容器内。
- **不挂卷**：容器重建 = 数据重置（DB 在容器内）。这是刻意为之，保证每次启动都是干净可复现状态。

## 安全声明

- 镜像内含**弱默认口令**（`admin@domain.com` / `admin`）、HTTP 明文管理面、以及一个**自签证书的假 IdP
  服务**（`https://127.0.0.1:8443`）与一个可被 PoC 调用的 headless 浏览器。
- 启动示例使用 `-p 127.0.0.1::80` 只绑回环；若改用 `-P` 或 `-p 80:80`，端口会发布到宿主**所有**接口：
  只在本机/隔离实验网使用，**严禁暴露公网或不可信网络**。
- 容器内没有开启额外特权；`apply-fix.sh` / `revert-fix.sh` 会改写容器内的应用文件（仅容器内，用于对照组），
  PoC 结束时自动还原并校验恢复（159435 还校验 sha256 逐字节一致）。

## 本环境不展示什么（边界）

- 镜像只有 **8.3.8 受影响版本**；修复对照是**同一容器内**套用的可逆补丁/上游文件：
  - 158270：上游 core-8.3.9 `SocialiteController.php`（`/opt/rconfig-lab/fixed/`）；
  - 158271：上游 core-8.3.10 两个 blade 模板（`/opt/rconfig-lab/fixed/`）；
  - 159437：Log Viewer 改 Admin-only 的 `AppServiceProvider.fixed.php`（`/opt/rconfig-lab/cve159437/`）；
  - 159435：PoC 临时给 `ResetPasswordController.php` 加 `is_socialite_approved` 检查并还原。
  不是独立的 8.3.9 / 8.3.10 / 8.3.11 镜像。
- CVE-2026-158270 只验证到"metadata 在 TLS 校验被禁用的通道上被取信 → 重定向到攻击者 IdP 端点"，
  **没有**完成"伪造签名 SAML 断言 → 以 SSO 关联账号登录"的端到端链路。详见 `REPORT-CVE-2026-158270.md`。
- CVE-2026-158271 只验证到"注入脚本在 rConfig 源执行，读取该页 CSRF token 并发起同源请求"，
  **没有**模拟受害者输入真实口令后外带凭据的完整链条。详见 `REPORT-CVE-2026-158271.md`。
- CVE-2026-159435：lab 的 IdP 只是 SAML 元数据主机，不签发真实 SAML 断言；「未审批 SSO 账号」前置状态由 PoC
  直接写入 `users` 表（与 `Saml2Auth::register()` 的 `updateOrCreate` 结果一致），其余全部通过真实 HTTP 交互。
- 未覆盖 rConfig Pro（闭源，无法搭建）；未做 NVD / CVE.org 扩展检索（本轮为多 CVE 种子/固定队列，见 `docs/`）。
- 合并交付说明：两条 PoC 做了最小、可审计的修正——159435 `ensure_sink()` 的 `pgrep -f` 自匹配缺陷改为
  `pgrep -f '[l]ab-smtp-sink.py'`（否则会误报 sink 已运行）；158271 的 PASS 说明文字把"PCAP 中看到 beacon"
  改为"容器内浏览器 harness 观察到 beacon；宿主 PCAP 携带带 nonce 的 PoC API 流量"（因合并验证只绑回环）。
  应用代码与漏洞机理未改动。
- 构建材料（Dockerfile、入口脚本、harness、lab 脚本、源码 tar）在 `clean-delivery.sh` 归档到兄弟目录
  `rconfig_8.3.8_build/`，不在交付目录内。

## 证据目录结构

```
poc/cve-2026-158271.py          存储型 + 反射型 Vue 模板注入 XSS 的 PoC（17 项断言）
poc/cve-2026-158270.py          SAML2 metadata TLS 校验缺失的 PoC（9 项断言）
poc/cve-2026-159437.py          Log Viewer 缺授权 → 读 token → 建/删管理员的 PoC（22 项断言）
poc/cve-2026-159435.py          未审批 SSO 账号经密码重置建会话的 PoC（18 项断言）
evidence/CVE-2026-158271.pcap   142 帧（lo，tcp port 32820，127.0.0.1 随机端口）
evidence/CVE-2026-158270.pcap   49 帧（lo，tcp port 32817）
evidence/CVE-2026-159437.pcap   367 帧（lo，tcp port 32818）
evidence/CVE-2026-159435.pcap   239 帧（lo，tcp port 32819）
evidence/SHA256SUMS             4 份 pcap 的 sha256
evidence/MAP.tsv                抓包溯源（iface/filter/时间/帧数/sha256/nonce）
docs/CVE-2026-158271-nvd-candidates.md   未扩展检索的原因说明
docs/CVE-2026-159437-nvd-candidates.md   未扩展检索的原因说明
docs/CVE-2026-159435-nvd-candidates.md   未扩展检索的原因说明
```
