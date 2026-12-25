# rConfig Core 8.3.8 —— 复现镜像 + CVE-2026-158271 / CVE-2026-158270 复现交付

本目录是交付根目录，包含一个自包含的 **rConfig Core 8.3.8 复现镜像**（`role=repro`）与两条漏洞复现三件套
（PoC / PCAP / 报告）：

| 容器端口 | 内容 |
|---|---|
| `80`（宿主随机映射，`docker port` 现查） | Apache 2.4 + PHP 8.5.14 运行 **rConfig Core 8.3.8**（上游 release tag `core-8.3.8`，Laravel 13 + Vue 3），文档根 `/var/www/html/rconfig/public` |
| `3306`（容器内 `127.0.0.1`） | MariaDB；启动时自动迁移并写入默认管理员与默认 banner |
| `6379`（容器内 `127.0.0.1`） | Redis（predis；登录/横幅/SSO 路径不依赖它，SESSION/CACHE 用 file 驱动） |
| `https://127.0.0.1:8443` | 攻击者 IdP metadata 主机（自签证书 `idp.attacker.test`），CVE-2026-158270 用 |
| `/usr/bin/chromium` + `/opt/rconfig-lab/harness/xss_browser.js` | 容器内 headless Chromium（puppeteer-core）扮演受害者浏览器，CVE-2026-158271 用 |
| `/opt/rconfig-lab/{fixed,orig}` + `apply-fix.sh` / `revert-fix.sh` | 对照组：可逆地套用上游修复文件（core-8.3.9 / core-8.3.10） |

- **CVE-2026-158271**（CVSS 3.1 9.3，CWE-1336）：登录页把服务端文本当 Vue 模板编译——已认证用户经
  `PATCH /api/settings/banner/1` 存 `{{ … }}` 表达式；未认证攻击者可用 `/password/reset/<token>` 链接注入；
  上游 core-8.3.10 修复（`v-pre` + 静态 `token` 属性）。
  → `REPORT-CVE-2026-158271.md` / `poc/cve-2026-158271.py` / `evidence/CVE-2026-158271.pcap`
- **CVE-2026-158270**（CVSS 3.1 7.4，CWE-295）：`SocialiteController::redirect()` 用
  `new Client(['verify' => false])` 下载 SAML2 IdP metadata；上游 core-8.3.9 修复。
  → `REPORT-CVE-2026-158270.md` / `poc/cve-2026-158270.py` / `evidence/CVE-2026-158270.pcap`

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest / tar_sha256 / tar_bytes、两条 CVE 条目、nonce、PCAP sha256 与帧数
- `REPORT-CVE-2026-158271.md`、`REPORT-CVE-2026-158270.md` —— 复现报告（PCAP 逐帧摘要、对照表、边界）
- `poc/cve-2026-158271.py`、`poc/cve-2026-158270.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-158271.pcap`、`evidence/CVE-2026-158270.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-158271-nvd-candidates.md` —— 说明本轮为多 CVE 种子、未执行扩展检索

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158271 | PASS | 2030 | evidence/CVE-2026-158271.pcap | poc/cve-2026-158271.py | REPORT-CVE-2026-158271.md | rConfig Core 8.3.8 sign-in pages compile server text as Vue templates: stored banner (PATCH /api/settings/banner/1) and unauthenticated /password/reset/<token> both executed injected JS in headless Chromium on /login and /password/reset (data-xss=RV-61544b5070cfb11218f73f1a, script read the page's meta csrf-token and fetched /api/auth/providers?xss=RV-61544b5070cfb11218f73f1a, same-origin fetch seen in the PCAP); default-banner control and upstream 8.3.10-template control executed nothing (17/17 checks) |
| CVE-2026-158270 | PASS | 36 | evidence/CVE-2026-158270.pcap | poc/cve-2026-158270.py | REPORT-CVE-2026-158270.md | rConfig Core 8.3.8 SocialiteController::redirect() fetched SAML2 IdP metadata from https://127.0.0.1:8443 with TLS verification disabled: the host's self-signed cert for idp.attacker.test is rejected by a verifying curl (exit 60) yet GET /auth/redirect/saml2 answered HTTP 302 Location=https://idp.attacker.test/sso (SAMLRequest for the attacker IdP, metadata download logged by the lab IdP); upstream 8.3.9 controller control: HTTP 500 and no metadata fetch (9/9 checks) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));print(m['image']['tar_sha256'], m['image']['tar_bytes'], m['image']['digest'])"

# 2) 导入
docker load -i rconfig_8.3.8.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'rconfig:8.3.8$' | head -1); echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"     # 应等于 MANIFEST.json 的 image.digest
```

说明：本地构建标签带一个私有命名空间前缀（见 `docker images` 与 tar 内 RepoTags），`MANIFEST.json` 的
`image.tag` 只记录 `rconfig:8.3.8` 这一段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动（复现环境）

```bash
docker run -dP --name rconfig-cve-158271 "$IMG"
P=$(docker port rconfig-cve-158271 80 | head -1 | sed 's/.*://'); echo "host port=$P"
```

- `-P` 每次重建容器都会分配**不同**的宿主端口，务必用 `docker port` 现查（下文记为 `<PORT>`）。
- 首次启动约 30–60 秒：入口脚本初始化 MariaDB、跑 90 多个迁移、生成 `APP_KEY`、缓存配置、启动 Apache
  与 lab IdP。用下面的探测轮询就绪（不是固定 sleep）：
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
curl --noproxy '*' "http://127.0.0.1:$P/login" | grep -o 'login-component[^>]*' | head -1   # Vue 登录页
curl --noproxy '*' "http://127.0.0.1:$P/api/auth/providers"
#   {"microsoft":false,"okta":false,"google":false,"saml2":true,"saml2_display_name":"Lab IdP"}
curl --noproxy '*' -s -o /dev/null -D - "http://127.0.0.1:$P/auth/redirect/saml2" | grep -E '^HTTP|^Location'
#   HTTP/1.1 302 Found
#   Location: https://idp.attacker.test/sso?SAMLRequest=...      <- CVE-2026-158270 触发点
```

跑漏洞复现（PoC 会自己驱动容器内 Chromium / 读取 lab IdP 日志，需要能 `docker exec` 到容器）：

```bash
REPRO_NONCE=RV-manualtest01 python3 poc/cve-2026-158271.py --target http://127.0.0.1:$P
REPRO_NONCE=RV-manualtest02 python3 poc/cve-2026-158270.py --target http://127.0.0.1:$P
```

正式验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash scripts/repro-verify.sh poc/cve-2026-158271.py --target http://127.0.0.1:$P \
    --cve CVE-2026-158271 --project . --capture-port $P --update-manifest --timeout 300
bash scripts/repro-verify.sh poc/cve-2026-158270.py --target http://127.0.0.1:$P \
    --cve CVE-2026-158270 --project . --capture-port $P --update-manifest --timeout 200
```

（`scripts/` 指 vul kit 的脚本目录，不在交付目录内；`evidence/*.pcap` 已归档，也可用
`repro-verify.sh ... --pcap evidence/CVE-2026-158271.pcap --nonce <MANIFEST 里的 nonce>` 只复核不重跑。）

PoC 的 `--container` 默认会按宿主端口从 `docker ps --filter publish=<PORT>` 自动发现容器名；
也可以用 `--container <name>` 显式指定。

## 已知现象（不是坏的）

- **启动慢**：首次启动要跑完所有迁移（约 30–60 秒），期间 `/login` 可能是 500/连接失败，属正常。
- **Apache 启动日志里的 `AH00558: Could not reliably determine the server's fully qualified domain name`**：
  无害警告。
- **`Login | rConfigV8 Core - NCM` 标题被 SPA 路由接管**：页面挂载后 `document.title` 会变成路由标题，
  所以 PoC 用 `document.documentElement.dataset.xss` 与网络请求（beacon）做判定，不看 `title`。
- **登录页/重置页的 `vue_mounted` 需要等 `window.vueApp`**：PoC 里用 `waitForFunction` 轮询，
  最多 20 秒；机器慢时可加 `--wait`（PoC 里是固定参数，改 `--timeout` 更实际）。
- **SAML2 metadata 被 Laravel Cache 缓存**（`Cache::forever`）：手动复现 `GET /auth/redirect/saml2`
  连续两次只有第一次会真的访问 metadata 主机。PoC 每次触发前都会 `php artisan cache:clear`。
- **不挂卷**：容器重建 = 数据重置（DB 在容器内）。这是刻意为之，保证每次启动都是干净可复现状态。
- **没有 Redis 密码 / 数据库口令是固定的实验室值**（见"默认凭据"）。

## 安全声明

- 镜像内含**弱默认口令**（`admin@domain.com` / `admin`）、HTTP 明文管理面、以及一个**自签证书的假 IdP
  服务**（`https://127.0.0.1:8443`）与一个可被 PoC 调用的 headless 浏览器。
- `docker run -P` 会把 80 端口发布到宿主**所有**接口：只在本机/隔离实验网使用，**严禁暴露公网或不可信网络**。
- 容器内没有开启额外特权；`apply-fix.sh` / `revert-fix.sh` 会改写容器内的 3 个应用文件
  （仅容器内，用于对照组），PoC 结束时自动还原。

## 本环境不展示什么（边界）

- 镜像只有 **8.3.8 受影响版本**；修复对照是**同一容器内**套用上游 core-8.3.9（`SocialiteController.php`）
  和 core-8.3.10（两个 blade）文件（`/opt/rconfig-lab/fixed/`，`apply-fix.sh` / `revert-fix.sh` 可逆），
  不是独立的 8.3.9 / 8.3.10 镜像。
- CVE-2026-158270 只验证到"metadata 在 TLS 校验被禁用的通道上被取信 → 重定向到攻击者 IdP 端点"，
  **没有**完成"伪造签名 SAML 断言 → 以 SSO 关联账号（含管理员）登录"的端到端链路（镜像默认库中没有
  SSO 关联账号）。详见 `REPORT-CVE-2026-158270.md` §2/§7。
- CVE-2026-158271 只验证到"注入脚本在 rConfig 源执行，读取该页 CSRF token 并发起同源请求"，
  **没有**模拟受害者输入真实口令后外带凭据的完整链条。详见 `REPORT-CVE-2026-158271.md` §7。
- 未覆盖 rConfig Pro（闭源，无法搭建）；未做 NVD / CVE.org 扩展检索（本轮为多 CVE 种子，见 `docs/`）。
- 构建材料（Dockerfile、入口脚本、harness、lab 脚本、源码 tar）在 `clean-delivery.sh` 归档到兄弟目录
  `rconfig_8.3.8_build/`，不在交付目录内。

## 证据目录结构

```
poc/cve-2026-158271.py          存储型 + 反射型 Vue 模板注入 XSS 的 PoC（17 项断言）
poc/cve-2026-158270.py          SAML2 metadata TLS 校验缺失的 PoC（9 项断言）
evidence/CVE-2026-158271.pcap   2030 帧（宿主端口 33066，any，tcp port 33066）
evidence/CVE-2026-158270.pcap   36 帧（同上抓包窗口）
evidence/SHA256SUMS             两份 pcap 的 sha256
evidence/MAP.tsv                抓包溯源（iface/filter/时间/帧数/sha256/nonce）
docs/CVE-2026-158271-nvd-candidates.md   未扩展检索的原因说明
```
