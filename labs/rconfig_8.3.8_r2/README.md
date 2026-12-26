# rConfig Core 8.3.8 —— 复现镜像 + CVE-2026-159437 / CVE-2026-159435 复现交付

本目录是交付根目录，包含一个自包含的 **rConfig Core 8.3.8 复现镜像**（`role=repro`，同一镜像 digest）
与两条漏洞的复现三件套（PoC / PCAP / 报告）：

| 容器端口 | 内容 |
|---|---|
| `80`（宿主随机映射，`docker port` 现查） | Apache 2.4 + PHP 8.5.14 运行 **rConfig Core 8.3.8**（上游 release tag `core-8.3.8`，Laravel 13 + Vue 3），文档根 `/var/www/html/rconfig/public` |
| `3306`（容器内 `127.0.0.1`） | MariaDB；启动时自动迁移并写入默认管理员与默认 banner |
| `6379`（容器内 `127.0.0.1`） | Redis（predis；漏洞路径不依赖它，SESSION/CACHE 用 file 驱动） |
| `storage/logs/access.log` | Apache 访问日志（入口脚本按官方 `docker/supervisord.conf` 的语义把 Apache stdout 重定向到此文件，Log Viewer 可读） |
| `/opt/rconfig-lab/cve159437/` + `apply-fix.sh` / `revert-fix.sh` | CVE-2026-159437 对照组：可逆地把 Log Viewer 改成 Admin-only（`AppServiceProvider::logViewerAuthCheck()`） |

两条漏洞（均在**同一镜像 digest** 上验证，结论均为 PASS）：

- **CVE-2026-159437**（CVSS 3.1 7.5，CWE-863）：Log Viewer 授权回调只检查 `Auth::check()`，任意已认证
  标准账号（role `User`）都能经 `/log-viewer` 的 API 读取 `storage/logs/access.log`；官方 Docker 部署把
  Apache 访问日志写进该文件，而外部 REST API 接受 `?apitoken=` 查询参数并以 Admin 身份执行——标准用户
  因此可读出日志里的 REST API token，再重放它创建/删除管理员账号。
  → `REPORT-CVE-2026-159437.md` / `poc/cve-2026-159437.py` / `evidence/CVE-2026-159437.pcap`
- **CVE-2026-159435**（CWE-288 认证机制旁路）：未审批的 SSO 账号
  （`is_socialite=1, is_socialite_approved=0`）可以走标准密码重置流程，`POST /password/reset`
  在改密后直接 `guard()->login()` 建立已认证会话，绕过管理员审批。
  → `REPORT-CVE-2026-159435.md` / `poc/cve-2026-159435.py` / `evidence/CVE-2026-159435.pcap`

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest / 瘦身审计 / tar_sha256 / tar_bytes、两条漏洞条目、nonce、PCAP sha256 与帧数
- `REPORT-CVE-2026-159437.md`、`REPORT-CVE-2026-159435.md` —— 复现报告（PCAP 逐请求摘要、对照表、边界）
- `poc/cve-2026-159437.py` —— CVE-2026-159437 独立 PoC（22 项断言，末行 `REPRO_VERDICT:`）
- `poc/cve-2026-159435.py` —— CVE-2026-159435 独立 PoC（18 项断言，末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-159437.pcap`、`evidence/CVE-2026-159435.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-159437-nvd-candidates.md`、`docs/CVE-2026-159435-nvd-candidates.md` —— 说明为固定队列、未执行扩展检索

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159437 | PASS | 358 | evidence/CVE-2026-159437.pcap | poc/cve-2026-159437.py | REPORT-CVE-2026-159437.md | rConfig Core 8.3.8: standard user (role User, std-67f57d8e@lab.test) read the REST API token (280a6c88...5e58) from storage/logs/access.log through the Log Viewer API (GET /log-viewer/api/files + /log-viewer/api/logs 200, no role check in AppServiceProvider::logViewerAuthCheck) and replayed it as ?apitoken= on /api/v1/users to create and then delete an Admin account (evil-67f57d8e@lab.test, role Admin, logged in and passed admin-only /api/users) while its own session was refused (403/401) and the Admin-only Log Viewer control flipped 200->403; 22/22 checks |
| CVE-2026-159435 | PASS | 238 | evidence/CVE-2026-159435.pcap | poc/cve-2026-159435.py | REPORT-CVE-2026-159435.md | rConfig Core 8.3.8: an unapproved SSO account (is_socialite=1, is_socialite_approved=0, role User) requested a password reset, POST /password/reset returned 302 /dashboard and the resulting session read GET /api/user/profile 200 (email=sso-cf398e24@lab.test, is_socialite=1, is_socialite_approved=0) although POST /login with the same credentials is refused by LoginController and the reversible ResetPasswordController is_socialite_approved patch blocks the same flow; 18/18 checks |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 镜像 tag：`rconfig:8.3.8_r2`（digest `sha256:6fdef326b097f8ab533118c20b81dc64d831045e42d2d28d08ffc7c02ef97164`，role=repro）。
  两条 CVE 使用**同一镜像 ID**（同一 digest）：CVE-2026-159437 与 CVE-2026-159435 的验证都指向该 digest。
- 镜像内容：rConfig Core 8.3.8 的 php:apache 应用树 + 容器内 MariaDB/Redis + lab 启动脚本，入口为
  `/usr/local/bin/entrypoint.sh`；首次启动会跑全部迁移（约 20–60 秒）。
- 瘦身：`repro-rebuild`，1880681607 → 1196883381 字节（export/import 扁平化、移除 headless Chromium/Node 实验件、
  移除 gcc 工具链与头文件源码、移除 doc/man/locale、清 apt 缓存；详见 `MANIFEST.json` 的 `image.slimming`）。
- 镜像 tar 在交付目录之外（本机为 `/home/wsl/chat/docker_tar/rconfig_8.3.8_r2.tar`），
  sha256/字节数登记在 `MANIFEST.json`（`image.tar_sha256` / `image.tar_bytes`）。

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
python3 -c "import json;m=json.load(open('MANIFEST.json'));print(m['image']['tar_sha256'], m['image']['tar_bytes'], m['image']['digest'])"
sha256sum <外部 tar 目录>/*.tar | grep <tar_sha256>

# 2) 导入
docker load -i <外部 tar 目录>/rconfig_8.3.8_r2.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':8.3.8_r2$' | head -1); echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"     # 应等于 MANIFEST.json 的 image.digest
```

说明：本地构建标签带一个私有命名空间前缀（见 `docker images` 与 tar 内 RepoTags），`MANIFEST.json` 的
`image.tag` 只记录 `rconfig:8.3.8_r2` 这一段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动（复现环境）

两条 CVE 可用同一镜像的独立容器分别复现。

### CVE-2026-159437（Log Viewer 缺授权）

```bash
docker run -d -p 127.0.0.1::80 --name rconfig-cve-159437 "$IMG"
P=$(docker port rconfig-cve-159437 80 | head -1 | sed 's/.*://'); echo "host port=$P"
```

- 只把容器 80 发布到宿主 `127.0.0.1`（`-p 127.0.0.1::80` 随机端口）；用 `docker port` 现查。
- 访问宿主机映射端口必须加 `--noproxy '*'`（或禁用代理）。
- 首次启动约 20–60 秒：入口脚本初始化 MariaDB、跑全部迁移、生成 `APP_KEY`、缓存配置、启动 Apache。
  用探测轮询就绪（不是固定 sleep）：
  ```bash
  until curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "http://127.0.0.1:$P/login" | grep -q 200; do sleep 2; done
  ```

### CVE-2026-159435（ResetPasswordController 认证绕过）

```bash
docker run -d --name rconfig-159435 -P rconfig:8.3.8_r2
P=$(docker port rconfig-159435 80/tcp | head -1 | sed 's/.*://'); echo "host port: $P"
curl --noproxy '*' -s -o /dev/null -w 'login=%{http_code}\n' "http://127.0.0.1:$P/login"
```

- 也可用 `-p 127.0.0.1::80` 只绑回环（作用同 `-P`，但发布范围更窄；默认 `-P` 会发布到宿主所有接口）。
- 首次启动要跑完全部迁移（约 20–60 秒），期间 `/login` 可能 500 或连接失败，属正常。
- PoC 需要 `docker exec` 进入同名容器做可逆的对照配置（邮箱 sink、未审批 SSO 账号、修复对照补丁与还原），
  容器名可自动从发布端口发现，或用 `--container <name>` 指定。

### 默认凭据

| 项 | 值 |
|---|---|
| rConfig 管理员 | `admin@domain.com` / `admin`（上游迁移写入的默认账号，**未改**） |
| MariaDB | 库 `rconfig`，用户 `rconfig` / `rconfig_lab_pw`，仅容器内 `127.0.0.1:3306` |
| Redis | 无密码，仅容器内 `127.0.0.1:6379` |

这些是实验室弱口令，**严禁暴露到公网或不可信网络**（见下"安全声明"）。

### 一键验证

#### CVE-2026-159437

```bash
curl --noproxy '*' -o /dev/null -w '/login=%{http_code}\n' "http://127.0.0.1:$P/login"
curl --noproxy '*' -o /dev/null -w 'anon /log-viewer/api/files=%{http_code}\n' "http://127.0.0.1:$P/log-viewer/api/files"
#   403 —— 匿名被拒
curl --noproxy '*' -o /dev/null -w 'anon /api/v1/apitest=%{http_code}\n' "http://127.0.0.1:$P/api/v1/apitest"
#   401 —— 无 token 被拒
```

跑漏洞复现（PoC 需要能 `docker exec` 到容器做可逆对照补丁）：

```bash
REPRO_NONCE=RV-manualtest01 python3 poc/cve-2026-159437.py --target http://127.0.0.1:$P
```

正式验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash scripts/repro-verify.sh poc/cve-2026-159437.py --target http://127.0.0.1:$P \
    --cve CVE-2026-159437 --project . --capture-port $P --update-manifest --timeout 300
bash scripts/repro-verify.sh poc/cve-2026-159437.py --target http://127.0.0.1:$P \
    --cve CVE-2026-159437 --project . --nonce RV-a4394783fdad33ff4779e357 \
    --pcap evidence/CVE-2026-159437.pcap --update-manifest --timeout 300   # 用已归档 pcap 复核
```

（`scripts/` 指 vul kit 的脚本目录，不在交付目录内。）

#### CVE-2026-159435

```bash
REPRO_NONCE=RV-manualtest01 python3 poc/cve-2026-159435.py \
    --target http://127.0.0.1:$P --container rconfig-159435
```

正式验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159435.py --target http://127.0.0.1:$P \
    --cve CVE-2026-159435 --project . --capture-port $P --force --update-manifest --timeout 240
# 末行：REPRO_VERIFY: PASS（18/18 checks）
```

收尾：`docker rm -f rconfig-159435`（CVE-2026-159437 容器用完 `docker rm -f rconfig-cve-159437`）。

（`<kit>` 指 vul 插件脚本目录，不在交付目录内。）

## 已知现象（不是坏的）

- **启动慢**：首次启动要跑完全部迁移（约 20–60 秒），期间 `/login` 可能 500/连接失败，属正常。
- **随机端口与 Sanctum stateful 源**：lab 镜像的 `.env` 模板（`/opt/rconfig-lab/rconfig.env`）设置
  `SANCTUM_STATEFUL_DOMAINS="localhost,localhost:*,127.0.0.1,127.0.0.1:*,::1"`，因为 Sanctum 的
  stateful 判定按 `host:port` 匹配，而 lab 用随机宿主端口发布 80（生产 80/443 不需要）。否则
  `/log-viewer/api/*` 会对同源请求也返回 403；`/api/user/profile` 等 `auth:api`（sanctum guard）
  接口在随机宿主端口下也能用 web 会话访问。
- **Log Viewer 的签名下载接口**（`/log-viewer/api/files/{id}/download/request` → 签名 URL）在随机端口下
  会 403（`APP_URL=http://localhost` 与访问 host:port 不一致）；取日志请用 `/log-viewer/api/logs` JSON 接口。
- **Apache 访问日志**在 `storage/logs/access.log`（root 0644，www-data 可读），与官方
  `docker/supervisord.conf` 的 `[program:apache2]` 行为一致；`error.log` 里 `AH00558` 之类警告无害。
- **lab 邮箱 sink（CVE-2026-159435）**：镜像原 `settings` 表的邮件主机 `devmailer.rconfig.com:1025` 不可达；
  PoC 在容器内起 `127.0.0.1:1025` 的 SMTP sink（邮件落 `/var/log/labmail/*.eml`）并把 `settings.mail_host/port`
  指过去，代表攻击者自己的收件箱。该改动只在容器内。
- **不挂卷**：容器重建 = 数据重置（DB 在容器内）。这是刻意为之，保证每次启动都是干净可复现状态。

## 安全声明

- 镜像内含**弱默认口令**（`admin@domain.com` / `admin`）、HTTP 明文管理面：只在本机/隔离实验网使用，
  **严禁暴露公网或不可信网络**（默认 `-P` 会发布到宿主所有接口）。
- 容器内没有开启额外特权；CVE-2026-159437 的 `apply-fix.sh` / `revert-fix.sh` 会改写容器内的 1 个应用文件
  （`AppServiceProvider.php`，仅容器内，用于对照组），PoC 结束时自动还原；CVE-2026-159435 的修复对照会
  **临时**改写容器内 1 个应用文件（`ResetPasswordController.php`，仅容器内），结束时自动还原并校验 sha256。

## 本环境不展示什么（边界）

- 镜像只有 **8.3.8 受影响版本**；官方 8.3.11 / 8.4.1 修复代码在公开仓库不可得（tag 最高 `core-8.3.10`，
  且相关文件与 8.3.8 逐字节一致），因此两条 CVE 的修复对照都是**容器内可逆补丁**
  （CVE-2026-159437：Log Viewer 需 `isAdmin()`；CVE-2026-159435：`ResetPasswordController` 的
  `is_socialite_approved` 检查）。
- 未覆盖 rConfig **Pro**（闭源，无法搭建）；未做 NVD / CVE.org 扩展检索（固定队列单条，见 `docs/`）。
- CVE-2026-159435：lab 的 IdP 只是 SAML 元数据主机，不签发真实 SAML 断言；「未审批 SSO 账号」前置状态由 PoC
  直接写入 `users` 表（与 `Saml2Auth::register()` 的 `updateOrCreate` 结果一致），其余全部通过真实 HTTP 交互。
- 构建材料（Dockerfile、入口脚本、对照补丁）在 `clean-delivery.sh` 归档到兄弟目录
  `rconfig_8.3.8_r2_build/`，不在交付目录内。

## 证据目录结构

```
poc/cve-2026-159437.py                   Log Viewer 缺授权 → 读 token → 建/删管理员 的 PoC（22 项断言）
poc/cve-2026-159435.py                   未审批 SSO 账号经密码重置建会话 的 PoC（18 项断言）
evidence/CVE-2026-159437.pcap            358 帧（任意接口，宿主端口 32800，any，tcp port 32800）
evidence/CVE-2026-159435.pcap            238 帧（any，tcp port 32802，nonce RV-8556a4111fd589cc678a7a5a）
evidence/SHA256SUMS                      两份 pcap 的 sha256
evidence/MAP.tsv                         抓包溯源（iface/filter/时间/帧数/sha256/nonce）
docs/CVE-2026-159437-nvd-candidates.md   未扩展检索的原因说明
docs/CVE-2026-159435-nvd-candidates.md   未扩展检索的原因说明
```
