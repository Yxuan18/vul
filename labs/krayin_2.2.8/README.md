# Krayin CRM 2.2.8 漏洞复现环境（CVE-2026-162062）

本目录是 **Krayin CRM（`krayin/laravel-crm` v2.2.8，受影响版本 < 2.2.9）** 的可复现 Docker 环境与
漏洞复现交付。应用代码来自 GitHub 源码 git tag `v2.2.8` 的 tarball，**未修改**，不含修复 commit
`0720e707dbb8126e8964a77ebf359986cf1b7192`。每条漏洞的结论见 `REPORT-CVE-<id>.md`；本 README 只做
使用说明与索引。

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 tag/digest、外部 tar 的 `tar_sha256`/`tar_bytes`、瘦身审计、CVE 条目）
- `poc/cve-2026-162062.py` —— 单文件 PoC（仅标准库，`python3` 直接运行；内置实验 SMTP 收信桩）
- `evidence/CVE-2026-162062.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 抓包证据
- `REPORT-CVE-2026-162062.md` —— 复现报告

## 获取镜像（外部 tar）

镜像 tar **不随本目录交付**，由交付人放在外部 tar 目录（本流水线为 `<base>/docker_tar`，默认回退为
sibling `<项目>_artifacts/`）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准
（不要依赖 `.tar.sha256` 伴生文件）。

```bash
# 在外部 tar 目录里按 MANIFEST 的 sha256/字节数找到对应 tar 并导入
sha256sum *.tar            # 与 MANIFEST.json 的 image.tar_sha256 对比
docker load -i <匹配的tar文件>
docker images | grep 'krayin'        # 得到镜像名（tag 为 krayin:2.2.8，含镜像前缀命名空间）
```

- 镜像 tag：`krayin:2.2.8`（实际本地引用带镜像前缀命名空间，自行 `docker images` 查全名）
- 镜像 digest（ID）：`sha256:d9951b81d05b0899fbe1f558a2aa1cb7c29cf753715709d7419716726020fcf0`
- 镜像体积：1.37 GB（1365773218 bytes）

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许破坏性优化，最终镜像已重新验证）
- `before_bytes`：1884213801（1.88 GB，未瘦身基线：apt recommends 全量 + 编译头文件/文档保留 +
  composer dev 依赖 + tests/.github 等开发文件）
- `after_bytes`：1365773218（1.37 GB）
- methods：`apt-no-install-recommends-with-dev-purge, same-layer-apt-doc-locale-cleanup,
  composer-no-dev-and-no-scripts, drop-tests-github-dev-files, keep-composer-cache-out,
  innodb-buffer-pool-64M-log-file-8M`
- `verified_digest` = 最终镜像 digest（瘦身后重新跑 `repro-verify` 并写入 `verified_on`）

## 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'krayin:2.2.8$' | head -1)
docker run -d --name krayin-2.2.8-lab -p 127.0.0.1:18080:80 "$IMG"
for i in $(seq 1 40); do curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' \
    http://127.0.0.1:18080/admin/login | grep -q 200 && break; sleep 2; done
curl --noproxy '*' -s http://127.0.0.1:18080/admin/login | grep -o '<title>[^<]*</title>'   # <title>Sign In</title>
```

- 容器**单容器全栈**：Apache 2.4 + PHP 8.3（mod_php）+ 本地 MariaDB 10.11（`bind-address=127.0.0.1`），
  构建期已完成 `php artisan krayin-crm:install`（migrate + seed + 发布资产 + storage:link）。
- `-p 127.0.0.1:18080:80` 只绑本机回环（报告与 PoC 均假定宿主端口 18080；也可换成任意空闲端口，
  但 `APP_URL` 为 `http://127.0.0.1:18080`，PoC 的 `--target` 要传入实际地址）。
- 首次启动约 5–15 秒就绪；`docker ps` 的 `healthy` 或 `GET /admin/login` 200 即就绪。
- 不需要任何挂载；数据库、会话、日志都在容器内，删容器即回到干净安装态。
- 无需外网。

## 默认凭据

- 后台管理员（super admin，Krayin `UserSeeder` 默认）：`admin@example.com` / `admin123`，
  登录地址 `http://127.0.0.1:18080/admin/login`
- 数据库：库 `krayin`，用户 `krayin` / `krayinpass`（仅 127.0.0.1 与 socket）
- **注意**：PoC 会真的把管理员口令改为 `Krayin-Lab-Pwn-2026!`（这是"账号接管"的证明）；重跑请用
  新容器。

## 漏洞复现（CVE-2026-162062）

漏洞：`packages/Webkul/Admin/src/Resources/views/emails/users/forget-password.blade.php` 用
`route('admin.reset_password.create', $token)` 生成密码重置链接，`route()` 取**当次请求的 Host 头**。
未认证攻击者对 `POST /admin/forget-password` 提交受害者邮箱并伪造 `Host: attacker.invalid`，
重置邮件里的链接变成 `http://attacker.invalid/admin/reset-password/<token>`；token 泄露后可到真实
站点重置管理员口令并登录（账号接管）。

```bash
# 一键：抓包 + 跑 PoC（会自起 dumpcap、归档 evidence pcap、核对 nonce；见 REPORT 第 4 节）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-162062.py --target "http://127.0.0.1:18080" \
     --cve CVE-2026-162062 --capture-port 18080 --project . --update-manifest

# 或直接运行（无抓包；PoC 会在 172.17.0.1:1025 起标准库 SMTP 收信桩当"受害者邮箱"）
python3 poc/cve-2026-162062.py --target http://127.0.0.1:18080
```

- 实验 SMTP 收信桩绑定 **docker 默认网桥网关**（`172.17.0.1:1025`，容器 `.env` 的 `MAIL_HOST`）；
  只监听该网桥地址，不暴露公网。若宿主 docker 网桥不是默认 `172.17.0.0/16`，用
  `python3 poc/cve-2026-162062.py --target ... --smtp-bind <网关IP>`（或用环境变量
  `KRAYIN_SMTP_BIND`）。
- 已知现象（正常，不是坏了）：
  - `POST /admin/forget-password` 与 `POST /admin/reset-password` 有 `throttle:5,1`（每 IP 每分钟
    5 次）；一分钟内重复运行会得到 `429 Too Many Requests`，等待约 1 分钟或用新容器即可。
  - `.env` 为 `APP_ENV=local` + `APP_DEBUG=false`（上游安装器对 `migrate:fresh` 未传 `--force`，
    production 下会被取消，所以构建期用 local 安装）；错误信息不会外泄。
  - 发信是明文 SMTP 到收信桩（`MAIL_ENCRYPTION=null`），无 AUTH。
  - 容器作为 `repro` 角色只复现 v2.2.8（受影响版本），**不含** v2.2.9 修复版对照。

## 这个环境不展示什么（边界）

- 只证明 v2.2.8 上"伪造 Host → 重置链接指向攻击者主机 → 泄露 token 可重置管理员口令并登录"；
  未在 v2.2.9（修复版）做对照。
- "受害者收到邮件并点击伪造主机链接"在真实攻击中才发生，本实验室由 PoC 的 SMTP 收信桩代替收信端
  （PoC 直接从邮件正文提取 token）。
- 未测试外部真实邮件服务（TLS/认证 SMTP）与真实可解析攻击者域名；`attacker.invalid` 仅作为 Host 头值。
- 未做扩展候选检索（本轮时间窗口原因），见交付摘要。

## 安全声明

- **默认口令弱（`admin@example.com` / `admin123`），且镜像内含能重置管理员口令的漏洞代码。严禁把
  该容器暴露到公网或不可信网络；端口只绑 `127.0.0.1`，用完 `docker rm -f krayin-2.2.8-lab`。**

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162062 | PASS | 195 | evidence/CVE-2026-162062.pcap | poc/cve-2026-162062.py | REPORT-CVE-2026-162062.md | Host-header poisoning of admin reset link on Krayin CRM v2.2.8: POST /admin/forget-password with forged Host: attacker.invalid for admin@example.com produced reset link http://attacker.invalid/admin/reset-password/<64-char token> (control link host 127.0.0.1:18080); leaked token reset the admin password via /admin/reset-password and login with the new password reached /admin/dashboard HTTP 200 |
| CVE-2026-160799 | PASS | 199 | evidence/CVE-2026-160799.pcap | poc/cve-2026-160799.py | REPORT-CVE-2026-160799.md | Host-header poisoning of admin reset link on Krayin CRM v2.2.8 (CVE-2026-160799): POST /admin/forget-password with forged Host: attacker.invalid for admin@example.com produced reset link http://attacker.invalid/admin/reset-password/<64-char token> (control link host 127.0.0.1:18081); leaked token reset the admin password via /admin/reset-password and login with the new password reached /admin/dashboard HTTP 200 |
| CVE-2026-163735 | PASS | 590 | evidence/CVE-2026-163735.pcap | poc/cve-2026-163735.py | REPORT-CVE-2026-163735.md | Authorization bypass in Krayin CRM v2.2.8 QuoteRepository::update/LeadRepository::update: an individual-scope user with quotes.edit+leads.edit could not open the victim's quote/lead (401 Unauthorized) and search returned only own records, yet PUT /admin/quotes/edit/2 with items[1][quote_id=2,quantity=1,price=1] moved victim quote item #1 (was qty 2 x 1000) into the attacker's quote and PUT /admin/leads/edit/2 with products[1][lead_id=2,quantity=1,price=1] moved victim lead product #1 (was qty 2 x 1000) into the attacker's lead; verified via /admin/quotes/edit and /admin/leads/view JSON |
| CVE-2026-163736 | PASS | 336 | evidence/CVE-2026-163736.pcap | poc/cve-2026-163736.py | REPORT-CVE-2026-163736.md | Data-scope authorization bypass in Krayin CRM v2.2.8 LeadRepository::create()/update(): an individual-scope user with leads.edit could not open the victim contact (401 Unauthorized) and /admin/contacts/persons/search returned no victim contact, yet PUT /admin/leads/edit/1 with person[id]=1 attached the victim contact to the attacker's own lead and GET /admin/leads/view returned the victim contact's name, email (secret-victim-109df2@lab.local) and phone number; the contact page itself stays 401 Unauthorized for the attacker |
| CVE-2026-163699 | PASS | 306 | evidence/CVE-2026-163699.pcap | poc/cve-2026-163699.py | REPORT-CVE-2026-163699.md | Privilege escalation in Krayin CRM v2.2.8 UserController::store(): a non-admin manager with settings.user.users.create and individual data scope (victim lead view redirected 302 to /admin/leads, leads/search returned no victim lead) created a user via POST /admin/settings/users/create WITHOUT the view_permission field; the new account inherited the users.view_permission DB default 'global', so logging in as it opened the victim's lead /admin/leads/view/1 (HTTP 200, title present) and /admin/leads/search returned the victim's lead |
| CVE-2026-163698 | PASS | 229 | evidence/CVE-2026-163698.pcap | poc/cve-2026-163698.py | REPORT-CVE-2026-163698.md | Stored XSS in Krayin CRM v2.2.8 activity attachments: an individual-scope user with activities.create uploaded evil.html/evil.svg via POST /admin/activities/create (type=file, no mime restriction on `file`); the stored file URL /storage/activities/1/uAnyldj6IKZsrtMGMROcRvTe2P7DR2jTGH5UBVj6.html is served by the same application origin without authentication as Content-Type text/html (SVG as image/svg+xml) with no Content-Disposition: attachment and the <script> payload intact (marker XSS-MARK-RV-c499bfb8bf1a787dd879145d), so any user including an administrator opening the link executes it in the app origin |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
