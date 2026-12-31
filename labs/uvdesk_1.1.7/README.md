# UVdesk core-framework 1.1.7 漏洞复现环境（CVE-2026-162078）

本目录是 **UVdesk Community Helpdesk（`uvdesk/core-framework` v1.1.7）** 的可复现 Docker 环境与漏洞
复现交付。应用代码来自官方发行包 `uvdesk-community-v1.1.8`
（`https://cdn.uvdesk.com/uvdesk/downloads/opensource/uvdesk-community-current-stable.zip`），
其中 `vendor/uvdesk/core-framework` 为 **v1.1.7**（受影响版本，未包含修复 commit
`37ecb624` 的 `safeFileName()`），`vendor/uvdesk/mailbox-component` v1.1.5。
每条漏洞的结论见 `REPORT-CVE-<id>.md`；本 README 只做使用说明与索引。

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 tag/digest、外部 tar 的 `tar_sha256`/`tar_bytes`、瘦身审计、CVE 条目）
- `poc/cve-2026-162078.py` —— 单文件 PoC（仅标准库，`python3` 直接运行）
- `evidence/CVE-2026-162078.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 抓包证据
- `REPORT-CVE-2026-162078.md` —— 复现报告
- `docs/CVE-2026-162078-nvd-candidates.md` —— 扩展候选（NVD/CVE.org 关键词检索）文档

## 获取镜像（外部 tar）

镜像 tar **不随本目录交付**，由交付人放在外部 tar 目录（本流水线为 `<base>/docker_tar`，默认回退为
sibling `<项目>_artifacts/`）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准
（不要依赖 `.tar.sha256` 伴生文件）。

```bash
# 在外部 tar 目录里按 MANIFEST 的 sha256/字节数找到对应 tar 并导入
sha256sum *.tar            # 与 MANIFEST.json 的 image.tar_sha256 对比
docker load -i <匹配的tar文件>
docker images | grep 'uvdesk:1.1.7'    # 得到镜像名（tag 为 1.1.7，含镜像前缀命名空间）
```

- 镜像 tag：`uvdesk:1.1.7`（实际本地引用带镜像前缀命名空间，自行 `docker images` 查全名）
- 镜像 digest（ID）：`sha256:09f727d008737c50f9c98e90a20787c99c462d7275d2675d20cf1f97b1d277f8`
- 镜像体积：610 MB（610085471 bytes）

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（允许破坏性优化，最终镜像已重新验证）
- `before_bytes`：973896539（974 MB，未瘦身基线：`mariadb-server` 完整元包 + apt recommends + 默认 InnoDB 日志）
- `after_bytes`：610085471（610 MB）
- methods：`mariadb-server-core-and-client-core-only, apt-no-install-recommends,
  same-layer-apt-and-doc-cleanup, innodb-log-file-size-8M, drop-tests-and-github,
  drop-unneeded-php-extensions`
- `verified_digest` = 最终镜像 digest（瘦身后重新跑 `verify-image` / `repro-verify`）

## 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'uvdesk:1.1.7$' | head -1)
docker run -itdP --name uvdesk-repro "$IMG"
docker port uvdesk-repro 80/tcp            # -P 每次重新分配随机宿主端口，必须现查
PORT=$(docker port uvdesk-repro 80/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/en/"   # 期望 200
```

- 容器单容器全栈：Apache 2.4 + PHP 8.2（mod_php）+ 本地 MariaDB 10.11（`mariadb-server-core`，
  只监听 127.0.0.1）+ 一个标准库 Python 的 **mock Microsoft 365 邮箱**（`/opt/uvdesk-lab/mock_m365.py`）。
- 首次启动约 10–30 秒就绪（MariaDB → mock M365 → 邮箱轮询循环 → Apache）；`docker ps` 的
  `healthy` 或 `GET /en/` 返回 200 即就绪。
- 不需要任何挂载；数据库、配置、日志都在容器内，删容器即回到干净安装态。
- 无需外网：Graph API 由容器内 mock 服务应答（`/etc/hosts` 把 `graph.microsoft.com` 指到 127.0.0.1，
  自签名 CA 装在容器信任库里，仅容器内使用）。

## 默认凭据

- 后台账号（super admin）：`admin@uvdesk.lab` / `AdminLab2026`（安装期 `uvdesk_wizard:defaults:create-user`
  创建，非随机）；登录地址 `http://127.0.0.1:$PORT/en/member/login`
- 数据库：库 `uvdesk`，用户 `uvdesk` / `uvdesk`（仅 127.0.0.1 与 socket）
- mock Microsoft 365：`microsoft_app.client_id=uvdesk-lab-client`，邮箱 `helpdesk@uvdesk.lab`；
  凭据行由 `/opt/uvdesk-lab/seed_microsoft.sql` 写入

## 漏洞复现（CVE-2026-162078）

```bash
# 一键：抓包 + 跑 PoC（会自起 dumpcap、归档 evidence pcap、核对 nonce；见 REPORT 第 4 节）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-162078.py --target "http://127.0.0.1:$PORT" \
     --cve CVE-2026-162078 --capture-port "$PORT" --timeout 150

# 或直接运行（无抓包）
python3 poc/cve-2026-162078.py --target "http://127.0.0.1:$PORT"
```

PoC 做的事（全部未认证 HTTP 请求）：

1. 对照：`GET /uvpwn-<nonce>.php` → 404（投递前 web root 无该文件）
2. 攻击者“发邮件”：`POST /lab-m365/inject`（实验室 mock Microsoft 365 的邮件投递端点，不是 UVdesk 代码），
   附件名 `../../../uvpwn-<nonce>.php`、内容为 PHP 代码；同时发一封正常附件名 `uvctrl-<nonce>.txt` 的对照邮件
3. 容器内轮询循环每 10 秒执行 `php bin/console uvdesk:refresh-mailbox helpdesk@uvdesk.lab --timestamp 1440`
   （等价生产 cron）：从（mock）Microsoft Graph 拉取邮件 → `TicketService::saveThreadEmailAttachments()`
   （M365 附件分支）把附件名直接拼进 `public/assets/threads/<id>/<name>` → `../` 逃出 → 写到 `public/`
4. 对照邮件附件留在 `assets/threads/1/uvctrl-<nonce>.txt`（200）；恶意附件落在 web root，
   `GET /uvpwn-<nonce>.php` → 200 且由 Apache 执行：`UVDESK-M365-PWN:uid=33(www-data) ...:<nonce>`

手工按键（同 REPORT）：
`curl -X POST -H 'Content-Type: application/json' -d '{...}' "http://127.0.0.1:$PORT/lab-m365/inject"`，
等约 10–20 秒后 `curl "http://127.0.0.1:$PORT/<name>.php"`。

mock 邮箱控制端点（仅实验室组件）：

- `POST /lab-m365/inject` —— 投递一封邮件（JSON：`from`, `to`, `subject`, `body`,
  `attachments:[{name, content, content_type}]`）
- `POST /lab-m365/reset` —— 清空 mock 邮箱；`GET /lab-m365/health` —— 状态

## 已知现象（不是坏了）

- `var/log/uvdesk-lab/refresh.log` 里有大量 `Deprecated:` JSON 行：PHP 8.2 对 UVdesk 1.1.7 代码的
  dynamic property / Symfony 5.3 弃用提示；不影响功能（同一文件里能 grep 到
  `Inbound email processed successfully.`）。
- `docker logs` 里的 `AH00558: apache2: Could not reliably determine the server's fully qualified domain name`
  是 Debian Apache 默认提示，不影响服务。
- `GET /` 返回 301 跳到 `/en/`（语言前缀），属正常。
- 同一个邮件被轮到第二次会显示 `The contents of this email has already been processed 1.`（幂等跳过）。
- 首次轮询在容器启动后约 10 秒内发生；PoC 会轮询等待最多 45 秒。
- 附件落盘属主是 `root`（轮询命令以 root 运行），Apache 以 `www-data` 读取/执行，属正常。

## 安全声明

- 本镜像仅为漏洞复现/研究用途：内置弱默认口令（`AdminLab2026` 等）、自签名 CA、mocked Microsoft 365、
  故意保留的已知漏洞代码。**严禁暴露到公网或任何不可信网络**；`docker run -P` 会把端口发布到宿主
  所有接口，请只在隔离主机/内网使用，用后 `docker rm -f`。
- 容器内一切数据在容器层，删除容器即清零；不要挂载宿主敏感路径。

## 边界：这个环境不展示什么

- 不连真实 Microsoft 365 租户/公网邮件；攻击者“发邮件”由 mock 邮箱的 `/lab-m365/inject` 模拟，
  UVdesk 侧走的是真实代码路径（`uvdesk:refresh-mailbox` → Graph 应答解析 → `MailboxService::processOutlookMail`
  → `TicketService::createTicket/createThread` → `saveThreadEmailAttachments`）。邮件运输层
  （真实 Exchange/SMTP 对附件名的保留）未在本机验证。
- 未覆盖同 commit 修复的 IMAP 原始邮件附件路径（`Localhost::uploadEmailAttachment` / `POST /mailbox/listener`）、
  浏览器上传路径，以及 issue #726 中的其它问题（管理员设置越权、saved filters 越权）。
- 未验证需 agent 登录的 `POST /{locale}/member/mailbox/outlook/listener`。
- 用 PHP 8.2（上游 README 建议 8.1，composer 约束 `^8.0`）；未做 WAF/内容检测等缓解措施测试。

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162078 | PASS | 498 | evidence/CVE-2026-162078.pcap | poc/cve-2026-162078.py | REPORT-CVE-2026-162078.md | unauthenticated /lab-m365/inject email with attachment name '../../../uvpwn-RV-8b4d9941c1c359e382e8eb01.php' was ingested by uvdesk:refresh-mailbox (Microsoft 365 Outlook path): TicketService::saveThreadEmailAttachments wrote public/uvpwn-RV-8b4d9941c1c359e382e8eb01.php outside assets/threads/1/; GET public/uvpwn-RV-8b4d9941c1c359e382e8eb01.php -> 200 executed PHP: UVDESK-M365-PWN:uid=33(www-data) gid=33(www-data) groups=33(www-data):RV-8b4d9941c1c359e382e8eb01 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
