# WebEngine CMS 1.2.7 漏洞复现环境（CVE-2026-160078 种子）

本目录是 WebEngine CMS 1.2.7 的 Docker 复现环境与证据交付包：一个可离线导入的镜像（SQL Server 2022 +
Apache 2.4 + PHP 8.2，单容器）、种子 CVE 的 PoC / PCAP / 报告，以及 `MANIFEST.json` 索引契约。
所有结论以 `MANIFEST.json` 与 `repro-verify.sh` 的动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | WebEngine CMS 1.2.7（`lautaroangelico/WebEngine` tag `1.2.7` 官方源码原样构建，未改 PHP 业务代码） |
| 镜像标签 | `webenginecms:1.2.7-w040`（无厂商前缀，沿用本轮既有项目惯例；配置 `image_prefix` 仅用于命名约定，交付文本不出现该字面量） |
| 镜像 digest | `sha256:4fea63c8f7143860c3b47777422cef23860df861bc34c5026ac76100fa63ef37` |
| 镜像体积 | 1,898,016,240 字节 |
| 瘦身审计 | `profile=repro-rebuild`，before 1,927,941,136 → after 1,898,016,240 字节（多阶段构建：builder 完整安装；final 仅复制新增包的运行时文件，丢弃 docs/man/locale/info、dpkg 元数据与构建期工具 gnupg / software-properties-common 等） |
| 外部 tar | 不在交付目录内，位于外部 tar 目录（本次为 `/home/wsl/chat/docker_tar/webenginecms_1.2.7_w040.tar`）；sha256/字节数见 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` |

导入与校验：

```bash
docker load -i /home/wsl/chat/docker_tar/webenginecms_1.2.7_w040.tar
IMG=webenginecms:1.2.7-w040
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:4fea63c8f7143860c3b47777422cef23860df861bc34c5026ac76100fa63ef37
```

## 2. 启动与端口

```bash
docker run -itd --name webenginecms-127-w040 \
  -p 127.0.0.1::80 -p 127.0.0.1::8081 "$IMG"
docker port webenginecms-127-w040 80/tcp       # 取映射的宿主端口 P（随机）
curl -s --noproxy '*' "http://127.0.0.1:P/"    # 200，<title>MuOnline Season 20</title>
```

- 单容器：容器内 **SQL Server 2022**（仅 127.0.0.1:1433，`sa` + 实验室口令）+ **Apache/PHP 8.2 CMS**（80）+ 实验邮件接收器
  （sendmail 落盘 `/var/mail/sink/`，经 Apache `Alias /_labmail` 只读列出；另起 `python3 -m http.server` 监听 8081 备用）。
- 入口脚本依次：以 `mssql` 用户启动 `sqlservr`（约 3-10s）→ 等 1433 可 `sa` 登录 → `mssql-tools18/sqlcmd` 执行
  `/opt/we/init.sql`（幂等建库 `MuOnline`、18 张 `WEBENGINE_*` 表 + 最小 `MEMB_INFO`/`MEMB_STAT`/`AccountCharacter`/`Character`，
  并写入两个实验室账号）→ 启动 Apache。**首次就绪约 20-30 秒**（以 `/` 返回 200 为准）。
- 端口只绑 `127.0.0.1`；无需 `--privileged` / `--cap-add` / `--device` / `--network host` / docker.sock；无外部 DB 依赖。
- 容器内 SQL Server 口令是实验室弱口令；**严禁把容器端口暴露到公网或不可信网络**。

**一键验证**：`curl -s --noproxy '*' http://127.0.0.1:P/` 返回 HTTP 200 且标题 `MuOnline Season 20`。

## 3. 预置账号与配置

| 账号 | guid | 邮箱 | 口令 | 用途 |
|---|---|---|---|---|
| `victim01` | 1 | `victim01@lab.test` | `VictimPass1` | 被接管目标（CVE-2026-160078） |
| `attacker1` | 2 | `attacker1@lab.test` | `AttackerPass1` | 对照账号（未被攻击） |

- 配置仅改 `includes/config/webengine.json`（数据库连接、`SQL_PDO_DRIVER=1`、`SQL_PASSWORD_ENCRYPTION=none`、`webengine_cms_installed=true`）
  与 PHP `sendmail_path`（实验邮件落盘）；其余配置（`usercp.myemail.xml` 的 `require_verification=0`、`email.xml`、`timezone.php`=UTC）保持上游默认。
- `WebEngine` 业务 PHP 源码与上游 tag `1.2.7` 完全一致；`install/` 目录保留（`webengine_cms_installed=true` 下不启用安装流程）。
- 容器重建 = 全新数据库（`victim01` 邮箱/口令恢复初始值）。

## 4. 非直觉的坑（必看）

- **跑完 PoC 后容器状态被改变**：`victim01` 的邮箱会变成 `attacker.drop@lab.test`、口令被重置为随机 8 位；要重跑 `repro-verify.sh`
  必须 `docker rm -f webenginecms-127-w040` 重建容器（重新初始化 DB），否则基线登录步骤会失败。
- **邮箱变更/找回令牌随 UTC 日期变化**：`key` 含当日 23:59 UTC 时间戳 / `date("m-d-Y")`；PoC 用 UTC 计算，跨 UTC 零点可能失配。
- **`/_labmail/` 是实验支架**：Apache Aliased 的只读目录列表，仅用于让 PoC 取回重置邮件；不是产品功能。
- **失败登录计数**：`WEBENGINE_FLA` 记录失败登录（上限 5 次 / 15 分钟）；PoC 每个对照组只失败 1 次。

## 5. CVE 与证据

| CVE | verdict | 证据摘要 | 文件 |
|---|---|---|---|
| CVE-2026-160078 | PASS | 无会话派生邮箱变更 key 被接受（`success_20`）、派生找回 key 被接受（`success_7`），新密码邮件投递到攻击者邮箱，`victim01` 用新密码登录 `302 -> /usercp/`；对照组（错误 key、重放、原密码）均被拒 | `poc/cve-2026-160078.py`、`evidence/CVE-2026-160078.pcap`、`REPORT-CVE-2026-160078.md` |

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160078 | PASS | 132 | evidence/CVE-2026-160078.pcap | poc/cve-2026-160078.py | REPORT-CVE-2026-160078.md | unauthenticated chain: derived email-change key accepted (HTTP 200), password-recovery key accepted, reset password mailed to installed attacker address, login victim01 -> /usercp/; controls rejected |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 6. 扩展复现

见 `docs/CVE-2026-160078-nvd-candidates.md` 与 `REPORT-CVE-2026-160078.md` §8。
