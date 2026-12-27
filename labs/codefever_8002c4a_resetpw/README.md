# PGYER CodeFever（commit 8002c4a）漏洞复现交付（CVE-2026-160227 + 候选扩展）

本目录是 **PGYER CodeFever**（commit `8002c4a63428b9af3fd75fde3a0f30b46089d932`，2026-11-03，
即修复合并 `21078db`/修复提交 `1a89c07` 之前的版本）的漏洞复现环境与证据。

- 种子 **CVE-2026-160227**（CWE-307）：`application/controllers/user.php::resetPassword()` 对未认证的
  TOTP 重置码校验没有任何尝试次数限制，且 `TOTP::genTotp()` 的 `<< 2` 使 6 位验证码恒为 4 的倍数
  （空间仅 250,000），`TOTP::check()` 一次接受 21 个时间步 → 仅凭邮箱即可暴力猜中重置码并接管账号。
- 结论：**种子 PASS**；按 `expand.*` 开启候选扩展（NVD + CVE.org，关键词 `codefever`），
  另复现 `CVE-2026-159636`（PASS，成员角色越权提升）与 `CVE-2026-159634`（PASS，Webhook 跨仓库越权）。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、每条 CVE 的结论/证据字段） |
| `REPORT-CVE-2026-160227.md` | 种子详细复现报告（前置条件、环境、步骤、判定依据、对照、边界、扩展说明） |
| `REPORT-CVE-2026-159636.md` | 候选（仓库成员角色越权提升）复现报告，PASS |
| `REPORT-CVE-2026-159634.md` | 候选（Webhook 跨仓库越权访问）复现报告，PASS |
| `poc/cve-2026-160227.py` | 种子 PoC（TOTP 重置码暴力枚举 → 账号接管；末行 `REPRO_VERDICT: PASS ...`） |
| `poc/cve-2026-159636.py`、`poc/cve-2026-159634.py` | 候选 PoC |
| `evidence/CVE-*.pcap` | 3 条 PASS 的真实抓包（含各自本次 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-160227-nvd-candidates.md` | 扩展检索候选文档（关键词/来源/通道/候选/复现结果） |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

镜像 tar 不在本交付目录内，放在外部 tar 目录；校验和以 `MANIFEST.json` 的
`image.tar_sha256` 与 `image.tar_bytes` 为准。

## 镜像

- 镜像 tag：`codefever:2c86ec4-night005`
- 镜像 digest：`sha256:e7a2b90851749b2649be13e94ac2ef6dce07ae44622deaefc0d8852687638c34`
  （`docker image inspect codefever:2c86ec4-night005 --format '{{.Id}}'`）
- 大小：798,476,628 bytes
- 组成：Debian 12 (bookworm-slim) + nginx 1.22 + php-fpm 7.4（mysqli/curl/mbstring/gd/xml/zip/yaml）
  + MariaDB 10.11（DB 数据烘进镜像）+ Go `http-gateway`；上游源码树（commit 8002c4a）原样放在
  `/data/www/codefever-community`（`doc/`、`tests/` 与部分头像字体在瘦身镜像中裁剪）。
- 导入与校验（在外部 tar 目录执行）：

  ```bash
  docker load -i <外部 tar 目录>/<镜像 tar 文件>
  docker image inspect codefever:2c86ec4-night005 --format '{{.Id}}'
  ```

- 启动（单容器，入口脚本后台起 MariaDB / http-gateway / php-fpm，前台 nginx；不需要任何特权；
  建议端口只绑 `127.0.0.1`）：

  ```bash
  docker run -d -p 127.0.0.1::80 --name cf-night005 codefever:2c86ec4-night005
  PORT=$(docker port cf-night005 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:$PORT/user/login   # 200
  ```

- 瘦身审计（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 978,973,888 bytes → after 798,476,628 bytes（-18.4%）。方法：
  `--no-install-recommends` + 同层清 apt lists/docs/man/locale；多阶段构建先裁源码树
  （`doc/`、`tests/`、未引用的头像字体）再 COPY；删 composer 缓存与 MariaDB `ibtmp1`；
  MariaDB InnoDB redo log 96M→8M。`before` 数字来自同一次构建的 `SLIM=0` 对照镜像。
- 构建材料与检索原始输出在归档目录 `../codefever_8002c4a_resetpw_build/`（交付前由 clean-delivery 移出）。

## 默认凭据（镜像内置的 lab 数据，来自上游 `misc/db_data.sql`）

| 用途 | 值 | 说明 |
|---|---|---|
| 管理员/预置用户 | `root@codefever.cn` / `123456` | `u_admin=1`，候选 PoC 用它建组/建仓（owner） |
| 数据库 | 库 `codefever_community`，用户 `codefever` / `codefeverlabpass` | `env.yaml` 指向 127.0.0.1:3306 |
| 注册 | `allowRegister: true` | 配置文件 `config.yaml` 用上游模板；PoC 用它注册攻击者/受害者账号 |
| gateway token / session key / TOTP salt | 固定 lab 值（见 `env.yaml`） | 仅本靶场镜像 |

- 默认口令弱（`root@codefever.cn` / `123456`、DB `codefever` / `codefeverlabpass`），**只用于隔离
  实验环境**；严禁暴露公网或不可信网络（建议 `-p 127.0.0.1::80` 只绑回环）。
- 上游 `db_data.sql` 里的 `test@pgyer.com` / `test2@pgyer.com` 在种子数据中 `u_status=4`（已删除），不可登录。

## 证据与门禁

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160227 | PASS | 29226 | evidence/CVE-2026-160227.pcap | poc/cve-2026-160227.py | REPORT-CVE-2026-160227.md | 未认证攻击者仅凭邮箱 victim-50302ddaf6fcd80f@example.invalid 在 7257 次（12.7s）尝试 4 的倍数 6 位 TOTP 码后命中弱码 028992，取得 reset key 并重置密码，新密码登录后 /api/user/info 返回该受害者邮箱；对照 000001 被拒 code=8、旧密码登录失败、无会话访问被拒 403 |
| CVE-2026-159636 | PASS | 152 | evidence/CVE-2026-159636.pcap | poc/cve-2026-159636.py | REPORT-CVE-2026-159636.md | Maintainer(role 4) 账号 escdf7415c08923156f@example.invalid 通过 changeMemberRole(roleID=5) 自升为 Owner，随后 deleteRepository 成功删除仓库 5274fe87b061e04d8e6aefd145d9f1d1；对照为未提权前同一调用被拒 403/0x0106 |
| CVE-2026-159634 | PASS | 182 | evidence/CVE-2026-159634.pcap | poc/cve-2026-159634.py | REPORT-CVE-2026-159634.md | 攻击者对仓库A无任何权限（列举 A 的 webhooks 被拒 403/0x0106），但用 repository=B + A 的 rwKey=2f7c478ff7fa932d806e33c77b67a5ce 调 getWebhook 读到 A 的 url/secret，并用 editWebhook 把 A 的 webhook 改写为 http://127.0.0.1:9/hijacked-webhook |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
