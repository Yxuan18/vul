# PGYER CodeFever（commit 8002c4a）漏洞复现交付（CVE-2026-159635 + 候选扩展）

本目录是 **PGYER CodeFever**（commit `8002c4a63428b9af3fd75fde3a0f30b46089d932`，即修复 merge `2c86ec4` 的父提交）
的漏洞复现环境与证据。种子 **CVE-2026-159635**：`GitCommand::showTagCommit()` 未转义 tag 名，
有 push 权限的认证用户推送含 shell 元字符的 tag 后请求 tagList API → 应用进程（www-data）执行任意命令。

结论：**种子 PASS**；按用户要求打开 `/vul:vul` 的候选扩展（NVD + CVE.org 关键词 `codefever`），
另复现 `CVE-2026-159636`（PASS）、`CVE-2026-159634`（PASS）并尝试 `CVE-2023-26817`（FAIL，本版本已修复）。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、每条 CVE 的结论/证据字段） |
| `REPORT-CVE-2026-159635.md` | 种子详细复现报告（前置条件、环境、步骤、判定依据、对照、边界、扩展说明） |
| `REPORT-CVE-2026-159636.md` | 候选（成员角色越权提升）复现报告，PASS |
| `REPORT-CVE-2026-159634.md` | 候选（webhook 跨仓库越权）复现报告，PASS |
| `REPORT-CVE-2023-26817.md` | 候选（用户资料邮箱命令注入）尝试报告，FAIL（2023 年已修复） |
| `poc/cve-2026-159635.py` | 种子 PoC（末行 `REPRO_VERDICT: PASS ...`） |
| `poc/cve-2026-159636.py`、`poc/cve-2026-159634.py`、`poc/cve-2023-26817.py` | 候选 PoC |
| `evidence/CVE-*.pcap` | 3 条 PASS 的真实抓包（含各自本次 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-159635-nvd-candidates.md` | 扩展检索候选文档（关键词/来源/通道/候选/复现结果） |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

镜像 tar 不在本交付目录内，放在外部目录 `/home/wsl/chat/docker_tar/codefever_2c86ec4.tar`；
校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes` 为准。

## 镜像

- 镜像 tag：`codefever:2c86ec4`
- 镜像 digest：`sha256:e7a2b90851749b2649be13e94ac2ef6dce07ae44622deaefc0d8852687638c34`
  （`docker image inspect codefever:2c86ec4 --format '{{.Id}}'`）
- 组成：Debian 12 (bookworm-slim) + nginx 1.22 + php-fpm 7.4（sury 源：mysqli/curl/mbstring/gd/xml/zip/yaml）
  + MariaDB 10.11（DB 数据烘进镜像）+ Go `http-gateway`（由本 commit 的 `http-gateway/` 源码编译，
  监听 127.0.0.1:27555，nginx 把 `/<group>/<repo>.git` 反代过去，支撑 git smart HTTP push）。
  上游源码树（commit 8002c4a）原样放在 `/data/www/codefever-community`；
  仅 `doc/`、`tests/` 与多数头像字体在瘦身镜像中裁剪（见下）。
- 导入与校验（在外部 tar 目录执行）：

  ```bash
  sha256sum codefever_2c86ec4.tar    # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s codefever_2c86ec4.tar    # 与 MANIFEST.json 的 image.tar_bytes 比对
  docker load -i codefever_2c86ec4.tar
  ```

- 启动（单容器，入口脚本后台起 MariaDB / http-gateway / php-fpm，前台 nginx；不需要任何特权）：

  ```bash
  docker run -itdP --name vul159635-codefever codefever:2c86ec4
  PORT=$(docker port vul159635-codefever 80/tcp | head -1 | sed 's/.*://')
  curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:$PORT/user/login   # 200
  ```

- 瘦身审计（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 978,973,888 bytes → after 798,476,628 bytes（-18.4%）。方法：
  `--no-install-recommends` + 同层清 apt lists/docs/man/info/locale；多阶段构建先裁源码树
  （`doc/`、`tests/`、未引用的头像字体 50MB→21MB）再 COPY；删 composer 缓存与 MariaDB `ibtmp1`；
  MariaDB InnoDB redo log 96M→8M（`/etc/mysql/mariadb.conf.d/99-codefever.cnf`）。
  `before` 数字来自同一 Dockerfile `--build-arg SLIM=0` 的镜像 `codefever:2c86ec4-before`。
- 构建材料（Dockerfile、setup.sh、entrypoint.sh、nginx 配置、http-gateway 二进制、源码树）在归档目录
  `../codefever_2c86ec4_build/docker/`（交付目录里不放构建物）。

## 默认凭据（镜像内置的 lab 数据，来自上游 `misc/db_data.sql`）

| 用途 | 值 | 说明 |
|---|---|---|
| 管理员/预置用户 | `root@codefever.cn` / `123456` | `u_admin=1`，PoC 用它建组/建仓（owner） |
| 数据库 | 库 `codefever_community`，用户 `codefever` / `codefeverlabpass` | `env.yaml` 指向 127.0.0.1:3306 |
| 注册 | `allowRegister: true` | 配置文件 `config.yaml` 用上游模板；候选 PoC 用它注册攻击者账号 |
| gateway token / session key | 固定 lab 值（见 `env.yaml`） | 仅本靶场镜像 |

- 上游 `db_data.sql` 里的 `test@pgyer.com` / `test2@pgyer.com` 在种子数据中 `u_status=4`（已删除），不可登录。

## 证据与门禁

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159635 | PASS | 109 | evidence/CVE-2026-159635.pcap | poc/cve-2026-159635.py | REPORT-CVE-2026-159635.md | tagList 对恶意 tag 执行 /usr/bin/git 命令：响应中出现新建 tag pwn-RV-b0a787cda46e46f83447772a-33（uid 来自 /usr/bin/id -u），对照无 pwn- tag |
| CVE-2026-159636 | PASS | 152 | evidence/CVE-2026-159636.pcap | poc/cve-2026-159636.py | REPORT-CVE-2026-159636.md | Maintainer(role 4) 账号 esc45ab49d30130b706@example.invalid 通过 changeMemberRole(roleID=5) 自升为 Owner，随后 deleteRepository 成功删除仓库 e23815eb7f272a18e6ddad45e4028d63；对照为未提权前同一调用被拒 403/0x0106 |
| CVE-2026-159634 | PASS | 182 | evidence/CVE-2026-159634.pcap | poc/cve-2026-159634.py | REPORT-CVE-2026-159634.md | 攻击者对仓库A无任何权限（列举 A 的 webhooks 被拒 403/0x0106），但用 repository=B + A 的 rwKey=b5d1ab6a22161df63ac41a4c6fa7eeed 调 getWebhook 读到 A 的 url/secret，并用 editWebhook 把 A 的 webhook 改写为 http://127.0.0.1:9/hijacked-webhook |
| CVE-2023-26817 | FAIL | - | - | poc/cve-2023-26817.py | REPORT-CVE-2023-26817.md | 未观察到命令注入：恶意 email 账号 tagList 耗时 0.01s 与对照 0.01s 同量级；本镜像 commit 8002c4a 已包含 2023-02-07 的 wrapArgument 修复（26593d9/b1c2e7f），CVE-2023-26817 不可复现 |

总计 4 条：PASS=3 FAIL=1 UNVERIFIED=0
<!-- STATUS:END -->

## 扩展复现（WORKFLOW §8）

- 检索：`nvd-search.sh --seed CVE-2026-159635 --project . --out work/nvd-search-CVE-2026-159635.json --write-doc docs/CVE-2026-159635-nvd-candidates.md`
- 关键词 `codefever`（种子 CPE）；通道 `api+cveorg`（NVD 网页搜索未解析出结果 → 降级到 NVD API
  keywordSearch，并用 CVE.org 搜索/种子详情补全；**通道源回退，非 `degraded=1` 关键词匹配降级**）。
- 命中 6、候选 5、已选 3；`CVE-2026-116255`、`CVE-2023-44080` 因 `version-mismatch` 被筛掉（ID 只出现在候选文档正文）。
- 已逐条串行复现：`CVE-2026-159636` PASS、`CVE-2026-159634` PASS、`CVE-2023-26817` FAIL（本版本已含 2023 年修复）。
- 候选单跳不递归。

## 边界与未做事项

- 单容器（DB 与 web 同容器）；未构建 ssh-gateway 二进制，仅验证 git smart HTTP 推送路径。
- 镜像固定为漏洞 commit `8002c4a`；未构建「已修复」对照镜像（对照均为同一镜像内的权限/状态对照）。
- `CVE-2023-26817` 未能正向复现（本版本已修复），详见其报告。
- 抓包是宿主 `dumpcap -i any tcp port <宿主端口>`；容器以 `-P` 发布端口到宿主所有接口。

## 安全声明

- 默认口令弱（`root@codefever.cn` / `123456`、DB `codefever` / `codefeverlabpass`），**只用于隔离实验环境**；
  严禁暴露公网或不可信网络（`docker run -P` 会发布到宿主所有接口，建议只绑 `127.0.0.1:<port>`）。
- 镜像是**故意含漏洞**的靶场，内含可被 push 触发的命令执行面；不要在生产或共享网络中使用。
