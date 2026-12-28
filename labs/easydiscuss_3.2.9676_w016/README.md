# EasyDiscuss 3.2.9676 漏洞复现交付

本目录是 2026-12-27 夜间 CVE 复现队列（worker `w016`，rank 16 种子 `CVE-2026-155584`）的交付目录。

## 种子与结论摘要

- 种子：`CVE-2026-155584`（Joomla 扩展 EasyDiscuss 1.0.0–5.0.20 前端 AJAX 端点未认证调用
  管理员控制器，CWE-306，CVSS 4.0 8.8 HIGH，修复 5.0.21，Joomla CNA 2026-12-26 发布）。
- 实验环境：Joomla 3.10.12 + EasyDiscuss **3.2.9676**（可公开获取的唯一完整源码版本，位于公告
  影响范围内；付费 4.x/5.x 包无法获取）。
- 结论：**PASS**（详见 `REPORT-CVE-2026-155584.md`、`evidence/CVE-2026-155584-static.md`）。
  匿名访客用公开页面上的 EasyDiscuss CSRF token 调前端 AJAX 端点
  `format=ajax&namespace=admin.views.user.insertBadge` / `admin.views.user.saveMessage`，
  后台管理员视图的 AJAX 处理器在没有任何 Joomla 登录/权限检查下执行写库，效果出现在用户
  801 的公开个人页上（徽章 `Motivator`、自定义消息 `unauth-admin-ajax-marker-155584`）。
  公告点名的 5.0.20 特定写点（改组件设置、覆盖模板 custom.css）在 3.2.9676 中不存在，
  未验证（见报告 §7）。
- 扩展检索：已执行 `nvd-search.sh`，`NVD_SEARCH: OK found=15 selected=0 channel=cveorg
  keyword=easydiscuss-extension-for-joomla`；14 条候选全部被工具跳过（13 条
  `version-mismatch`、1 条 `no-cvss`），无 selected 候选，未创建候选文件（见
  `docs/CVE-2026-155584-nvd-candidates.md`）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155584 | PASS | 98 | evidence/CVE-2026-155584.pcap | poc/cve-2026-155584.py | REPORT-CVE-2026-155584.md | EasyDiscuss 3.2.9676 (affected range 1.0.0-5.0.20): anonymous visitor took the CSRF token printed on the public forum page and called the front-end AJAX endpoint with namespace=admin.views.user.insertBadge (userId=801,id=1) and admin.views.user.saveMessage; the administrator-side handlers ran without any Joomla login or permission check - badge 'Motivator' appeared on the public profile of user 801 and the attacker-written message 'unauth-admin-ajax-marker-155584' was output on that public page; controls: administrator backend requires login, no-token AJAX is rejected (Invalid token), admin.views.reports.ajaxSubmitEmail denies anonymous. 5.0.20-only settings/custom.css handlers are not present in 3.2.9676. |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像与环境

- 镜像：`easydiscuss:3.2.9676-w016`，digest
  `sha256:b8a4281512969dae81f0c65b691299a3cdac644bdab1626c59211523fde24ddd`，
  大小 850,113,860 字节（role=repro）。镜像 tag 采用无前缀的 `easydiscuss:3.2.9676-w016`
  （沿用既有项目惯例，带本 worker 唯一后缀 `w016`）；交付文本/文件名不含配置的敏感字面量。
- 瘦身：profile `repro-rebuild`，before 1,012,350,979 → after 850,113,860 字节
  （docker export/import 扁平化 + 构建期 apt 清理，详见 `MANIFEST.json` 的 `image.slimming`）。
- 外部 tar：`/home/wsl/chat/docker_tar/easydiscuss_3.2.9676_w016.tar`，sha256
  `963b12c6ffcae18ca415962f91f220b67a49fb1f69038996a93d55471e8cb99e`，867,363,840 字节
  （交付目录内不含 tar）。
- 启动（只绑回环；不要 `--network host`/`--privileged`）：

  ```bash
  docker load -i /home/wsl/chat/docker_tar/easydiscuss_3.2.9676_w016.tar
  docker run -d --name easydiscuss-w016 -p 127.0.0.1::80 easydiscuss:3.2.9676-w016
  docker port easydiscuss-w016 80/tcp     # 取宿主机端口 PORT
  ```

- 组成：`php:7.4-apache`（PHP 7.4.33 + Apache 2.4.54，mysqli）+ MariaDB（本地 socket
  `/run/mysqld/mysqld.sock`）+ Joomla 3.10.12（zip sha256
  `f1d070e1057abd16d31c2e0417119a0a6612d24ea290824cb1f1c392176f383e`）+ EasyDiscuss 3.2.9676。
- 实验夹具（构建时写入）：Joomla 用户 800（admin，口令 `JoomlaAdmin#2026`）、801
  （`fixtureuser` / `Fixture Member`，Registered 组，口令 `MemberLab#2026`）；`jos_discuss_users`
  中 800/801 的 profile 行；徽章来自组件安装器默认数据（11 个，id=1 `Motivator`）。
- 安全提示：这是带**弱默认口令**的实验镜像，仅供本地隔离环境复现；严禁暴露到公网或不可信网络。
  验证用容器已在交付前 `docker rm -f` 清理。

## 目录

- `poc/cve-2026-155584.py` —— 可独立运行 PoC（末行 `REPRO_VERDICT: PASS ...`，退出码 0；
  `REPRO_NONCE` 通过 `X-Repro-Nonce` 头带进每个请求）
- `evidence/CVE-2026-155584.pcap` —— 98 帧抓包（`repro-verify.sh` 本次运行，含 nonce
  `RV-2c724591af9ade2bac994ef8`）；`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `evidence/CVE-2026-155584-static.md` —— 源码摘录/哈希、动态结果、数据库观测
- `REPORT-CVE-2026-155584.md` —— 复现报告
- `docs/CVE-2026-155584-nvd-candidates.md` —— 扩展候选文档（selected=0）
- `MANIFEST.json` —— 交付契约

## 重跑验证

```bash
docker run -d --name easydiscuss-w016 -p 127.0.0.1::80 easydiscuss:3.2.9676-w016
PORT=$(docker port easydiscuss-w016 80/tcp | sed 's/.*://')
cd /home/wsl/chat/easydiscuss_3.2.9676_w016
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-155584.py \
  --target "http://127.0.0.1:${PORT}" --cve CVE-2026-155584 --project "$PWD" \
  --capture-port "$PORT" --update-manifest
```

PoC 会改容器内数据库（给 801 授徽章、写徽章消息），重跑前请换全新容器；`saveMessage` 使用
`jos_discuss_badges_users` 新行自增 id=1。
