# DoliMods FileManager 6.0.1（Dolibarr 24.0.4）漏洞复现环境

本目录是 **DoliMods FileManager 6.0.1**（Dolibarr 自定义模块，上游 `DoliCloud/DoliMods` commit
`d06d84c4c6c0553308a0a7ea2f3e0314a259d5bd`）装进 **Dolibarr 24.0.4** 的可一键启动 Docker 复现环境 + 证据链，
用于复现 **CVE-2026-162660**（`htdocs/filemanager/ajaxfileuploader.php` 缺授权：任意登录用户可把文件写到任意
web-server 可写目录；默认 PHP 会话目录 `/tmp` 可写 → 上传伪造会话文件提权为超级管理员）。

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、CVE 条目、证据哈希、tar 校验和） |
| `REPORT-CVE-2026-162660.md` | 漏洞复现报告（结论、对照、证据、边界） |
| `poc/cve-2026-162660.py` | 单文件可独立运行的 PoC（仅标准库） |
| `evidence/CVE-2026-162660.pcap` | 本次验证运行的真实抓包（200 帧） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据哈希与抓包溯源 |
| `docs/CVE-2026-162660-nvd-candidates.md` | 扩展候选检索记录（NVD + CVE.org） |

镜像 tar **不在本目录内**，放在交付目录之外的外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar/`，
文件 `dolimods_filemanager_6.0.1.tar`）。校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准
（`sha256sum` 与 `stat -c%s` 对照即可）。

## 导入镜像并启动

```bash
# 1) 导入镜像（在外部 tar 所在目录执行；tar 文件名以 MANIFEST 的 tar_sha256/tar_bytes 匹配）
docker load -i dolimods_filemanager_6.0.1.tar
docker images | grep dolimods_filemanager        # 看到 dolimods_filemanager:6.0.1

# 2) 只绑 127.0.0.1 启动（-P 每次都会重新分配宿主端口，用 docker port 现查）
docker run -d --name doli-fm-lab -p 127.0.0.1:18050:80 dolimods_filemanager:6.0.1
docker port doli-fm-lab                          # 80/tcp -> 127.0.0.1:18050

# 3) 等 2–5 秒（容器入口先后台起 MariaDB 再起 Apache），打开
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18050/index.php   # 200 = 登录页
```

镜像 digest（`docker image inspect dolimods_filemanager:6.0.1 --format '{{.Id}}'`）：
`sha256:64d12d865959ae28ead4054986d22d5265faabe89e9fef64bb0b28b5440b18b9`。

- 内容：Debian trixie + Apache 2.4 + PHP 8.2（mysqli/gd/zip/intl/bcmath/mbstring/curl/xml 等）
  + 内嵌 MariaDB 11.8（同容器，仅 unix socket，数据库与数据在镜像内预置）
  + 上游 Dolibarr 24.0.4 `htdocs/` 原样放到 `/var/www/html`（数据目录 `/var/www/documents`，已写 `install.lock`）
  + DoliMods FileManager 6.0.1 原样放到 `/var/www/html/custom/filemanager` 并已启用模块（`MAIN_MODULE_FILEMANAGER=1`）。
- PHP `session.save_path` 保持默认（空 → `/tmp`，web-server 可写）：这是本 CVE 的利用前提，**不是**镜像配置错误。
- 未裁剪/修改上游 Dolibarr 与 FileManager 源码；仅做了「官方安装器等价」的建库、schema/字典导入、
  `activateModule()` 激活模块与 lab 账号预置（脚本在 `/opt/lab/`，非 web 可达）。

## 瘦身审计摘要（MANIFEST `image.slimming`）

- profile：`repro-rebuild`
- before_bytes：1,410,277,592 → after_bytes：1,070,598,689（减少约 340 MB）
- methods：`no-install-recommends`、同层 `apt-get purge` 编译依赖（libicu-dev/libzip-dev 等 dev 包）、
  用 `mariadb-server-core` + `mariadb-client-core` 替代 `mariadb-server` + `mariadb-client`、
  同层清理 apt lists/doc/man/cache。
- verified_digest 与 `image.digest` 相同。

## 默认凭据（镜像内置 lab 数据）

| 用户 | 登录 | 口令 | 说明 |
|---|---|---|---|
| 超级管理员 | `admin` | `AdminPass2026!` | id 1，`admin=1`，entity 0 |
| 低权限用户 | `lowpriv` | `LowPriv2026!` | id 2，`admin=0`，entity 1，**无任何 user_rights** |

- 数据库：`dolibarr` / 用户 `dolibarr` / 口令 `dolibarrpass`（MySQL socket `localhost`；root 走 unix_socket，无口令）。
- 完整 lab 信息在镜像内 `/opt/lab/lab-info.json`（非 web 可达，仅 `docker exec` 查看）。

## 一键验证

```bash
# 在交付目录（含 MANIFEST.json）里执行；需要 kit 的 repro-verify.sh（自动抓包 + nonce + 回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-162660.py \
    --target http://127.0.0.1:18050 --cve CVE-2026-162660 \
    --capture-port 18050 --update-manifest --project .
# 末行应为 REPRO_VERIFY: PASS
```

只跑 PoC（不抓包）：`python3 poc/cve-2026-162660.py --target http://127.0.0.1:18050`，末行 `REPRO_VERDICT: PASS ...`。

PoC 做了什么（全部 HTTP，不登容器执行命令）：

1. 以 `lowpriv` 登录（对照：`/admin/company.php`、`/user/list.php` 都是 `Access denied.`）；
2. 对照：未登录 POST 上传端点 → 登录页（无上传 JSON）；用未上传过的会话 id 伪造 Cookie → 登录页；
   上传到不可写目录 `/etc` → `ErrorDirNotWritable`；
3. 触发：`lowpriv` POST multipart 文件 `sess_<id>`（内容为 `dol_login|s:5:"admin";dol_entity|i:1;dol_logindate|i:<ts>;`）
   到 `/custom/filemanager/ajaxfileuploader.php?upload_dir=/tmp` → JSON `{"name":"sess_...","size":64}`；
4. 提权：带 Cookie `DOLSESSID_<prefix>=<id>` 访问 `/user/list.php`、`/admin/company.php`、`/user/card.php?id=1`
   → 不再 `Access denied.`，页面显示 `SuperAdmin`（超级管理员身份）。

## 已知现象（不是镜像坏了）

- Dolibarr 的拒绝访问 `accessforbidden()` 返回 **HTTP 200** + 正文 `Access denied.`，不是 403——判断请按正文。
- 登录后首页提示 `Warning: setup not complete` 之类是正常的（lab 未做完整公司资料设置）。
- 第一次访问要等 MariaDB 起来（entrypoint 轮询，通常 2–5 秒）。
- 容器里的 MariaDB 数据在镜像内 `/var/lib/mysql`：`docker rm` 重建容器即回到干净初始状态；不要给
  `/var/lib/mysql` 挂空卷，否则没有表。
- 每次跑 PoC 都会在容器 `/tmp` 里新增 `sess_*` 文件（并被 PHP 改写），并在 `lowpriv` 会话里留下状态；
  重跑或重新演示请先 `docker rm -f doli-fm-lab` 再 `docker run` 起干净容器。
- 镜像里 `/var/www/html` 属主是 www-data（php 官方镜像默认）；PoC 只使用 `/tmp`，不依赖这一点。

## 已知边界 / 这个环境不展示什么

- 只验证了 CVE-2026-162660（FileManager 6.0.1 的 `ajaxfileuploader.php` 任意目录上传 + `/tmp` 会话伪造提权）。
  未动态验证修复版（DoliMods `filemanager_6.0.2` / commit `067b44f...`），报告里给出了修复代码的源码级对比。
- 只测单实体（entity 1）与 `admin` 登录名；未测 multicompany、改名管理员、其他可写目录（如 webshell 落地）、
  FileManager 其它端点。
- 其它内容见 `docs/CVE-2026-162660-nvd-candidates.md`（扩展候选检索与未尝试候选）。

## 安全声明

- 默认口令弱（见上），容器内是故意含漏洞的靶场（超级管理员 + 一个零权限用户）。
- **只用于隔离实验环境**；严禁暴露公网或不可信网络（`docker run -P` 会发布到宿主所有接口，请像上面那样只绑
  `127.0.0.1:<port>`）；用完 `docker rm -f doli-fm-lab`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162660 | PASS | 200 | evidence/CVE-2026-162660.pcap | poc/cve-2026-162660.py | REPORT-CVE-2026-162660.md | lowpriv (no admin, no filemanager right) POSTed sess_cve16266090b0221a809d49c6965a to /custom/filemanager/ajaxfileuploader.php?upload_dir=/tmp (JSON size=64) and then cookie DOLSESSID_202090d99e57e3123e42cd2520dc501a0d84eaf9=cve16266090b0221a809d49c6965a granted superadmin: /user/list.php shows SuperAdmin+lowpriv, /admin/company.php and /user/card.php?id=1 no longer 'Access denied.' (controls: lowpriv denied, unauthenticated upload->login page, un-uploaded cookie->not authenticated, /etc upload->ErrorDirNotWritable) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
