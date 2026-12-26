# facileManager 6.0.10 漏洞复现交付（CVE-2026-159443）

本目录是针对 **facileManager 6.0.10**（fmDNS 模块 7.4.7）一条公告的可复现环境 + 证据。
结论：**CVE-2026-159443 复现成功（PASS）** —— 未认证攻击者只用固定 account key `default`，向
`admin-servers.php?addserial`（`update_from_client=1`）发送带 SQL 的 **POST 参数名**，经 fmDNS
`updateServer()` 拼进 `UPDATE ... SET` 的注入，激活自己刚注册（管理员未批准）的服务器，再用未认证的
`buildconf.php` 把该行读回：数据库版本/用户/库名、`fm_users` 管理员 bcrypt 密码哈希、
`fm_options.ssh_key_priv` 的 SSH 私钥、`fm_dns_servers` 服务器列表。详见 `REPORT-CVE-2026-159443.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159443.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159443.py` | 独立 PoC（9 项检查，含 4 项对照；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159443.pcap` | 211 帧真实抓包（含本次 nonce 与触发请求） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机为 `/home/wsl/chat/docker_tar/`，文件名
`facilemanager_6.0.10.tar`）；校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes` 为准
（不要依赖 `.tar.sha256` 伴生文件）。

## 镜像

- 镜像 tag：`facilemanager:6.0.10`；镜像 digest：
  `sha256:137693df9ac71150ef718cef4be3b83996dcc707c4f421277c08aef58e05d721`
  （`docker image inspect facilemanager:6.0.10 --format '{{.Id}}'`）。
- 导入与校验（在存放 tar 的外部目录里执行）：

  ```bash
  sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s *.tar          # 与 MANIFEST.json 的 image.tar_bytes 比对
  docker load -i <校验通过的那个 tar 文件>
  docker images            # 导入后镜像名：facilemanager:6.0.10
  ```

- 内容：Debian 12 (bookworm-slim) + Apache 2.4 + PHP 8.2（mysqli/curl/posix 等）+ MariaDB 10.11
  （与 Web 同容器，DB 数据预置在镜像里），**上游 facileManager `v6.0.10-complete` 的 `server/` 原样** 放在
  `/var/www/html`（应用代码未改一行；`fm_version=6.0.10`、`fmDNS 7.4.7`）。`entrypoint` 后台起
  `mariadbd`、前台跑 Apache。容器以 root 运行入口脚本、Apache 以 www-data 运行；不需要任何特权。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 762,143,103 bytes → after 642,275,069 bytes（-15.7%）；方法：
  `--no-install-recommends` + 同层清 apt lists、删 `/usr/share/{doc,man,info,locale}`、
  MariaDB InnoDB redo log 96M→8M（`/etc/mysql/mariadb.conf.d/99-facilemanager-lab.cnf`）。
  `before` 数字来自同一 Dockerfile 的 `--build-arg SLIM=0` 变体（未做上述优化）。
- 构建材料（Dockerfile、setup.sh、seed.php、entrypoint.sh、上游源码树）在归档目录
  `../facilemanager_6.0.10_build/docker/`（交付目录里不放构建物）。

## 默认凭据（镜像内置的 lab 数据）

| 用途 | 值 | 说明 |
|---|---|---|
| Web 管理员 | `admin` / `FacileAdmin2026!` | 安装器创建；`fm_users` 里是 bcrypt 哈希（PoC 读的就是它） |
| 客户端 account key | `default` | 安装器默认写入 `fm_accounts`（不可改；本漏洞只需它，不需要账号） |
| 数据库 | 库 `facileManager`，用户 `fm` / `fmpass` | socket `localhost`；`root` 走 unix_socket 无口令 |

- 预置状态（均等价于管理员在页面上的操作）：
  - `fm_active_modules` = `a:1:{i:0;s:5:"fmDNS";}`（Settings → Tools 激活 fmDNS）
  - `fm_options.ssh_key_priv` / `ssh_key_pub`（account_id=1）：构建期 `ssh-keygen -t rsa -b 2048` 生成的
    **lab 专用**密钥对（1831 字节 OpenSSH 私钥），对应管理员在 Settings → General 点 Generate
  - DNS 服务器 `ns1`：用客户端 `addserial` 注册后置 `server_status=active`、`server_installed=yes`、
    `server_version=9.18.24-1-Debian`
  - `client_auto_register=1`（安装器默认）——因此攻击者可以自己注册服务器名
- 默认 `config.inc.php` 由安装器生成，额外追加了一行 `define('FM_NO_REWRITE_TEST', true);`：
  facileManager 未登录页面会自检 `http://HTTP_HOST/admin-accounts.php?verify`，容器经端口映射访问时
  HTTP_HOST 的端口在容器内不可达会误报 "Requirement Error"；设这个上游文档化的开关后登录页正常。

## 启动（一键）

```bash
# 只绑 127.0.0.1，端口 18060 可自选
docker run -d --name fm-lab -p 127.0.0.1:18060:80 facilemanager:6.0.10
docker port fm-lab                          # 注意：若用 -P，每次都会重新分配宿主机端口
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18060/   # 200 = 登录页
```

- 浏览器打开 `http://127.0.0.1:18060/`，应看到 `Login` 登录页；用 `admin` / `FacileAdmin2026!` 登录后进入
  Dashboard，Settings 里能看到已激活的 fmDNS 模块与已注册的 `ns1`。
- **每次 PoC 跑完都会改库**（注册一个随机 `atk-*` 服务器并把它激活）。要重跑 PoC 或重新演示，
  先 `docker rm -f fm-lab` 再 `docker run` 起一个干净容器（镜像里是干净状态，不落盘到宿主）。

## 一键验证

```bash
# 在交付目录（含 MANIFEST.json）里执行；需要 kit 的 repro-verify.sh（抓包 + nonce + 回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159443.py \
    --target http://127.0.0.1:18060 --cve CVE-2026-159443 \
    --capture-port 18060 --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

只跑 PoC（不抓包）：`python3 poc/cve-2026-159443.py --target http://127.0.0.1:18060`，
末行 `REPRO_VERDICT: PASS ...`（9 项检查：4 项对照 + 5 项触发）。

## 已知现象（不是镜像坏了）

- 第一次启动要等 MariaDB 起来（entrypoint 轮询，通常 2–5 秒）；`HEALTHCHECK` 已配置。
- 镜像约 642MB：同一容器里装了 MariaDB + Apache/PHP + 完整 facileManager 源码 + 预置 DB。
- 容器里的 MariaDB 数据卷 `/var/lib/mysql` 是**镜像内**的：`docker rm` 重建容器会回到干净初始状态。
  不要给 `/var/lib/mysql` 挂空卷，否则会没有表。
- Apache 日志里的 `AH00558 ... Could not reliably determine the server's fully qualified domain name`
  是默认 vhost `ServerName localhost` 的无害告警。
- `display_errors=Off`（生产态），SQL 报错不会回显在页面上——本 PoC 的判定都落在响应体数据上。
- `fm-install.php` 仍在（上游原样），因为已安装，访问会 302 回 `/`。
- 端口用 `-p` 手动映射时端口固定；`-P` 每次重新分配，用 `docker port fm-lab` 现查。

## 已知边界 / 这个环境不展示什么

- **只**验证了 fmDNS `updateServer()`（`class_servers.php` L302，参数名拼 SET）这条路径与
  `buildconf.php` 回读；公告提到的 fmDNS `addServer()`、fmFirewall 的 add/update 同类拼接、fmDHCP/fmWifi
  本次**没测**。
- `client_auto_register=0` 时的攻击（需已知服务器名）、时间盲注/堆叠查询本次没测。
- 没有构建 6.0.11（fmDNS 7.4.8）修复版对照镜像；修复信息只是公告内容。
- 只拿到 SSH 私钥的首行/长度/尾行（证明可读回），没有在真实受管服务器上用它登录，也没有逐字节拼接整把密钥。
- **扩展复现**（NVD + CVE.org）按用户要求**未执行**（固定队列单条任务，只做目标 CVE）。
- 单管理员账号、单 DNS 服务器、无 DNS 区域；DB 与 Web 同容器（真实部署通常分机）。

## 安全声明

- 默认口令弱（`admin` / `FacileAdmin2026!`、DB `fm` / `fmpass`、account key `default`），**只用于隔离实验环境**；
  严禁暴露公网或不可信网络（`docker run -P` 会发布到宿主所有接口，请像上面那样只绑 `127.0.0.1:<port>`）。
- 容器内是完整 facileManager 管理界面（超级管理员）+ 预置 SSH 私钥选项，属于**故意含漏洞**的靶场镜像。
- 镜像内的 SSH 私钥是构建期新生成的 lab 专用密钥，与任何真实系统无关。

## 证据与门禁

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159443 | PASS | 211 | evidence/CVE-2026-159443.pcap | poc/cve-2026-159443.py | REPORT-CVE-2026-159443.md | 未认证（AUTHKEY=default）经 admin-servers.php?addserial 参数名 SQL 注入激活未批准服务器 atk-a87b103c(serial 619572702)，buildconf.php 回读 DB 版本/用户/库、fm_users admin bcrypt 哈希、SSH 私钥(ssh_key_priv 首行 -----BEGIN OPENSSH PRIVATE KEY-----/长度/末行) 与服务器列表(含 ns1)；对照：错误 key 被拒、注入前 buildconf=Server is not found.、SQL 放参数值不执行 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
