# phpRedisAdmin 1.29.0 漏洞复现交付（CVE-2026-159430）

本目录是 **phpRedisAdmin 1.29.0** `export.php` `export_redis()` 转义不完整（CWE-77）漏洞的
可复现环境 + 证据。结论：**CVE-2026-159430 复现成功（PASS）** —— 管理员登录后导出 Redis key
（`POST /export.php?key=<key>`，`type=redis`），攻击者事先写入的 value 中的换行被 `addslashes()`
原样保留，导出文本多出一行 `SET ...` 命令；把导出文本用 `redis-cli < export.redis` 回放后，该注入
命令真的在 Redis 执行（`cve159430:proof:<nonce>` 从无到有）。对照：未登录导出 302 跳登录页、错误
口令被拒、良性 key 只导出一行、同一 key 的 JSON 导出把换行转义成 `\n`、回放前 proof key 不存在。
详见 `REPORT-CVE-2026-159430.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159430.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159430.py` | 独立 PoC（12 项断言，含 5 项对照；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159430.pcap` | 132 帧真实抓包（含本次 nonce 与完整登录/导出请求） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-159430-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索结果（候选 3 条全部跳过，已选 0） |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

## 镜像与外部 tar

- 镜像 tag：`phpredisadmin:1.29.0`；镜像 digest：
  `sha256:6ef434f311fbda2c7dc59bdef6ebf90a119bc32be7d6f46dca7b32b87c074090`
  （`docker image inspect phpredisadmin:1.29.0 --format '{{.Id}}'`），大小 **129,556,553 bytes**。
  本机同时存在同 digest 的命名空间前缀 tag，`docker images` 按 tag 找到即可。
- 镜像 tar **不在本交付目录内**，放在外部目录（本机 `/home/wsl/chat/docker_tar/`），用自发现方式找：
  ```bash
  cd /home/wsl/chat/docker_tar
  sha256sum *.tar        # 与 MANIFEST.json 的 image.tar_sha256 比对
                         # 期望 d5e6db2de811facbf4471ba093099e1943a72df6265d02076ad553b0089f8ce2
  stat -c%s *.tar        # 与 MANIFEST.json 的 image.tar_bytes 比对（期望 133022208）
  # 匹配上的那个 tar（phpredisadmin_1.29.0.tar）：
  docker load -i <上面 sha256 与 133022208 都匹配的 tar 文件>
  docker images          # 导入后镜像名：phpredisadmin:1.29.0
  ```
- 内容：`debian:trixie-slim` + Redis 8.0.2（`redis-server`/`redis-cli`）+ PHP 8.3.38 CLI 二进制与
  扩展 + phpRedisAdmin。应用为上游 `erikdubbelboer/phpRedisAdmin` tag **v1.29.0** 源码（**未改动**，
  `export.php` 保持 `addslashes()` 原样），部署在 `/var/www/html`；Web 服务用 PHP 内置服务器
  `php -S 0.0.0.0:80 -t /var/www/html`（与上游 phpRedisAdmin 官方 Dockerfile 的部署模式一致）。
- 与上游的差异（都是部署配置，漏洞代码未动）：
  1. 依赖用上游 `composer.lock` 在构建期 `composer install --no-dev --optimize-autoloader`
     生成 `vendor/`（`predis/predis` v2.4.1、`paragonie/random_compat`）；
  2. `includes/config.inc.php` 由上游 `includes/config.environment.inc.php` 复制而来（与上游
     Dockerfile 一致），配置来自镜像内环境变量：`ADMIN_USER=admin`、`ADMIN_PASS=adminpassword`、
     `COOKIE_AUTH=true`（表单/cookie 登录）、`REDIS_1_HOST=127.0.0.1`、`REDIS_1_PORT=6379`、
     `REDIS_1_NAME="local redis"`；
  3. 容器入口先起本地 `redis-server --bind 127.0.0.1 --port 6379 --save "" --appendonly no`，
     就绪后再起 PHP 内置 Web 服务器。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before **540,943,939 bytes** → after **129,556,553 bytes**（-76.0%）；方法：多阶段构建、
  只把 PHP CLI 二进制 + `/usr/local/etc/php` + `/usr/local/lib/php` 拷进 `debian:trixie-slim`
  （丢掉 `php:8.3-apache` 的 PHPIZE_DEPS/apache 层）、`--no-install-recommends`、同层清 apt
  lists/doc/man/info/locale、丢弃 composer 缓存。`before` 来自同一 Dockerfile 的 `--target before`
  变体（`php:8.3-apache` 底座 + 含 recommends 安装）。
- 构建材料（Dockerfile、entrypoint.sh、上游源码树 app/、NVD 检索 JSON 等）在归档目录
  `../phpredisadmin_1.29.0_build/`（交付目录里不放构建物；由 `clean-delivery.sh` 归档）。

## 启动

```bash
IMG=phpredisadmin:1.29.0
docker run -d -P --name phpredisadmin-159430 "$IMG"   # 或 bash <kit>/scripts/run-app.sh "$IMG" phpredisadmin-159430
docker port phpredisadmin-159430 80/tcp               # 拿到宿主机端口（每次重新创建都会变）
```

- 容器内端口 80；`-P` **每次重新创建容器都会重新分配宿主机端口**，务必用 `docker port` 现查。
- 默认凭据（镜像内环境变量，可用 `docker run -e` 覆盖）：
  - 登录页 `http://127.0.0.1:<port>/login.php`：**`admin` / `adminpassword`**；
  - Redis 只在容器内 `127.0.0.1:6379` 监听（未暴露端口、无密码），无持久化。
  - 覆盖方式：`-e ADMIN_USER=... -e ADMIN_PASS=...`（`COOKIE_AUTH=true` 保持表单登录）、
    `-e REDIS_1_HOST=... -e REDIS_1_PORT=...`。

## 一键验证

```bash
PORT=$(docker port phpredisadmin-159430 80/tcp | head -1 | awk -F: '{print $NF}')
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/login.php"   # 期望 200
curl -s --noproxy '*' "http://127.0.0.1:$PORT/login.php" | grep -o 'local redis - phpRedisAdmin'  # 期望命中
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/export.php"  # 期望 302（跳 login.php）
# 或直接跑镜像验证：
bash <kit>/scripts/verify-image.sh phpredisadmin:1.29.0 --port 80 \
     --path /login.php --expect-title "phpRedisAdmin" --expect-code 200 \
     --path2 / --expect-code2 302
```

复现漏洞（抓包 + 严格验证 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159430.py \
     --target "http://127.0.0.1:$PORT" --cve CVE-2026-159430 \
     --capture-port "$PORT" --timeout 120 --update-manifest
# 末行期望：REPRO_VERIFY: PASS
```

PoC 需要能 `docker exec` 到发布该端口的容器（自动按 `docker port` 反查容器名，或 `--container` 指定），
用来模拟“能把 key/value 写入 Redis 的攻击者”以及“管理员用 `redis-cli` 回放导出文件”。

## 候选扩展（NVD / CVE.org）

- 关键词 `phpredisadmin`（来源 cpe），通道 `api+cveorg`；命中 4 条（含种子本身），候选 3 条：
  CVE-2021-4268（≤1.17.3 CSRF）、CVE-2021-4259（≤1.16.1 `authHttpDigest` 比较错误）、
  CVE-2020-27163（<1.13.2 `login.php` username XSS）。三条均因**版本不匹配**（不影响 1.29.0）
  被跳过，`selected=0`，未新增复现文件。warnings：网页搜索未解析出 CVE 链接（降级 NVD API
  keywordSearch）、用 CVE.org 种子详情补全 CPE。详见 `docs/CVE-2026-159430-nvd-candidates.md`。

## 已知现象

- 用 `redis-cli < export.redis` 回放含换行的导出文件时，**原 key 的那一行会打印
  `Invalid argument(s)`**：`addslashes()` 把 value 里的引号转义成 `\"`，换行后的那一行没有引号闭合，
  redis-cli 跳过它；**但中间注入的命令行照常执行**（stdout 里可见 `OK`）。这是漏洞的真实表现，
  不是环境坏了。
- PHP 内置 Web 服务器是单进程的，并发请求会排队；本复现的请求都是串行的，不受影响。
- 首次启动时容器入口会等 Redis 就绪（约 0.5–2 秒），随后 Apache/PHP 才监听 80；请轮询就绪。
- 页面 CSP/`X-Frame-Options` 等安全响应头由应用自身下发；无 TLS。
- 导出响应为 `text/plain; charset=utf-8`，JSON 导出为 `application/json; charset=utf-8`。

## 安全声明

- 默认凭据 `admin/adminpassword` **非常弱**，Redis 无密码、无 TLS，镜像仅用于隔离实验环境；
  **严禁把 `-P` 发布出的端口暴露到公网或不可信网络**。需要共享时请自行改口令并加网络隔离。
- 镜像内没有训练数据/外部依赖联网需求；容器运行不申请特权、不挂载宿主目录。

## 边界：这个环境不展示什么

- 不展示修复后的行为：上游最新 tag 仍是 `v1.29.0`，修复提交 `2945cc0f`（PR #239，新增
  `redis_cli_escape()` 把控制字符转义为 `\x0a` 等）尚未发版，交付镜像只有存在漏洞的 1.29.0。
- 不展示“远程攻击者直接连 Redis 写 key”：镜像不暴露 Redis 端口，PoC 用容器内
  `redis-cli -x SET` 模拟与目标共享 Redis 的写入方（这是前置条件，不是漏洞利用）。
- 不覆盖 phpRedisAdmin ≤1.28.0 历史版本、`export_redis()` 的 hash/list/set/zset 分支、
  `import.php`、Redis ACL/认证部署，也不模拟浏览器 UI 点击（用 HTTP 客户端发同一请求）。
- 详细边界见 `REPORT-CVE-2026-159430.md` §7。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159430 | PASS | 132 | evidence/CVE-2026-159430.pcap | poc/cve-2026-159430.py | REPORT-CVE-2026-159430.md | export.php (phpRedisAdmin 1.29.0) returned raw newline + injected line 'SET cve159430:proof:RV-11001fe004552e6357003011 injected-RV-11001fe004552e6357003011' (addslashes leaves \n); replaying export with redis-cli in the container set cve159430:proof:RV-11001fe004552e6357003011='injected-RV-11001fe004552e6357003011'; controls: anon 302 login, wrong password rejected, benign export one line, JSON export escaped \n, proof key absent before replay |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
