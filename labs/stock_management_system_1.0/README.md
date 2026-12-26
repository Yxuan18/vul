# Stock Management System 1.0 —— 漏洞复现交付（itsourcecode PHP/MySQL 库存管理系统）

本交付目录包含一个单容器复现镜像（Apache + PHP + MariaDB，数据已灌入）以及 6 条漏洞的
PoC / 抓包 / 报告：种子 CVE-2026-159336（`php_action/core.php` 缺失认证），以及由其
NVD / CVE.org 关键词扩展得到的 5 条候选（2 条 XSS + 3 条 SQL 注入）。

## 1. 交付物与获取方式

- 镜像 tar 不在本目录内（外部目录交付）。导入并自发现镜像名：

```bash
TAR=$(ls /path/to/*.tar | head -1)     # 交付人提供的外部 tar 路径
docker load -i "$TAR"
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'stock-management:1.0$' | head -1)
```

- 校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（`sha256sum "$TAR"` 对比）。
- 镜像 digest（`image.digest`）：`sha256:2eb5c90b4cf15b601f561111527ae52e52dbc13327e649ed2ee5ed9e8f75f976`
- 镜像大小：585,632,667 bytes（约 559 MiB）

## 2. 启动与端口

```bash
docker run -itdP --name stock-lab "$IMG"
docker port stock-lab 80/tcp        # -P 每次重新分配宿主端口，必须现查
PORT=$(docker port stock-lab 80/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' "http://127.0.0.1:${PORT}/stock/"     # 应看到 "Login Inventory" 登录页
```

- 应用部署在 `/var/www/html/stock/`（URL 前缀 `/stock/`），与上游 README 的 `htdocs/stock/` 一致。
- 容器入口先起 MariaDB（数据已在镜像内），就绪后 `apache2ctl -D FOREGROUND`。
- 清理：`docker rm -f stock-lab`（数据在镜像层内，删容器后重建仍是初始状态）。

## 3. 默认凭据

- 后台管理员：`admin` / `password`（来自上游 `database/stock.sql`；登录页 `/stock/index.php`）。
- 数据库：库 `stock`，应用写死 `127.0.0.1` / `root` / 空口令（`php_action/db_connect.php`）。
  镜像里已创建 `'root'@'127.0.0.1'`（空口令、全权限）以匹配该连接参数。

## 4. 一键验证

- 登录页：`/stock/` → 200，含 `Stock Management System` / `Login Inventory`。
- 种子漏洞（无需任何 Cookie）：
  `curl --noproxy '*' -i "http://127.0.0.1:${PORT}/stock/php_action/fetchProductData.php"`
  → `HTTP/1.1 302 Found` + `Location: http://localhost/stock/index.php`，
  但**响应体仍是** `[["7","Half Pant"],["8","Polo T-shirt"]]`（应被拒绝却泄露了受保护数据）。
- 每条漏洞的完整证据与重跑步骤见 `REPORT-CVE-<id>.md`。

## 5. 镜像瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes：756,431,386 → after_bytes：585,632,667（-170,798,719）
- methods：`slim-base-image`、`no-install-recommends`、`same-layer-apt-cleanup`、
  `drop-docs-man-locale-info`、`shrink-mariadb-innodb-log-to-8m`
- 明细见 `MANIFEST.json` 的 `image.slimming`；瘦身后已重新跑 `verify-image.sh` 与 `repro-verify.sh`，
  `verified_digest` 绑定到最终 digest。

## 6. 已知现象

- `core.php` 的跳转地址写死为 `http://localhost/stock/index.php`（上游原样）。因此**所有**
  `php_action/*.php` 的 302 响应里 `Location` 指向 `localhost`——这是源码行为，不是镜像配置问题；
  curl/浏览器如果跟随该跳转会跑到本机 80 端口（必然失败），验证时请**不要跟随跳转**（`curl` 不加 `-L`，
  PoC 已禁用自动跟随）。
- 镜像里 PHP `display_errors=Off`（生产态），所以 302 响应体里只有数据、没有 PHP Notice；
  上游 Windows XAMPP 环境可能多一条 `Undefined index: userId` 的 Notice（不影响漏洞）。
- 数据库 `orders` 表在种子 SQL 里没有数据（0 行），`order_item` 有 9 行；个别 SQL 注入报告用
  `order_item` 行或 PoC 自建的实验订单（`order_status=2` 软删除残留）做时间盲注取证，属正常。
- 每次跑 PoC 都会在 `brands` 表留下 `brand_status=2` 的探测品牌行（`poc-*`），`fetchBrand` 不再列出，
  不影响功能。

## 7. 安全声明

- **默认口令弱（admin/password、数据库 root 空口令），这是上游默认值，仅供隔离实验环境使用。**
- `docker run -P` 会把容器端口发布到宿主**所有接口**。
- **严禁把本镜像/容器暴露到公网或任何不可信网络**；请只在本地/隔离网段验证，用完 `docker rm -f`。

## 8. 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159336 | PASS | 98 | evidence/CVE-2026-159336.pcap | poc/cve-2026-159336.py | REPORT-CVE-2026-159336.md | no-cookie GET fetchProductData.php returned '[["7","Half Pant"],["8","Polo T-shirt"]]' (HTTP 302, Location='http://localhost/stock/index.php') equal to authenticated data; no-cookie POST createBrand.php -> '{"success":true,"messages":"Successfully Added"}', brand poc-RV-ace214dd36842cacdc0dc6a5-4qd5j3 persisted (id=19) and re-hidden unauth; control: bad login rejected, admin session fetchProductData.php HTTP 200 |
| CVE-2026-159338 | PASS | 40 | evidence/CVE-2026-159338.pcap | poc/cve-2026-159338.py | REPORT-CVE-2026-159338.md | orders.php?o=editOrd&i=<sql-valid break-out> reflected the raw payload '<script>alert("RV-97bb583a070616036344f2bd")</script>' in the hidden orderId input (HTTP 200, unescaped); control i=1 rendered value="1" with no script |
| CVE-2026-159337 | PASS | 20 | evidence/CVE-2026-159337.pcap | poc/cve-2026-159337.py | REPORT-CVE-2026-159337.md | GET index.php/<path-info payload> reflected '<script>alert("RV-9709c0b93b67dcfd6f6b663b")</script>' unescaped via $_SERVER['PHP_SELF'] into the login form action (HTTP 200); control plain index.php has action="/stock/index.php" and no script |
| CVE-2026-144777 | PASS | 84 | evidence/CVE-2026-144777.pcap | poc/cve-2026-144777.py | REPORT-CVE-2026-144777.md | editPayment.php orderId=<id> AND SLEEP(2) delayed 2.00s (control orderId=<id> 0.00s, SLEEP(0) 0.00s, unmatched id 0.00s; all success:true) -> unquoted orderId SQL injection; lab order 8 created/removed via HTTP |
| CVE-2026-140272 | PASS | 58 | evidence/CVE-2026-140272.pcap | poc/cve-2026-140272.py | REPORT-CVE-2026-140272.md | removeProduct.php productId='7 AND SLEEP(2)' delayed 2.00s (SLEEP(0) 0.00s, unmatched id 0.00s, all success:true) -> unquoted productId SQL injection; products 7/8 still listed afterwards |
| CVE-2026-140271 | PASS | 48 | evidence/CVE-2026-140271.pcap | poc/cve-2026-140271.py | REPORT-CVE-2026-140271.md | removeOrder.php orderId='1 AND SLEEP(2)' delayed 4.00s (2 order_item rows x SLEEP(2); SLEEP(0) 0.00s, unmatched id 0.00s, all success:true) -> unquoted orderId SQL injection |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 9. 漏洞清单（索引）

| CVE | 简述 | 结论 | 报告 |
|---|---|---|---|
| CVE-2026-159336 | 种子：`php_action/core.php` 缺 `exit` → 所有 `php_action/*` 未认证可读可写 | PASS | `REPORT-CVE-2026-159336.md` |
| CVE-2026-159338 | 扩展：`orders.php` 参数 `i` 反射型 XSS | PASS | `REPORT-CVE-2026-159338.md` |
| CVE-2026-159337 | 扩展：`index.php` 登录页 `PHP_SELF` PATH_INFO 反射型 XSS | PASS | `REPORT-CVE-2026-159337.md` |
| CVE-2026-144777 | 扩展：`php_action/editPayment.php` 参数 `orderId` SQL 注入 | PASS | `REPORT-CVE-2026-144777.md` |
| CVE-2026-140272 | 扩展：`php_action/removeProduct.php` 参数 `productId` SQL 注入 | PASS | `REPORT-CVE-2026-140272.md` |
| CVE-2026-140271 | 扩展：`php_action/removeOrder.php` 参数 `orderId` SQL 注入 | PASS | `REPORT-CVE-2026-140271.md` |

- 扩展检索候选文档：`docs/CVE-2026-159336-nvd-candidates.md`
- 证据索引：`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 交付契约：`MANIFEST.json`

## 10. 这个环境不展示什么（边界）

- 不展示 Windows XAMPP 下的 Notice/绝对路径泄露（`D:\xampp\htdocs\stock\...`）；本镜像为 Linux/PHP 8.2。
- 不展示 `core.php` 缺认证之外的所有端点（如 `changePassword.php`、`createOrder.php`）的逐个验证；
  这些端点根因相同（都 `require_once 'core.php'`），未逐个取证。
- SQL 注入只用时间盲注证明，未做数据读取/写 webshell 等进一步利用。
- XSS 只做了服务端响应回显取证，未在真实浏览器执行，也未评估浏览器端缓解。
- 未复现 `changeUsername.php` 的 `UPDATE users SET username='$username'` 写操作（会改管理员用户名，有破坏性）。
