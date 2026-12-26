# TastyIgniter ti-theme-orange 4.6.1 漏洞复现交付（CVE-2026-159698）

本目录是针对 **TastyIgniter core v4.6.4 + ti-theme-orange v4.6.1** 一条公告的可复现环境 + 证据。
结论：**CVE-2026-159698 复现成功（PASS）** —— ti-theme-orange 4.1.5–4.6.1 的
`Checkout::onChoosePayment()` 在访客切换支付方式时只调用
`$this->order->updateQuietly(['payment' => $code, 'order_total' => $cartTotal])`，
**只改 `orders.order_total`、不重写 `order_menus` / `order_totals`**。
访客先把 20 件（£13.99/件，合计 £279.80）的购物车保存成订单，再把购物车减到 1 件、选择 Stripe：
订单项/订单行仍是 20 件 £279.80，但 `order_total` 变成 £13.99，Stripe 网关按 £13.99 创建 PaymentIntent，
webhook 校验（只比较 `order_id` 与 `order_total`）通过，订单被标记为已支付（`processed=1`，状态 `Received`）。
后台订单页显示 20 件 × £13.99 = £279.80 与 `(1 Total Items)`，订单列表该单 Order Total 显示 £13.99。详见
`REPORT-CVE-2026-159698.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159698.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159698.py` | 独立 PoC（15 项断言：2 组对照 + 触发 + 效果；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159698.pcap` | 483 帧真实抓包（含本次 nonce 与触发/验收请求） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机默认 sibling
`/home/wsl/chat/tastyigniter_orange_4.6.1_artifacts/tastyigniter_orange_4.6.1.tar`）；
校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes` 为准。

## 镜像

- 镜像 tag：`tastyigniter:orange-4.6.1`；镜像 digest：
  `sha256:f504ebbb604ada7128c5964383eafb6d56fc13d88db30fc8dacfa70d97c98d81`
  （`docker image inspect tastyigniter:orange-4.6.1 --format '{{.Id}}'`）。
- 体积：615,502,590 字节（约 616MB）。同构未瘦身构建（`tastyigniter:orange-4.6.1-before`，
  多出被 squash 掉的层/重复文件）1,158,835,250 字节。
- 内容：Debian 13 (trixie) + Apache 2.4 + PHP 8.3.38 (mod_php) + MariaDB 11（与 Web 同容器，
  DB 数据预置在镜像里）+ TastyIgniter：core **v4.6.4**、ti-theme-orange **v4.6.1**（受影响版本，
  通过 composer 固定；上游 dist 参考 `4cf9c3d05cd4378add9d271f8a813fc890859baa`）、ti-ext-cart v4.9.3、
  ti-ext-payregister v4.5.0、ti-ext-user v4.4.2、laravel v13.49.0、livewire v3.8.15。
  **TastyIgniter 应用代码未改一行。**
  - 镜像内多了一个仅用于 lab 的组件：`/opt/mock-stripe/mock_stripe.php`（**api.stripe.com 的本地替身**，
    PHP TLS 服务；entrypoint 把 `api.stripe.com` 解析到 127.0.0.1，证书由镜像内自签 CA 签发并加入信任库；
    只实现 PaymentIntents 的 create/retrieve/update/confirm 与 `/_lab/intents` 调试列表）。
    公告作者在其离线 lab 里也是用本地替身替换 api.stripe.com，不属于 TastyIgniter 代码。
  - DB 预置（烘焙）：支付方式 Cash On Delivery（默认）+ **Stripe Payment（启用，测试模式）**；
    Stripe `order_status=1 (Received)`；`test_secret_key=sk_test_lab_mock_stripe`、
    `test_webhook_secret=whsec_lab_mock_stripe_2026`；游客下单开启；演示菜单 menu_id=6
    「Whole catfish with rice and vegetables」£13.99。
- 导入与校验（在存放 tar 的外部目录里执行）：

  ```bash
  sha256sum tastyigniter_orange_4.6.1.tar   # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s tastyigniter_orange_4.6.1.tar   # 与 MANIFEST.json 的 image.tar_bytes 比对
  docker load -i tastyigniter_orange_4.6.1.tar
  docker images                             # 导入后镜像名：tastyigniter:orange-4.6.1
  ```

- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`；
  before 1,158,835,250 → after 615,502,590 字节（-46.9%，-543,332,660）；
  方法：在同一 Dockerfile 流水线构建出未裁剪版本后，删 `/usr/src/php.tar.xz`、`/usr/local/include`、
  vendor 下 `tests/`、`docs/`、phpunit/phpstan 配置与顶层 tests/package.json/vite 配置，再以
  `docker export` + `docker import`（保留 ENV/WORKDIR/ENTRYPOINT/EXPOSE）把合并后的文件系统压成单层镜像，
  去掉原多层镜像里被替换/删除文件的旧层数据（基线底座已带 `--no-install-recommends`、同层 apt 清理、
  去 doc/man/locale、MariaDB redo log 8M）。构建材料在归档目录 `../tastyigniter_orange_4.6.1_build/docker/`。
- 构建材料：`Dockerfile`（`FROM tastyigniter:4.6.4`，pin theme 4.6.1 + 安装 mock Stripe/证书 +
  烘焙 Stripe 配置 + 裁剪）、`mock-stripe/mock_stripe.php`、`configure-stripe.php`、`entrypoint.sh`。
  *注*：最终交付镜像还经过了 §镜像说明的 squash 步骤（见 MANIFEST 的 `slimming.methods`），
  其 digest 即上面的 digest。

## 默认凭据（镜像内置的 lab 数据）

| 用途 | 值 | 说明 |
|---|---|---|
| 超级管理员 | `admin@tastyigniter.lab` / `AdminPass2026!` | Owner 角色，`super_user=1`（PoC 用它看后台订单） |
| 数据库 | 库 `tastyigniter`，用户 `ti` / `TiLabPass2026!`；`root` 走 unix_socket 无口令 | MariaDB 11，`utf8mb4`，无表前缀 |
| Stripe（测试模式，仅 lab） | `sk_test_lab_mock_stripe` / `whsec_lab_mock_stripe_2026` | 只连镜像内 api.stripe.com 替身，不出网 |

- `.env` 额外加了一行 `IGNITER_URL_POLICY=detect`（上游默认 `urlPolicy=force` 会按 `APP_URL` 生成链接，
  容器映射到宿主任意端口时重定向会指 `http://localhost/...`；`detect` 跟随请求 Host 头）。与本 CVE 无关。

## 启动（一键）

```bash
# 只绑 127.0.0.1；注意要暴露两个端口：80=web，443=mock Stripe 本地替身
# 端口可自选，但 PoC 默认把「web 端口 + 1」当成 mock Stripe 端口（也可用 --stripe-url 指定）
docker run -d --name ti-orange-lab \
    -p 127.0.0.1:18110:80 -p 127.0.0.1:18111:443 tastyigniter:orange-4.6.1
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18110/default/menus   # 200
curl -sk --noproxy '*' https://127.0.0.1:18111/_lab/health                                    # {"ok":true}
```

- 浏览器打开 `http://127.0.0.1:18110/`（门店 `/default/menus`），后台 `/admin`（用 admin 凭据登录后
  左侧 Orders 可见订单列表）。
- **每次 PoC 运行都会在镜像 DB 落 3 个新订单并把攻击单标记为已支付**。要重跑或重新演示，先
  `docker rm -f ti-orange-lab` 再 `docker run` 起一个干净容器（镜像里是干净初始态）。
- 镜像内 mock Stripe 的 intent 状态文件是 `/opt/mock-stripe/intents.json`（容器层，不落宿主）。

## 一键验证

```bash
# 在交付目录（含 MANIFEST.json）里执行；需要 kit 的 repro-verify.sh（抓包 + nonce + 回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159698.py \
    --target http://127.0.0.1:18110 --cve CVE-2026-159698 \
    --capture-port 18110 --timeout 150 --update-manifest --force
# 末行应为 REPRO_VERIFY: PASS
```

只跑 PoC（不抓包）：`python3 poc/cve-2026-159698.py --target http://127.0.0.1:18110`，
末行 `REPRO_VERDICT: PASS ...`（15 项断言：2 组对照 + 触发 + 效果）。

PoC 断言概要：
- 对照 1：1 件 × £13.99 订单选 Stripe → intent 1399 → 付款 + 签名 webhook → 后台 1 件 / £13.99 / Received；
- 对照 2：20 件 £279.80 订单不改购物车，只付 £13.99 → 被网关拒绝，订单未 Received（列表 `Incomplete`）；
- 触发：20 件订单 → 购物车减到 1 件 → 选 Stripe → intent 1399 → 付款 + 签名 webhook → 订单状态 Received，
  但订单项仍是 20 件 £279.80、`(1 Total Items)`，订单列表 Order Total 为 £13.99。

## 已知现象（不是镜像坏了）

- 第一次启动要等 MariaDB + mock Stripe 起来（entrypoint 轮询，通常 2–6 秒）。
- 镜像约 616MB：同一容器里装了 MariaDB + Apache/PHP 8.3 + 完整 Laravel/TastyIgniter vendor + 预置 DB。
- 容器里的 MariaDB 数据目录 `/var/lib/mysql` 是**镜像内**的：`docker rm` 重建容器会回到干净初始状态。
  不要给 `/var/lib/mysql` 挂空卷，否则会没有表。
- Apache 日志里的 `AH00558 ... Could not reliably determine the server's fully qualified domain name`
  是无害告警。
- 默认履约方式是 delivery，会要求街道地址（校验报 `Please enter a valid street address.`）；
  PoC 先把履约方式切成 collection（自取），与公告的 pick-up 场景一致。
- 后台登录有节流（6 次/分钟）；PoC 每个场景只用管理员登录一次，正常不受影响。
- 非超级管理员后台页面权限不足时 TastyIgniter 用 HTTP 500 渲染提示页（与本 CVE 无关）。

## 已知边界 / 这个环境不展示什么

- 只验证了 Stripe 网关路径；Mollie / PayPal / Square / Authorize.Net 未实测。
- 只测访客 + 自取 + 一页结账；登录客户、两页结账模式未测。
- Stripe 网关是镜像内离线本地替身（自签 CA 的 api.stripe.com）；未连接真实 Stripe。
- 修复版 4.6.2 未构建镜像对照；4.6.2 的修复语义来自上游 commit
  `be014be3b981a84348e601c3c109c50b643da077`（新增 `saveOrderPayment()`，同一事务内重写订单项/合计）。
- **扩展复现**（NVD + CVE.org）按用户要求**未执行**（固定队列单条任务，只做目标 CVE）。
- 后台「Payment Attempts」tab 是异步加载，PoC 未解析；未在 PoC 里直接读 `payment_logs` 表。

## 安全声明

- 默认口令弱（`admin@tastyigniter.lab / AdminPass2026!`、DB `ti / TiLabPass2026!`、
  Stripe 测试 secret `sk_test_lab_mock_stripe`），**只用于隔离实验环境**；严禁暴露公网或不可信网络
  （`docker run -P` 会发布到宿主所有接口，请像上面那样只绑 `127.0.0.1:<port>`）。
- 容器内是完整 TastyIgniter 后台（含超级管理员）+ 故意含漏洞的旧版本，属于**靶场镜像**。
- mock Stripe 只能由容器内 127.0.0.1 与宿主映射的 127.0.0.1:<port> 访问；不要把它暴露到不可信网络。

## 证据与门禁

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159698 | PASS | 483 | evidence/CVE-2026-159698.pcap | poc/cve-2026-159698.py | REPORT-CVE-2026-159698.md | 访客 20 件(£13.99/件)订单保存后把购物车减到 1 件、触发 checkout::choose-payment stripe：订单项仍 20 件共 £279.80，但 orders.order_total 被写成 £13.99，Stripe 只为 £13.99 创建 PaymentIntent(1399)；签名 webhook 被接受(200 Webhook Handled)，后台订单 Received、列表 Order Total £13.99；对照 1（1 件 £13.99 正常收款成功）与对照 2（对 £279.80 订单只付 £13.99 被拒、未 Received）均符合预期；15/15 断言通过 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
