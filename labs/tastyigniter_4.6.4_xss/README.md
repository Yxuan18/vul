# TastyIgniter core 4.6.4（ti-ext-coupons 4.3.3）漏洞复现交付（CVE-2026-159700）

本目录是针对 **TastyIgniter core v4.6.4 + ti-ext-coupons v4.3.3** 一条公告的可复现环境 + 证据。
结论：**CVE-2026-159700 复现成功（PASS）** —— 已注册客户可在店铺前台把自己的姓名存成
`<script>eval($('[id$=-table]').bootstrapTable(` + `'getData')[0].order.comment)</script>`
（姓名各限 48 字符，故拆成 first_name / last_name 两段，真正的 JS 载荷放在优惠券订单的备注里）。
**超级管理员**打开该客户用过的优惠券的编辑页 `/admin/igniter/coupons/coupons/edit/3` 时，
历史表（`history` datatable，AJAX 加载）把 `customer_name` 单元格原样当 HTML 插入
（core 的 Table 组件用 bootstrap-table 1.21.1 且未设 `escape: true`，`Table::processRecord()`
也不转义），`<script>` 在管理员会话里执行：读表格第 0 行数据里的 `order.comment` 并 `eval`，
以管理员会话 `POST /admin/users/create`（`X-IGNITER-REQUEST-HANDLER: onSave`，`User[super_user]=1`）
**创建新的超级管理员账号**；随后攻击者用该账号登录后台并可打开 `/admin/users/edit/1`。
详见 `REPORT-CVE-2026-159700.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159700.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159700.py` | 独立 PoC（无头 Chromium 驱动真实前台/后台，14 项断言；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159700.pcap` | 1304 帧真实抓包（含本次 nonce 与 XSS 触发的 `POST /admin/users/create`） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机为 `/home/wsl/chat/docker_tar/`，文件名
`tastyigniter_4.6.4_xss.tar`）；校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes`
为准（不要依赖 `.tar.sha256` 伴生文件）。

## 镜像

- 镜像 tag：`tastyigniter:4.6.4_xss`；镜像 digest：
  `sha256:d216d7edc25874e61be905922d6897d832e9b2abe99487e77e15cb31577b47d4`
  （`docker image inspect tastyigniter:4.6.4_xss --format '{{.Id}}'`）。
- 导入与校验（在存放 tar 的外部目录里执行）：

  ```bash
  sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s *.tar          # 与 MANIFEST.json 的 image.tar_bytes 比对
  docker load -i <校验通过的那个 tar 文件>
  docker images            # 导入后镜像名：tastyigniter:4.6.4_xss
  ```

- 内容：Debian 13 (trixie) + Apache 2.4.72 + PHP 8.3.38 (mod_php) + MariaDB 11.8.9（与 Web 同容器，
  DB 数据预置在镜像里）+ TastyIgniter：上游 `tastyigniter/TastyIgniter` v4.6.5 skeleton，composer 锁定
  `tastyigniter/core` **v4.6.4**、`tastyigniter/ti-ext-coupons` **v4.3.3**、`ti-ext-cart` v4.9.3、
  `ti-ext-user` v4.4.2、`ti-theme-orange` v4.6.2（Laravel Framework v13.49.0，Livewire v3.8.15）；
  **应用代码未改一行**。entrypoint 后台起 `mariadbd`、前台跑 Apache；不需要任何特权。
  与 CVE-2026-159702 的 4.6.4 lab 镜像唯一配置差异：`.env` 的 `LOG_LEVEL` 由 `warning` 改为
  **`debug`**——实验室没有 SMTP（`MAIL_MAILER=log`），log mailer 以 debug 级别写邮件，只有 debug
  才会把客户注册的邮箱验证链接记到容器内 `/var/www/html/storage/logs/system.log`（PoC 用
  `docker exec` 读取；公告作者的实验室也是这样取验证链接）。不改变任何漏洞路径。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 1,291,460,994 bytes → after 1,067,094,327 bytes（-17.4%，-224,366,667 字节）；方法：
  `--no-install-recommends` + 同层 `apt-get purge/autoremove`（编译扩展用的 dev 包）+ 删
  `/usr/share/{doc,man,info,locale}` + 删 composer 缓存 + MariaDB InnoDB redo log 100M→8M
  （`/etc/mysql/mariadb.conf.d/99-tastyigniter-lab.cnf`）。`before` 数字来自同一 Dockerfile 的
  `--build-arg SLIM=0` 变体（未做上述优化；由上一版 4.6.4 lab 构建实测并记录）。
- 构建材料（Dockerfile、.env、setup.sh、seed.php、entrypoint.sh、skeleton 源码树）在归档目录
  `../tastyigniter_4.6.4_xss_build/docker/`（交付目录里不放构建物）。

## 默认凭据（镜像内置的 lab 数据）

| 用途 | 值 | 说明 |
|---|---|---|
| 超级管理员（受害者） | `admin@tastyigniter.lab` / `AdminPass2026!`（用户名 `admin`） | Owner 角色，`super_user=1` |
| 优惠券（攻击者使用） | 码 `MTo6TuTg`（coupon_id=3，Full Mondays，50%，每客户限 1 次） | 另 3 张券预置在库里 |
| 支付 | Cash On Delivery（`cod`，启用） | 结算页选择 COD |
| 数据库 | 库 `tastyigniter`，用户 `ti` / `TiLabPass2026!`；`root` 走 unix_socket 无口令 | MariaDB 11.8.9，`utf8mb4`，无表前缀 |

PoC 会自行在前台注册一个新客户 `xss-<tag>@lab.example.com`（`<tag>` 由本次 nonce 派生）、
用 `MTo6TuTg` 下一张 COD 自取单、改姓名，并让超级管理员打开优惠券编辑页，最后由 XSS 创建
新超管 `zz-<tag>@lab.example.com` / `AttackerPass2026!`。

- 预置状态（均等价于安装器/管理员操作）：`ti_setup=installed`、1 个地点 `Default`、主题
  `igniter-orange` 生效、demo 菜单数据。`.env` 额外加了一行 `IGNITER_URL_POLICY=detect`：上游默认
  `urlPolicy=force` 会按 `APP_URL` 生成全部链接，容器端口映射到宿主任意端口时重定向会指向
  `http://localhost/...`；`detect` 跟随请求 `Host` 头（等价于生产里把 `APP_URL` 配成真实地址）。

## 启动（一键）

```bash
# 只绑 127.0.0.1，端口 18193 可自选；容器名 ti-159700 供 PoC 从 docker ps 自动识别
docker run -d --name ti-159700 -p 127.0.0.1:18193:80 tastyigniter:4.6.4_xss
docker port ti-159700                              # 注意：若用 -P，每次都会重新分配宿主机端口
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18193/admin/login   # 200 = 登录页
```

- 浏览器打开 `http://127.0.0.1:18193/`（前台店铺）或 `http://127.0.0.1:18193/admin`（后台）。
- **每次跑 PoC 都会新建客户、订单，并用 XSS 建一个新超管账号**。要重跑请 `docker rm -f ti-159700`
  再 `docker run` 起一个干净容器（镜像里是干净初始态，不落盘到宿主）。
- 实验室没有 SMTP：注册邮件写在容器内 `/var/www/html/storage/logs/system.log`（`LOG_LEVEL=debug`）。

## 一键验证

```bash
# 在交付目录（含 MANIFEST.json）里执行；需要 kit 的 repro-verify.sh（抓包 + nonce + 回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159700.py \
    --target http://127.0.0.1:18193 --cve CVE-2026-159700 \
    --capture-port 18193 --project . --update-manifest --timeout 240 --force
# 末行应为 REPRO_VERIFY: PASS
```

只跑 PoC（不抓包）：`/home/wsl/.cache/argocd-xss-venv/bin/python poc/cve-2026-159700.py --target http://127.0.0.1:18193`
（末行 `REPRO_VERDICT: PASS ...`，14 项断言：注册 → 邮件验证 → 加购+优惠券 → COD 下单 →
XSS 前新账号登录被拒 → 普通姓名对照无 create → 改姓名 → 超管重开券页 XSS create →
新超管登录 → 打开 `/admin/users/edit/1`；未登录 `/admin/users/create` 重定向为对照 C）。

宿主前置：装 playwright + Chromium 的 Python（默认 `/home/wsl/.cache/argocd-xss-venv/bin/python`，
可用 `VUL_XSS_PYTHON` 覆盖；脚本会自动 re-exec）、Chromium 动态库目录
`/home/wsl/.cache/chromium-libs/root/usr/lib/x86_64-linux-gnu`（`VUL_CHROMIUM_LIBS` 覆盖）、
可用的 `docker` CLI（读容器内邮件日志，容器名自动按目标端口从 `docker ps` 匹配，或 `--container` 指定）。

## 已知现象（不是镜像坏了）

- 第一次启动要等 MariaDB 起来（entrypoint 轮询，通常 2–5 秒）。
- 镜像约 1.07GB：同一容器里装了 MariaDB + Apache/PHP 8.3 + 完整 Laravel/TastyIgniter vendor + 预置 DB。
- 容器里的 MariaDB 数据目录 `/var/lib/mysql` 是**镜像内**的：`docker rm` 重建容器会回到干净初始状态。
  不要给 `/var/lib/mysql` 挂空卷，否则会没有表。
- Apache 日志里的 `AH00558 ... Could not reliably determine the server's fully qualified domain name`
  是默认 vhost 的无害告警。
- 结算页要选订单类型：默认配送（Delivery）要求配送地址，PoC 把订单类型切到 collection（自取）。
  「24 小时及时下单」模式下该切换是正常操作。
- **后台登录有节流（`throttle:6,1`，6 次/分钟）**：短时间内重复跑 PoC 会先拿到 HTTP 429
  `{"message":"Too Many Attempts."}`，等 ~1 分钟或重建容器即可。
- 非超级管理员访问需权限的后台页面时 TastyIgniter 用 **HTTP 500** 渲染权限提示页
  （正文 `Warning: You do not have the right permission to view this page...`），不是 403。
- 站点是英文界面，`display_errors=Off`（生产态），错误不回显。
- PoC 用无头 Chromium 打开页面时，外部 CDN（Google Fonts / cdnjs / unpkg）请求会被浏览器路由
  拦截丢弃（实验室无外网），只影响图标/字体外观，不影响功能。

## 已知边界 / 这个环境不展示什么

- 只验证了优惠券编辑页 `history` datatable 这一条公告入口；core 里其它使用 Table 组件的表格
  （订单状态历史、预订状态历史等）是否有同型问题本次**没测**；公告提到的客户列表/兑换列表
  显示为纯文本，本次也未单独复测。
- 非超级管理员员工（只读角色先改自身账号再建超管）的公告变体本次**没测**。
- 修复版 core 4.6.5（提交 `267f27c`：`escape: true` + 对无 partial 列转义）未构建对照镜像验证。
- 本轮按任务要求**未做 NVD/CVE.org 扩展复现**（固定队列单条）。
- 真站会发真实邮件；本实验室从邮件日志读激活链接（见「镜像」一节）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159700 | PASS | 1304 | evidence/CVE-2026-159700.pcap | poc/cve-2026-159700.py | REPORT-CVE-2026-159700.md | TastyIgniter 4.6.4 stored XSS (CVE-2026-159700): customer xss-fae65e9134@lab.example.com name="<script>eval($('[id$=-table]').bootstrapTable("/"'getData')[0].order.comment)</script>" stored via storefront, admin opened coupon 3 edit page and historical table rendered raw <script> (table AJAX raw payload=True); script POSTed /admin/users/create with admin session (HTTP 200, X-Repro-Nonce=RV-ccd3614ffe3c04fae65e9134), new super user zz-fae65e9134@lab.example.com logged in and opened /admin/users/edit/1; controls: plain name produced no request, pre-XSS login refused; 14/14 checks |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
