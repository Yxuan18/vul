# TastyIgniter ti-ext-api 4.6.5（core 4.6.4）漏洞复现交付（CVE-2026-159701）

本目录是针对 **TastyIgniter core v4.6.4 + ti-ext-api v4.6.5 + ti-ext-local v4.4.4 + ti-ext-user v4.4.2**
一条公告的可复现环境 + 证据。
结论：**CVE-2026-159701 复现成功（PASS）** —— 只有 `Admin.Dashboard` + `Admin.Reviews` 权限、且只被指派
location 1 的非超管员工，用 `POST /api/token`（`is_admin=true`, `abilities=["reviews:*"]`）拿到的 token
直接 `PATCH /api/customers/1`、`PATCH /api/locations/2` 都是 **403**（token 能力层/权限层都拒），
但把同一批字段塞进 `PATCH /api/reviews/1` 的**嵌套对象**里就能写穿：
`ti-ext-api 4.6.5` 的 `AbstractRepository::setModelAttributes()`（L238-L266）对 `belongsTo`/`hasOne`/`morphOne`
且值为数组的属性递归写关联模型并保存，不检查调用者对关联模型的权限；而 `ti-ext-local 4.4.4` 的 `Review`
`$guarded = []` 让 `customer` / `location` 被接受。
- 触发 1：`{"...","customer_id":1,"customer":{"password":"CustNewPass2026!"}}` → 200；受害客户旧口令登录由
  201 变 **422**，新口令登录 **201** 并 `/api/token/user` 返回 `custd@lab.example.com`（账号接管）。
- 触发 2：`{"...","location_id":2,"location":{"location_telephone":"5550009999"}}` → 200；公开
  `GET /api/locations` 显示未指派分店 2 的电话由 `5550000271` 被改成 `5550009999`。
- 对照：普通评论更新（不带嵌套对象）之后旧口令仍可登录、分店 2 电话不变；触发后再直接改分店仍 403。
详见 `REPORT-CVE-2026-159701.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159701.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159701.py` | 种子 PoC（17 项断言：员工画像 + 3 组对照 + 2 个触发 + 效果/复核；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159701.pcap` | 241 帧真实抓包（含本次 nonce 与全部请求/响应） |
| `poc/cve-2026-159699.py` + `REPORT-CVE-2026-159699.md` + `evidence/CVE-2026-159699.pcap` | 候选（CVE-2026-159699，core 4.6.4 列表批量删除忽略地点限制）：10 项断言、176 帧抓包 |
| `poc/cve-2026-159700.py` + `REPORT-CVE-2026-159700.md` + `evidence/CVE-2026-159700.pcap` | 候选（CVE-2026-159700，admin Table 存储型 XSS，无头 Chromium）：14 项断言、1328 帧抓包 |
| `poc/cve-2026-159702.py` + `REPORT-CVE-2026-159702.md` + `evidence/CVE-2026-159702.pcap` | 候选（CVE-2026-159702，ti-ext-user 表单 mass assignment 提权）：8 项断言、159 帧抓包 |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-159701-nvd-candidates.md` | 候选扩展（NVD / CVE.org 关键词检索）记录与复现结果 |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机为 `/home/wsl/chat/docker_tar/`，文件名
`tastyigniter_4.6.4_api.tar`）；校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes`
为准（不要依赖 `.tar.sha256` 伴生文件）。

## 镜像

- 镜像 tag：`tastyigniter:4.6.4_api`；镜像 digest：
  `sha256:0b476ae2512c1d879d1163c485d0241056ad5e69215919b986c64fcbacee2472`
  （`docker image inspect tastyigniter:4.6.4_api --format '{{.Id}}'`）。
- 导入与校验（在存放 tar 的外部目录里执行）：

  ```bash
  sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s *.tar          # 与 MANIFEST.json 的 image.tar_bytes 比对
  docker load -i <校验通过的那个 tar 文件>
  docker images            # 导入后镜像名：tastyigniter:4.6.4_api
  ```

- 内容：Debian 13 (trixie) + Apache 2.4.72 + PHP 8.3.38 (mod_php) + MariaDB 11.8.9（与 Web 同容器，
  DB 数据预置在镜像里）+ TastyIgniter：上游 `tastyigniter/TastyIgniter` v4.6.5 skeleton，composer 锁定
  `tastyigniter/core` **v4.6.4**、`tastyigniter/ti-ext-api` **v4.6.5**（受影响版本）、
  `tastyigniter/ti-ext-local` **v4.4.4**、`tastyigniter/ti-ext-user` **v4.4.2**（Laravel Framework v13.x）；
  **应用代码未改一行**。entrypoint 后台起 `mariadbd`、前台跑 Apache；不需要任何特权。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 1,290,578,861 bytes → after 1,067,101,070 bytes（-17.3%，-223,477,791 字节）；方法：
  `--no-install-recommends` + 同层 `apt-get purge/autoremove`（编译扩展用的 dev 包）+ 删
  `/usr/share/{doc,man,info,locale}` + 删 composer 缓存 + MariaDB InnoDB redo log 100M→8M
  （`/etc/mysql/mariadb.conf.d/99-tastyigniter-lab.cnf`）。`before` 数字来自同一 Dockerfile 的
  `--build-arg SLIM=0` 变体（未做上述优化，实测 `docker image inspect --format '{{.Size}}'`）。
- 构建材料（Dockerfile、.env、setup.sh、seed.php、entrypoint.sh、skeleton 源码树）在归档目录
  `../tastyigniter_4.6.4_api_build/docker/`（交付目录里不放构建物）。构建期上游 composer 仓库
  `composer.tastyigniter.com` 连接超时，`composer.json` 去掉了该自定义仓库、由 packagist 解析同名包
  （dist 走 GitHub zipball），版本与锁定一致（Dockerfile 有版本断言）。

## 默认凭据（镜像内置的 lab 数据）

| 用途 | 值 | 说明 |
|---|---|---|
| 超级管理员 | `admin@tastyigniter.lab` / `AdminPass2026!`（用户名 `admin`） | Owner 角色，`super_user=1` |
| 普通员工 | `staff@tastyigniter.lab` / `StaffPass2026!`（用户名 `staff`） | Waiter 角色，`super_user=0`（与本 CVE 无关） |
| **评审员（PoC 攻击者）** | `reviews@tastyigniter.lab` / `ReviewsPass2026!`（用户名 `reviewer`） | 角色 "Reviews Manager"，权限仅 `Admin.Dashboard` + `Admin.Reviews`，只被指派 location 1 |
| 受害客户 | `custd@lab.example.com` / `CustOldPass2026!` | `customer_id=1`，已验证邮箱 + 已激活，拥有 review 1 |
| 数据库 | 库 `tastyigniter`，用户 `ti` / `TiLabPass2026!`；`root` 走 unix_socket 无口令 | MariaDB 11.8.9，`utf8mb4`，无表前缀 |

- 预置状态：`ti_setup=installed`、2 个 enabled 地点（`1 Default` 电话 `8765456789`；`2 Second Branch`
  电话 `5550000271`，**未指派**给评审员）、1 条 `reservations`（id=1）、1 条评论（`review_id=1`，
  `reviewable_type='reservations'`、`reviewable_id=1`、`customer_id=1`、`location_id=1`）。
- `.env` 加了一行 `IGNITER_URL_POLICY=detect`（与兄弟项目一致）：上游默认 `urlPolicy=force` 会按 `APP_URL`
  生成全部链接，容器端口映射到宿主任意端口时重定向指向 `http://localhost/...`；`detect` 跟随请求 `Host` 头。

## 启动（一键）

```bash
# 只绑 127.0.0.1，端口 18701 可自选
docker run -d --name ti-api-159701 -e LOG_LEVEL=debug -p 127.0.0.1:18701:80 tastyigniter:4.6.4_api
docker port ti-api-159701
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18701/admin/login   # 200 = 登录页
curl -s --noproxy '*' http://127.0.0.1:18701/api/locations | head -c 200                   # 公开 API 200
```

- **每次 PoC 跑完都会改掉受害客户口令（`CustNewPass2026!`）与分店 2 电话（`5550009999`）**。
  要重跑 PoC 或重新演示，先 `docker rm -f ti-api-159701` 再 `docker run` 起一个干净容器（镜像里是干净初始态，不落盘到宿主）。

## 一键验证

```bash
# 在交付目录（含 MANIFEST.json）里执行；需要 kit 的 repro-verify.sh（抓包 + nonce + 回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159701.py \
    --target http://127.0.0.1:18701 --cve CVE-2026-159701 \
    --capture-port 18701 --update-manifest --force
# 末行应为 REPRO_VERIFY: PASS
```

只跑 PoC（不抓包）：
`python3 poc/cve-2026-159701.py --target http://127.0.0.1:18701`，末行
`REPRO_VERDICT: PASS ...`（17 项断言：员工画像、3 组对照、2 个触发、4 项效果、1 项控件复核）。

候选扩展（`discovered_from: CVE-2026-159701`，每条都要在**干净容器**上串行跑；PoC 会改状态）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159699.py --target http://127.0.0.1:18701 \
    --cve CVE-2026-159699 --capture-port 18701 --update-manifest --force          # REPRO_VERIFY: PASS
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159702.py --target http://127.0.0.1:18701 \
    --cve CVE-2026-159702 --capture-port 18701 --update-manifest --force          # REPRO_VERIFY: PASS
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159700.py --target http://127.0.0.1:18701 \
    --cve CVE-2026-159700 --capture-port 18701 --update-manifest --timeout 240 --force   # REPRO_VERIFY: PASS
```

CVE-2026-159700 的 PoC 用无头 Chromium 走完整前台/后台流程（宿主需要 playwright+Chromium，见报告 §2），
且容器**必须以 `-e LOG_LEVEL=debug` 启动**（实验室没有 SMTP，激活邮件写到容器内 `storage/logs/system.log`）。
CVE-2026-159699 的 PoC 会删掉分店 2 的评论 2；CVE-2026-159702 的 PoC 会把 `staff` 写成 `super_user=1`；
都需要在干净容器上重跑。

## 已知现象（不是镜像坏了）

- 第一次启动要等 MariaDB 起来（entrypoint 轮询，通常 5–10 秒）。
- 镜像约 1.07GB：同一容器里装了 MariaDB + Apache/PHP 8.3 + 完整 Laravel/TastyIgniter vendor + 预置 DB。
- 容器里的 MariaDB 数据目录 `/var/lib/mysql` 是**镜像内**的：`docker rm` 重建容器会回到干净初始状态。
  不要给 `/var/lib/mysql` 挂空卷，否则会没有表。
- Apache 日志里的 `AH00558 ... Could not reliably determine the server's fully qualified domain name` 是默认 vhost 的无害告警。
- 非超管员工的 token 只带其权限允许的能力（`reviews:index/show/store/update/destroy`）；对 `/api/customers/*`、
  `/api/locations/*` 的写请求会先在能力层被 403（正文 `The API token doesn't have the right abilities ...`），
  这属于正常权限控制，不是环境故障。
- `customer_id` 必须在 JSON 里排在 `customer` 之前（`location_id` 在 `location` 之前）：`setModelAttributes()`
  按顺序遍历，先设外键再取 `belongsTo` 关系。
- `display_errors=Off`（生产态），错误不回显；站点是英文界面。
- API 有 60 次/分钟限流；后台登录 6 次/分钟。

## 已知边界 / 这个环境不展示什么

- 只验证了 `PATCH /api/reviews/{id}` 的 `customer` 与 `location` 两个嵌套关系；同一 `setModelAttributes` 代码路径的
  其它资源（orders/address、menus/special 等）与 `POST /api/reviews` 未测。
- 没有构建/验证修复版（ti-ext-api 4.6.6）对照镜像（见报告 §7）。
- 没有测通过嵌套写改邮箱、注销令牌等其它副作用，也没有测后台页面路径（本次是纯 API 复现）。
- 候选扩展（NVD + CVE.org，本轮开启）的检索记录与 3 条候选（CVE-2026-159699 / 159700 / 159702）的复现结果见
  `docs/CVE-2026-159701-nvd-candidates.md`；本机 NVD 与 cveawg 不可达，检索走 CVE.org 搜索并降级为关键词匹配
  （`degraded=1`, `seed-cpe-unavailable`）。
- 只有 2 个地点、1 个客户、1 条评论；DB 与 Web 同容器（真实部署通常分机）。

## 安全声明

- 默认口令弱（`reviews@tastyigniter.lab / ReviewsPass2026!`、`custd@lab.example.com / CustOldPass2026!` 等），
  **只用于隔离实验环境**；严禁暴露公网或不可信网络（`docker run -P` 会发布到宿主所有接口，请像上面那样只绑
  `127.0.0.1:<port>`）。
- 容器内是完整 TastyIgniter 后台（含超级管理员）+ 故意含漏洞的旧版本，属于**靶场镜像**。

## 证据与门禁

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159701 | PASS | 241 | evidence/CVE-2026-159701.pcap | poc/cve-2026-159701.py | REPORT-CVE-2026-159701.md | 仅 Admin.Reviews 权限的员工(reviews@tastyigniter.lab) 直接用 token PATCH /api/customers/1 与 /api/locations/2 均 403，但经 PATCH /api/reviews/1 嵌套 customer.password 后受害客户旧口令由 201 变 422、新口令登录 201 并 /api/token/user 返回 custd@lab.example.com(customer_id=1)；嵌套 location 把未指派分店 2 电话由 5550000271 改为 5550009999；普通更新对照无副作用；17/17 项断言通过 |
| CVE-2026-159702 | PASS | 159 | evidence/CVE-2026-159702.pcap | poc/cve-2026-159702.py | REPORT-CVE-2026-159702.md | 低权限员工(staff@tastyigniter.lab, Waiter) 在 /admin/users/account onSave 顶层追加 super_user=1 后，/admin/users 由被拒变为 HTTP 200 并列出 admin@tastyigniter.lab，/admin/users/create 出现 User[super_user] 字段；对照（不带 super_user 的正常保存）仍被拒；8/8 项断言通过 |
| CVE-2026-159699 | PASS | 176 | evidence/CVE-2026-159699.pcap | poc/cve-2026-159699.py | REPORT-CVE-2026-159699.md | 只被指派分店 1、只有 Admin.Reviews 的员工(reviews@tastyigniter.lab) 在评论列表看不到分店 2 的 Cust Two、打开 edit/2 报 could not be found，但向 /admin/igniter/local/reviews POST X-IGNITER-REQUEST-HANDLER: onDelete + checked[]=2 返回 200（[1]record deleted successfully.）；之后超管 edit/2 变 could not be found、列表里 Cust Two 消失而 review 1 仍在；10/10 项断言通过 |
| CVE-2026-159700 | PASS | 1328 | evidence/CVE-2026-159700.pcap | poc/cve-2026-159700.py | REPORT-CVE-2026-159700.md | TastyIgniter 4.6.4 stored XSS (CVE-2026-159700): customer xss-86459f0604@lab.example.com name="<script>eval($('[id$=-table]').bootstrapTable("/"'getData')[0].order.comment)</script>" stored via storefront, admin opened coupon 3 edit page and historical table rendered raw <script> (table AJAX raw payload=True); script POSTed /admin/users/create with admin session (HTTP 200, X-Repro-Nonce=RV-46b940c11e898986459f0604), new super user zz-86459f0604@lab.example.com logged in and opened /admin/users/edit/1; controls: plain name produced no request, pre-XSS login refused; 14/14 checks |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
