# TastyIgniter core 4.6.4 (ti-ext-user 4.4.2) 漏洞复现交付（CVE-2026-159702）

本目录是针对 **TastyIgniter core v4.6.4 + ti-ext-user v4.4.2** 一条公告的可复现环境 + 证据。
结论：**CVE-2026-159702 复现成功（PASS）** —— 任意已登录的**非超级管理员**员工（本镜像 `staff`，角色
Waiter、`super_user=0`）向 `/admin/users/account` 的 `onSave` 提交自己的账号表单时，在**请求顶层**额外带上
`super_user=1`，即可把当前账号写成超级管理员：`ValidatesForm::validateFormRequest()` 返回整个 HTTP 请求的
`validated()`（`UserRequest` 的 rules 里有 `'super_user' => ['boolean']`），而表单本身对非超管已用
`formExtendFields()` 移除了 `super_user` 字段；`PopulatesModelAttributes::setModelAttributes()` 用
`$model->{$attribute} = $value` 直接赋值（绕过 `$guarded`）。提权后同一会话即可打开 `/admin/users`、
`/admin/users/create`（出现 `User[super_user]` 开关）与 `/admin/users/edit/1`（超级管理员账号）。
详见 `REPORT-CVE-2026-159702.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159702.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159702.py` | 独立 PoC（8 项断言：2 组对照 + 触发 + 3 项效果；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159702.pcap` | 146 帧真实抓包（含本次 nonce 与触发请求） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

镜像 tar 不在本交付目录内，由交付人放在外部目录（本机为 `/home/wsl/chat/docker_tar/`，文件名
`tastyigniter_4.6.4.tar`）；校验和以 `MANIFEST.json` 的 `image.tar_sha256` 与 `image.tar_bytes` 为准
（不要依赖 `.tar.sha256` 伴生文件）。

## 镜像

- 镜像 tag：`tastyigniter:4.6.4`；镜像 digest：
  `sha256:2bcd4a97a2383f9650d7afb8f9b875905197ed57e51dd2ec615316fd6b409259`
  （`docker image inspect tastyigniter:4.6.4 --format '{{.Id}}'`）。
- 导入与校验（在存放 tar 的外部目录里执行）：

  ```bash
  sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
  stat -c%s *.tar          # 与 MANIFEST.json 的 image.tar_bytes 比对
  docker load -i <校验通过的那个 tar 文件>
  docker images            # 导入后镜像名：tastyigniter:4.6.4
  ```

- 内容：Debian 13 (trixie) + Apache 2.4.72 + PHP 8.3.38 (mod_php) + MariaDB 11.8.9（与 Web 同容器，
  DB 数据预置在镜像里）+ TastyIgniter：上游 `tastyigniter/TastyIgniter` v4.6.5 skeleton，composer 锁定
  `tastyigniter/core` **v4.6.4**、`tastyigniter/ti-ext-user` **v4.4.2**（Laravel Framework v13.49.0）；
  **应用代码未改一行**。entrypoint 后台起 `mariadbd`、前台跑 Apache；不需要任何特权。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 1,291,460,994 bytes → after 1,067,076,520 bytes（-17.4%，-224,384,474 字节）；方法：
  `--no-install-recommends` + 同层 `apt-get purge/autoremove`（编译扩展用的 dev 包）+ 删
  `/usr/share/{doc,man,info,locale}` + 删 composer 缓存 + MariaDB InnoDB redo log 100M→8M
  （`/etc/mysql/mariadb.conf.d/99-tastyigniter-lab.cnf`）。`before` 数字来自同一 Dockerfile 的
  `--build-arg SLIM=0` 变体（未做上述优化）。
- 构建材料（Dockerfile、.env、setup.sh、seed.php、entrypoint.sh、skeleton 源码树）在归档目录
  `../tastyigniter_4.6.4_build/docker/`（交付目录里不放构建物）。

## 默认凭据（镜像内置的 lab 数据）

| 用途 | 值 | 说明 |
|---|---|---|
| 超级管理员 | `admin@tastyigniter.lab` / `AdminPass2026!`（用户名 `admin`） | Owner 角色，`super_user=1` |
| 低权限员工（PoC 攻击者） | `staff@tastyigniter.lab` / `StaffPass2026!`（用户名 `staff`） | Waiter 角色，`super_user=0`，无 `Admin.Staffs` 权限；`/admin/users/account` 对任意员工开放 |
| 数据库 | 库 `tastyigniter`，用户 `ti` / `TiLabPass2026!`；`root` 走 unix_socket 无口令 | MariaDB 11.8.9，`utf8mb4`，无表前缀 |

- 预置状态（均等价于安装器/管理员操作）：`ti_setup=installed`、站点默认语言 en、1 个地点 `Default`、
  默认主题 `igniter-orange` 已发布并设为默认、demo 菜单数据（`igniter:up` 的默认种子）。
- `.env` 额外加了一行 `IGNITER_URL_POLICY=detect`：上游默认 `urlPolicy=force` 会按 `APP_URL` 生成全部链接，
  容器端口映射到宿主任意端口（如 18070→80）时重定向会指向 `http://localhost/...`；`detect` 跟随请求
  `Host` 头（等价于生产里把 `APP_URL` 配成真实地址）。与本 CVE 无关。

## 启动（一键）

```bash
# 只绑 127.0.0.1，端口 18070 可自选
docker run -d --name ti-lab -p 127.0.0.1:18070:80 tastyigniter:4.6.4
docker port ti-lab                          # 注意：若用 -P，每次都会重新分配宿主机端口
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18070/admin/login   # 200 = 登录页
```

- 浏览器打开 `http://127.0.0.1:18070/admin`，应跳到 `/admin/login`；用 `admin@tastyigniter.lab` /
  `AdminPass2026!` 登录后进入 Dashboard（左侧 System → Staffs 可见员工列表）。
- **每次 PoC 跑完都会把 `staff` 账号写成 `super_user=1`**。要重跑 PoC 或重新演示，先 `docker rm -f ti-lab`
  再 `docker run` 起一个干净容器（镜像里是干净初始态，不落盘到宿主）。

## 一键验证

```bash
# 在交付目录（含 MANIFEST.json）里执行；需要 kit 的 repro-verify.sh（抓包 + nonce + 回写 MANIFEST）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159702.py \
    --target http://127.0.0.1:18070 --cve CVE-2026-159702 \
    --capture-port 18070 --update-manifest --force
# 末行应为 REPRO_VERIFY: PASS
```

只跑 PoC（不抓包）：`python3 poc/cve-2026-159702.py --target http://127.0.0.1:18070`，
末行 `REPRO_VERDICT: PASS ...`（8 项断言：提权前权限被拒对照、正常保存对照、表单无 `super_user` 字段、
顶层 `super_user=1` 触发、提权后 `/admin/users` 200 并列出超管、`/admin/users/create` 出现
`User[super_user]`、可打开 `/admin/users/edit/1`）。

## 已知现象（不是镜像坏了）

- 第一次启动要等 MariaDB 起来（entrypoint 轮询，通常 2–5 秒）。
- 镜像约 1.07GB：同一容器里装了 MariaDB + Apache/PHP 8.3 + 完整 Laravel/TastyIgniter vendor + 预置 DB。
- 容器里的 MariaDB 数据目录 `/var/lib/mysql` 是**镜像内**的：`docker rm` 重建容器会回到干净初始状态。
  不要给 `/var/lib/mysql` 挂空卷，否则会没有表。
- Apache 日志里的 `AH00558 ... Could not reliably determine the server's fully qualified domain name`
  是默认 vhost 的无害告警。
- 后台登录有节流（`throttle:6,1`，6 次/分钟）：短时间内重复跑 PoC 会先拿到 HTTP 429
  `{"message":"Too Many Attempts."}`，等 ~1 分钟或重建容器即可。
- 非超级管理员访问 `/admin/users` 时 TastyIgniter 用 **HTTP 500** 渲染权限提示页
  （页面正文 `Warning: You do not have the right permission to view this page...`），不是 403；
  PoC 的判定落在页面正文而非状态码。
- `display_errors=Off`（生产态），错误不回显；站点是英文界面。

## 已知边界 / 这个环境不展示什么

- 只验证了 `/admin/users/account` 这一条表单路径（公告所述入口）；core 里其它使用 `FormRequest` 的后台
  表单是否有同型 mass assignment 本次**没测**。
- 修复版对照镜像（core 4.6.5 + ti-ext-user 4.4.3，`tastyigniter:4.6.5-fixed`，tar 在
  `/home/wsl/chat/docker_tar/extra/tastyigniter_4.6.5_fixed.tar`，不登记在 MANIFEST）已实测：同一 PoC 在修复版
  上保存成功但 `super_user` 未被写入（`/admin/users` 仍被拒，DB 仍 `staff super_user=0`），见报告 §6.1。
  修复来自上游提交 `6de1b9af664109b6e27baf68270b18ec07df6724`（新增 `onlyFormData()`）。
- 没有测试把 `super_user` 放进 `User[...]` 命名空间（公告描述的是请求顶层，PoC 走顶层）。
- 没有逐一验证提权后的其它超级管理员能力（创建新超管、改设置等），只验证了员工列表、超管专属创建页、
  超管编辑页。
- **扩展复现**（NVD + CVE.org）按用户要求**未执行**（固定队列单条任务，只做目标 CVE）。
- 只有 2 个后台账号、1 个地点；DB 与 Web 同容器（真实部署通常分机）。

## 安全声明

- 默认口令弱（`admin@tastyigniter.lab / AdminPass2026!`、`staff@tastyigniter.lab / StaffPass2026!`、
  DB `ti / TiLabPass2026!`），**只用于隔离实验环境**；严禁暴露公网或不可信网络
  （`docker run -P` 会发布到宿主所有接口，请像上面那样只绑 `127.0.0.1:<port>`）。
- 容器内是完整 TastyIgniter 后台（含超级管理员）+ 故意含漏洞的旧版本，属于**靶场镜像**。

## 证据与门禁

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159702 | PASS | 146 | evidence/CVE-2026-159702.pcap | poc/cve-2026-159702.py | REPORT-CVE-2026-159702.md | 低权限员工(staff@tastyigniter.lab, Waiter) 在 /admin/users/account onSave 顶层追加 super_user=1 后，/admin/users 由被拒变为 HTTP 200 并列出 admin@tastyigniter.lab，/admin/users/create 出现 User[super_user] 字段；对照（不带 super_user 的正常保存）仍被拒；8/8 项断言通过 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
