# SourceCodester School Management System 1.0 —— 漏洞复现交付

本目录是 **SourceCodester School Management System 1.0**（内嵌 Reportico 4.6 管理口令硬编码，
CVE-2026-162959）的最小可复现环境交付。拿到外部 tar 的人按下面步骤即可起环境、重跑 PoC 并复核结论。

## 1. 交付物

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 digest、tar 校验和、CVE 条目的 verdict/nonce/pcap 哈希 |
| `REPORT-CVE-2026-162959.md` | 复现报告（结论、环境、步骤、证据、边界） |
| `poc/cve-2026-162959.py` | 单文件标准库 PoC（末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-162959.pcap` | 本次验证的真实抓包（SHA256SUMS / MAP.tsv 同目录） |

镜像 tar 不在本目录内，放在外部 tar 目录中（文件名里不带内部镜像前缀，按 `MANIFEST.json` 的
`tar_sha256` / `tar_bytes` 核对）。导入与校验：

```bash
# 1) 在外部 tar 目录里自发现并校验（sha256 以 MANIFEST.json 的 tar_sha256 为准）
sha256sum *.tar | grep -i "$(python3 -c "import json;print(json.load(open('<本目录>/MANIFEST.json'))['image']['tar_sha256'])")"

# 2) 导入镜像并列出镜像名/tag
docker load -i *.tar
docker images | grep -i school-management
```

- 镜像 tag：`school-management:1.0`
- 镜像 digest：`sha256:3d566dde5806f16ed879cca69e48aafd554916840078fb4959fa296a3126e9c3`
- 镜像角色：`repro`（最小复现镜像，不是固件/整机仿真）
- 外部 tar：`school_management_system_1.0.tar`，sha256
  `83c4636bc2273b45904fd1acc2f3e2a79ff78c02b3943d83e905f37a4523707b`，420343808 字节

## 2. 启动与访问

```bash
docker run -d -P --name sms-repro school-management:1.0
docker port sms-repro 80/tcp      # 例：0.0.0.0:32827 —— -P 每次重建都会换端口，务必现查
curl --noproxy '*' -sS "http://127.0.0.1:<端口>/"     # -> <title>school management system</title>
curl --noproxy '*' -sS "http://127.0.0.1:<端口>/reportico-4.6/run.php?project=admin&execute_mode=MENU"
#  -> Reportico Administration Page + 口令输入框
```

容器内是单容器 LAMP：Apache 2.4 + PHP 7.4.33（mysqli/xml/mbstring）+ MariaDB 10.5。
站点根 `/var/www/html/` 直接是 SourceCodester 分发包内 `school_management_system/` 的内容，所以
`/reportico-4.6/run.php` 就是 CVE 描述的路径。入口脚本会初始化数据目录、把 `root@localhost` 设成
空口令（对应上游 `connect.php` 的硬编码 `root`/空口令）、建库 `sms2` 并在表为空时导入
`database/sms2.sql`，并把 `reportico-4.6/templates_c` 与 `reportico-4.6/projects` 交给 `www-data` 可写。
正常启动约需数秒（见下"已知现象"）。数据在容器内 `/var/lib/mysql`；未声明持久卷，**删容器即丢数据**。

## 3. 默认凭据

- **Reportico 管理面板口令（本 CVE 的硬编码弱点）**：`john100john`
  （来自 `/reportico-4.6/projects/admin/config.php` 第 12 行 `SW_ADMIN_PASSWORD`；
  同一包内 `projects/school management system/config.php` 的 `SW_PROJECT_PASSWORD` 也是它）
- 应用管理员（上游 `database/sms2.sql` 预置）：`john` / `john`
- 数据库：`sms2`，`root` / 空口令（localhost socket，仅容器内）

这些都是上游示例数据/源码里的弱口令，仅用于本复现环境。

## 4. 一键验证

```bash
# 直接跑 PoC（不抓包）
python3 poc/cve-2026-162959.py --target http://127.0.0.1:<端口>
#   -> 对照（未登录/错误口令被拒）+ 硬编码口令 john100john 登录进管理菜单 + 会话持久 + 建工程表单可达
#   -> 末行 REPRO_VERDICT: PASS ...

# 或者：验证 + 抓包 + 回写 MANIFEST（本次证据就是这么产生的；<kit> 为内部工具包路径）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-162959.py --project "$PWD" \
    --target "http://127.0.0.1:<端口>" --cve CVE-2026-162959 \
    --capture-port <端口> --update-manifest
```

预期（对照 → 触发）：

- 未登录 GET `run.php?project=admin&execute_mode=MENU` → HTTP 200，只有口令表单，无管理菜单
- POST `admin_password=wrong-...&login=Enter Design Mode` → HTTP 200 `Incorrect Password. Try again.`
- POST `admin_password=john100john&login=Enter Design Mode` → HTTP 200，出现
  `Create A New Project` / `Configure Parameters for Project` / `Delete Project` / `Create Report in Project`

## 5. 瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- `before_bytes`: 581040530（`debian:bullseye-slim` + 完整 `mariadb-server` + 默认 apt 安装的基线镜像）
- `after_bytes`: 409417980（最终交付镜像，`docker image inspect --format '{{.Size}}'` 实测）
- `methods`: `slim-base-image,no-install-recommends,same-layer-apt-cleanup,mariadb-server-core-10.5,drop-docs-man-locale-info`
- `verified_digest`: `sha256:3d566dde5806f16ed879cca69e48aafd554916840078fb4959fa296a3126e9c3`

## 6. 已知现象（不是坏了）

- **启动那几秒**：入口脚本先起 MariaDB、等就绪、建库导入 SQL，然后才起 Apache；这段时间 HTTP 还没起来，
  稍等再访问。
- **页面报 templates_c 权限错**：若自行改动了 `reportico-4.6/templates_c` 的属主（入口脚本会 chown 给
  `www-data`），Reportico 会返回 `templates_c folder does not have read, write and execute permissions`。
  保持入口脚本的 chown 即可。
- **管理面板里"Create A New Project"提交后不落盘**：本分发包的
  `reportico-4.6/projects/admin/createproject.xml.php` 在 echo 模板后无条件 `trigger_error + return`
  （第 96–100 行），位于 `file_put_contents(..., config.php)` 之前，所以新建工程不会写出 `config.php`。
  这是上游捆绑代码的写法，不是镜像问题；也是本环境不能演示 advisory 中"经 Project Title 代码注入"
  下游链的原因。
- **PHP 版本是 7.4**：Reportico 4.6 与主程序 `login.php` 用了 `get_magic_quotes_gpc()` 等 PHP 7.x API，
  PHP 8 会致命错误；这与公开 advisory 验证环境（PHP 7.4.3）一致。
- **构建期 apt 用 archive.debian.org**：bullseye 已 EOL，运行时与使用者无关。

## 7. 安全声明

- Reportico 管理面板口令是公开源码里硬编码的 `john100john`，数据库账号为 `root` 空口令，应用管理员
  口令 `john`/`john`。**严禁把本容器暴露到公网或不可信网络**；`docker run -P` 会发布到宿主所有接口，
  本地复现请只在受控机器上用。
- 复现完成后请 `docker rm -f sms-repro` 并删除本地镜像。

## 8. 这个环境不展示什么（边界）

- 不展示 advisory 中"Create A New Project → 未转义 Project Title 写入 config.php → PHP 代码执行"的
  下游 RCE：该捆绑副本的 `createproject.xml.php` 无条件提前返回（见 §6），实测未写出新工程配置。
  本交付的 PASS 结论只覆盖 CVE-2026-162959 的核心弱点：硬编码管理口令可远程登录 Reportico 管理面板。
- 管理面板里各菜单项（Configure Parameters / Delete Project / Create Report）的保存动作未逐个验证；
  `tutorials`、`school management system` 子项目的报表执行路径未覆盖。
- 主程序学生/费用/成绩等业务页面未纳入本 CVE 的验证范围（仅确认首页可渲染、`sms2` 已导入）。
- 未在 Windows/XAMPP（上游推荐环境）上复现；镜像为 Linux + PHP 7.4.33 + MariaDB 10.5。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162959 | PASS | 90 | evidence/CVE-2026-162959.pcap | poc/cve-2026-162959.py | REPORT-CVE-2026-162959.md | config.php 第12行硬编码 SW_ADMIN_PASSWORD; 错误口令->Incorrect Password; 硬编码口令登录->Reportico admin 菜单(Create A New Project/Configure Parameters/Delete Project/Create Report in Project); 会话持久; 带会话 createproject 建工程表单可达 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
