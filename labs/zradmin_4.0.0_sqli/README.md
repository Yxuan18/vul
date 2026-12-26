# Zr.Admin.NET 4.0.0 漏洞复现环境（CVE-2026-159431 种子 + 3 条扩展候选，SQL Server 后端）

本目录是 Zr.Admin.NET 4.0.0 的 Docker 复现环境与证据交付包：一个可离线导入的镜像（SQL Server 2022 +
ASP.NET 应用，单容器）、4 条 CVE 的 PoC / PCAP / 报告，以及 `MANIFEST.json` 索引契约。所有结论以
`MANIFEST.json` 与 `repro-verify.sh` 的动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | Zr.Admin.NET 4.0.0（izhaorui/Zr.Admin.NET v4.0.0 源码原样构建，未改业务/鉴权代码） |
| 镜像标签 | `zradmin:4.0.0_sqli` |
| 镜像 digest | `sha256:a15e92c3362bef7b02f41c7270963573ee033fcde7b7f07241bc33bc65dea21b` |
| 镜像体积 | 1,853,623,299 字节（1.85GB） |
| 瘦身审计 | `profile=repro-rebuild`，before 3,432,896,864 → after 1,853,623,299 字节（多阶段构建：SDK 编译 → SQL Server 2022 官方底座；丢弃 SDK 工具链 / 源码树 / NuGet 缓存，只保留自包含发布产物 + 启动脚本） |
| 外部 tar | 不在交付目录内，位于交付时的外部 tar 目录（本次为 `/home/wsl/chat/docker_tar/zradmin_4.0.0_sqli.tar`） |
| tar sha256 / 字节数 | `31f0af8f2965b33c2e581190edda32dfcc4db6308d382bc0befa46d65176bb1a` / 1,863,272,448（与 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 一致） |

导入与校验（tar 用自发现，校验和以 `MANIFEST.json` 为准）：

```bash
# 在外部 tar 目录里按 MANIFEST 的 tar_sha256 核对（可选）
sha256sum *.tar

docker load -i zradmin_4.0.0_sqli.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':4.0.0_sqli$' | grep -i zradmin | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:a15e92c3362bef7b02f41c7270963573ee033fcde7b7f07241bc33bc65dea21b
```

## 2. 启动与端口

```bash
docker run -itdP --name zradmin-159431-env "$IMG"     # -P 每次都重新分配宿主端口
docker port zradmin-159431-env 8888/tcp               # 例：0.0.0.0:32999
curl --noproxy '*' "http://127.0.0.1:<宿主端口>/captchaImage"
```

- 单容器：容器内 **SQL Server 2022**（127.0.0.1:1433，`sa` + 实验室口令）+ ASP.NET 应用（8888）。
  镜像 `ENTRYPOINT /opt/zr/entrypoint.sh` 依次：以 `mssql` 用户启动 `sqlservr`（约 7-20s）→ 等 1433 可
  `sa` 登录 → `sqlcmd` 预建库 `ZrAdmin` → `ZR.Admin.WebApi --initdb`（CodeFirst 建 55 张表 + 导入
  `wwwroot/data.xlsx` 种子数据，约 30s，幂等）→ `exec ZR.Admin.WebApi --urls http://+:8888`。
  **首次就绪约 45-60 秒**（要等 8888 的 `/captchaImage` 返回 200 才算就绪）。
- 端口：容器 8888（HTTP）/ 1433（SQL Server）；`-P` 会随机映射全部 EXPOSE 端口，用 8888 那个。
- 无需 `--privileged` / `--cap-add` / `--device` / `--network host`；无外部 DB/Redis 依赖。
- 镜像 ENV 固定：`DbConfigs__0__DbType=1`（SqlServer，产品 `appsettings.json` 默认值）、
  `DbConfigs__0__Conn=Server=127.0.0.1,1433;Database=ZrAdmin;User ID=sa;Password=<实验室口令>;Encrypt=False;TrustServerCertificate=True;`、
  `MSSQL_PID=Express`、`MSSQL_SA_PASSWORD=<实验室口令>`、`MSSQL_MEMORY_LIMIT_MB=2048`、
  `JwtSettings__SecretKey=<实验室密钥>`、`urls=http://+:8888`。
- 用 `--initdb` 初始化后 DB 只存在容器层里；容器重建 = 全新库（干净状态）。

**一键验证**：`GET /captchaImage` 返回 HTTP 200 JSON，含 `code=200`、`data.captchaOff="1"`、
`data.uuid` 与 `data.img`（`data:image/svg+xml;base64,...` 图形验证码）。

## 3. 默认凭据与预置账号

应用种子（`wwwroot/data.xlsx`，由应用自带 `--initdb` 写入 SQL Server 库 `ZrAdmin`）：超管 `admin / 123456`
（首次登录后自动升级为 PBKDF2 存储）。**注意：跑过种子 PoC（CVE-2026-159431）之后 admin 的口令会被
注入改成 nonce 派生口令；跑过 CVE-2026-159432 之后 admin 口令会变成 `Zq9#Wm3v#Lab`；要初始态就重建容器。**

镜像本身只带种子数据；复现用的受限账号由 `work/provision.py`（构建期材料，交付时已归档出交付目录）
走产品自带接口由 admin 创建（口令均为 `Zx7#Qw2pLab`）：

| 账号 | 部门 | 角色（菜单权限） | 用途 |
|---|---|---|---|
| `jobop159431` | 2 研发部门 | `jobop159431`：`monitor:job:list/add/run`，dataScope=3 | CVE-2026-159431 攻击者；CVE-2026-141312 的 loginIP 提供者 |
| `target159431` | 2 研发部门 | `staff159431`：无菜单 | CVE-2026-159431 被注入改密的普通账号 |
| `op159432` | 2 研发部门 | `deptop159432`：`system:user:list/query/edit/resetPwd`，dataScope=3 | CVE-2026-159432 攻击者 |
| `peer159432` | 2 研发部门 | `deptop159432` | CVE-2026-159432 同部门对照 |
| `other159432` | 3 市场部门 | `deptop159432` | CVE-2026-159432 跨部门对照 |
| `staff141312` | 2 研发部门 | `staff141312`：**无任何菜单权限**，dataScope=3 | CVE-2026-141312 / CVE-2026-129464 账号 |
| `victim141312` | 2 研发部门 | `staff141312` | CVE-2026-141312 被泄露 PII 的用户 |

部门：1 公司总部、2 研发部门、3 市场部门、4 测试部门、5 财务部门。用户均带 `*@zradmin.lab` 邮箱与
`1380000000x` 手机号（供 CVE-2026-141312 观察 PII 泄露）。

## 4. 非直觉的坑（必看）

- **登录要图形验证码**：先 `GET /captchaImage` 拿 `uuid`+`img`，再 `POST /login {username,password,code,uuid}`。
  该版本的验证码是 SVG，每个字符是一个独立的 `<text>` 节点，把 `img` 的 base64 解出来即可读出答案。
- **写接口限流**：`iprate.json` 通用规则 `((post)|(put)):*` = 每 5 秒 1 次（超出返回 HTTP 429）。PoC 对
  POST/PUT 自动间隔 5.6 秒，所以一次完整验证约 15–80 秒；手工连续 POST 会被 429。
- **未登录时 HTTP 也常是 200**：鉴权/权限失败一般是 body 里的业务码 `{"code":401|403,...}`；
  只有 `ActionPermissionFilter` 的 403 才是真 HTTP 403。判定别只看 HTTP 状态码。
- **SQL Server `varchar` 存不了中文（默认 Latin 排序规则）**：实体的 `NickName` 等列是 `varchar`，
  中文昵称会在库里变成 `?????`。CVE-2026-159432 的 PoC 已改用 ASCII 昵称标记；真实生产若用中文排序规则
  则无此现象。
- **`sys_tasks.SqlText` 是 `varchar(255)`**：CVE-2026-159431 的注入 SQL 必须压在 255 字符内（PoC 两条 payload
  分别 123 / 106 字符）。
- **数据范围/用户/角色查询有缓存**：`SelectUserById` 缓存 5 分钟、`SelectUserRoleListByUserId` 10 分钟
  （SqlSugar 进程内缓存）。CVE-2026-159431 的 PoC 用**登录路径（直查库）**验证注入生效，避免缓存假阴性。
- **数据范围部门集合的缓存**：登录后先调一次 `GET /getInfo` 才会把数据范围部门写进缓存。
- `GET /system/user/{userId}` 查到被数据范围过滤掉的用户时会 500（`NullReferenceException`），属该版本
  既有缺陷，不影响本交付结论。

## 5. 已知现象（正常，不是镜像坏了）

- 首次启动要等 45-60 秒（SQL Server 拉起 + `--initdb` 建 55 张表 + 导入种子数据）；日志里 `zr-entrypoint`
  行能看到进度。
- 启动日志有 `DataProtection 密钥环未加密（/app/DataProtection）` 警告（Linux 未配证书时的既定行为）。
- 启动日志有 AI 配置告警（`ai.json` 兜底、无启用渠道），不影响任何被复现的路径。
- 日志写到 `/app/logs/*.log`（NLog）与容器 stdout；`/var/log/sqlservr.log` 是 SQL Server 日志。
- Swagger 在 `/swagger/index.html`（后台 API 文档）。

## 6. 安全声明

- 镜像内是**弱默认口令**（`admin/123456`、预置测试账号 `Zx7#Qw2pLab`、SQL Server `sa` 实验室口令），
  且应用按设计能重置任意账号口令、定时任务能执行任意 SQL。**严禁把本容器暴露到公网或不可信网络**；
  只在本地/隔离实验网使用，用完 `docker rm -f`。
- 镜像以 root 运行、无 TLS；不要挂载宿主敏感目录。

## 7. 交付内容

- `MANIFEST.json` —— 交付契约（镜像 digest、瘦身审计、tar sha256/bytes、每条 CVE 的 verdict/证据/文件）。
- `REPORT-CVE-2026-159431.md`（种子，PASS）、`REPORT-CVE-2026-159432.md`（扩展，PASS）、
  `REPORT-CVE-2026-141312.md`（扩展，PASS）、`REPORT-CVE-2026-129464.md`（扩展，FAIL）。
- `poc/cve-2026-159431.py`、`poc/cve-2026-159432.py`、`poc/cve-2026-141312.py`、`poc/cve-2026-129464.py`。
- `evidence/*.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv`（抓包溯源）。
- `docs/CVE-2026-159431-nvd-candidates.md` —— 扩展检索记录与复现结果（含被跳过的候选 ID，仅正文出现）。
- 「复现结果」状态表见下方 STATUS 区块（由 `scripts/status.sh --write-readme` 从 MANIFEST 生成）。

### 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159431 | PASS | 314 | evidence/CVE-2026-159431.pcap | poc/cve-2026-159431.py | REPORT-CVE-2026-159431.md | SqlTaskGuard 被 `sys.sp_executesql @stmt='...'`（schema.procedure 形状）绕过：plain 的 sp_executesql/drop/xp_cmdshell 三种写法均被拒(code=0)，而注入任务创建成功(code=200)并由 /system/Tasks/run 在 SQL Server 上执行成功(lastRunStatus=0)；注入生效：改写了 target159431 口令，用本次 nonce 派生口令 Tgt4865df8f#Z 登录成功；再改写超管 admin 口令，用 Adm4865df8f#Z 登录成功且 /getInfo roles=['admin'] permissions=['*:*:*']；xp_cmdshell 信息项：lastRunStatus=1 lastErrorMsg="The specified option 'xp_cmdshell' is not supported by this edition of SQL Server and cannot be changed using sp_configure.\nConfiguration option 'show advanced options' changed from 0 to 1. Run the RECONFIGURE statement to install." |
| CVE-2026-129464 | FAIL | 99 | evidence/CVE-2026-129464.pcap | poc/cve-2026-129464.py | REPORT-CVE-2026-129464.md | 未复现：12 个越界路径（绝对路径 / ../ 序列 / 反斜杠 / 多重 .. / 系统文件）全部被拒 code=110「文件不存在或路径不合法」，正对照 wwwroot 内 ImportTemplate/user.xlsx 200 返回 PK 字节；v4.0.0 已含 FileUtil.IsPathUnder(webRoot) 限制 → 公告版本范围（commit 0ee1ab8..eb9228a）之后的 4.0.0 不受影响；5/5 断言通过 |
| CVE-2026-141312 | PASS | 162 | evidence/CVE-2026-141312.pcap | poc/cve-2026-141312.py | REPORT-CVE-2026-141312.md | 零权限账号 staff141312(permissions=[]) 访问 /system/user/list 与 /system/role/list 均 403，但 GET /system/userRole/GetExcludeUsers?roleId=4 返回 200 并给出 4 个用户的未脱敏 email/phonenumber/loginIP，GET /system/role/5 返回自己的角色记录；匿名访问 GetExcludeUsers 为 code=401；12/12 必选断言通过 |
| CVE-2026-159432 | PASS | 172 | evidence/CVE-2026-159432.pcap | poc/cve-2026-159432.py | REPORT-CVE-2026-159432.md | 受限运营 op159432(部门2/dataScope=3) 的 /system/user/list 只返回本部门用户，但 PUT /system/user/resetPwd{userId:1} 成功(code=200)，新口令登录 admin 得到 *:*:* 并看到全部用户，另越权编辑跨部门用户 other159432 成功；匿名访问与匿名 resetPwd 均被拒 code=401；13/13 断言通过 |

总计 4 条：PASS=3 FAIL=1 UNVERIFIED=0
<!-- STATUS:END -->

## 8. 边界：这个环境不展示什么

- **xp_cmdshell 命令执行未验证**：SQL Server on Linux 引擎不支持 `xp_cmdshell`（`sp_configure 'xp_cmdshell',1`
  返回 `The specified option 'xp_cmdshell' is not supported by this edition of SQL Server`）。本环境验证的是
  种子 CVE 的 SQL 注入本身：绕过 SqlTaskGuard → `exec sys.sp_executesql @stmt=N'...'` 实际执行任意 SQL →
  改任意用户口令 → 超管接管（含多语句注入确实送达引擎的证据）。
- **CVE-2026-129464 在本版本不复现（FAIL）**：v4.0.0 的 `DownloadFile` 已有 `FileUtil.IsPathUnder(webRoot)` 限制；
  公告给的是 commit 范围 `0ee1ab8..eb9228a`，实测 4.0.0 已在修复之后。
- **CVE-2026-141312 只主张"零权限账号可调两个无权限过滤器接口并读本部门用户 PII / 自己的角色记录"**：
  公告所称"遍历 roleId 收菜单权限"实测不成立（SysRole 有数据范围过滤，`/system/role/1` 返回 `code=210`，
  `menuIds` 为 null），详见该报告 §7。
- 未启用 Redis（进程内缓存）、多租户（`UseTenant=0`）、双因子、HTTPS；这些开关下的行为未验证。
- 镜像以 `--urls http://+:8888` 覆盖了仓库 `appsettings.json` 的 `urls`；未做暴露面评估
  （Swagger、默认口令等不属于本条目）。
- 种子 PoC 与 CVE-2026-159432 PoC 会改写 `admin` 口令，同一容器里按顺序跑多个 PoC 前请看各报告 §7 说明。
