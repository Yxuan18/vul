# Zr.Admin.NET 4.0.0 漏洞复现环境（CVE-2026-159432 种子 + 3 条扩展候选）

本目录是 Zr.Admin.NET 4.0.0 的 Docker 复现环境与证据交付包：一个可离线导入的镜像、4 条 CVE 的
PoC / PCAP / 报告，以及 `MANIFEST.json` 索引契约。所有结论以 `MANIFEST.json` 与 `repro-verify.sh` 的
动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | Zr.Admin.NET 4.0.0（izhaorui/Zr.Admin.NET v4.0.0 源码原样构建，未改业务/鉴权代码） |
| 镜像标签 | `zradmin:4.0.0` |
| 镜像 digest | `sha256:c894e5dc3e97d9e0f0f2e3ba1b607541e3a1cb4d5e9b085eb66fb20d3a863498` |
| 镜像体积 | 341,603,277 字节（342MB） |
| 瘦身审计 | `profile=repro-rebuild`，before 1,929,034,699 → after 341,603,277 字节（多阶段构建：SDK 编译 → ASP.NET 10 运行时；丢弃 SDK/NuGet 缓存与源码树；`.dockerignore` 排除文档与前端工程；镜像内烤入 `--initdb` 初始化好的 SQLite 库） |
| 外部 tar | 不在交付目录内，位于交付时的外部 tar 目录（本次为 `/home/wsl/chat/docker_tar/zradmin_4.0.0.tar`） |
| tar sha256 / 字节数 | `a92d2a0dec76e44952d267b4f521bed0186939f21f2fff81a1a11b36422bd1fc` / 345,848,832（与 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 一致） |

导入与校验（tar 用自发现，校验和以 `MANIFEST.json` 为准）：

```bash
# 在外部 tar 目录里按 MANIFEST 的 tar_sha256 核对（可选）
sha256sum *.tar

docker load -i zradmin_4.0.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':4.0.0$' | grep -i zradmin | head -1)
docker image inspect "$IMG" --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:c894e5dc3e97d9e0f0f2e3ba1b607541e3a1cb4d5e9b085eb66fb20d3a863498
```

## 2. 启动与端口

```bash
docker run -itdP --name zradmin-159432-env "$IMG"     # -P 每次都重新分配宿主端口
docker port zradmin-159432-env 8888/tcp               # 例：0.0.0.0:32927
curl --noproxy '*' "http://127.0.0.1:<宿主端口>/captchaImage"
```

- 容器内监听 `8888`；镜像 ENTRYPOINT 已带 `--urls http://+:8888`（仓库 `appsettings.json` 里写死了
  `urls: http://localhost:8888`，会覆盖 `ASPNETCORE_URLS`，若自己改启动命令要注意这点）。
- 无需 `--privileged` / `--cap-add` / `--device` / `--network host`；单容器，无外部 DB/Redis 依赖。
- 每次 `docker run` 得到的都是同一份"初始库"（SQLite 文件在容器层里，随容器销毁）。

**一键验证**：`GET /captchaImage` 返回 HTTP 200 的 JSON，含 `code=200`、`data.captchaOff="1"`、
`data.uuid` 与 `data.img`（`data:image/svg+xml;base64,...` 图形验证码）。

## 3. 默认凭据与预置账号

应用种子（`wwwroot/data.xlsx`，由应用自带 `--initdb` 写入）：数据库 SQLite `/app/data/zradmin.db`，
超管 `admin / 123456`（首次登录后自动升级为 PBKDF2 存储）。**注意：跑过种子 PoC 之后 admin 的口令会被
PoC 重置为 `Zq9#Wm3v#Lab`；想要初始态请重新起一个容器。**

镜像额外预置了复现用的受限账号（口令均为 `Zx7#Qw2pLab`，全部通过产品自带接口由 admin 创建）：

| 账号 | 部门 | 角色（菜单权限） | 用途 |
|---|---|---|---|
| `op159432` | 2 研发部门 | `deptop159432`：`system:user:list/query/edit/resetPwd`，dataScope=3（本部门） | CVE-2026-159432 攻击者 |
| `peer159432` | 2 研发部门 | 同上 | 同部门对照 |
| `other159432` | 3 市场部门 | 同上 | 跨部门对照 |
| `jobop159431` | 2 研发部门 | `jobop159431`：`monitor:job:list/add/run`，dataScope=3 | CVE-2026-159431 攻击者 |
| `staff141312` | 2 研发部门 | `staff141312`：**无任何菜单权限**，dataScope=3 | CVE-2026-141312 攻击者 |
| `victim141312` | 2 研发部门 | `staff141312` | 被泄露 PII 的用户 |

部门：1 公司总部、2 研发部门、3 市场部门、4 测试部门、5 财务部门。用户均带 `*@zradmin.lab` 邮箱与
`1380000000x` 手机号（供 CVE-2026-141312 观察 PII 泄露）。

可用环境变量覆盖（默认值已写在镜像 ENV 里）：
`JwtSettings__SecretKey`（≥32 字符，复现用固定值）、`DbConfigs__0__Conn` / `DbConfigs__0__DbType`、
`ASPNETCORE_ENVIRONMENT`、`urls`。

## 4. 非直觉的坑（必看）

- **登录要图形验证码**：`sys.account.captchaOnOff=1`。流程是先 `GET /captchaImage` 拿 `uuid`+`img`，
  再 `POST /login {username,password,code,uuid}`。该版本的验证码是 SVG，每个字符是一个独立的 `<text>`
  节点，把 `img` 的 base64 解出来即可读出答案（PoC 就是这么做的，真实前端也是"先取码再提交"）。
- **写接口限流**：`iprate.json` 通用规则 `((post)|(put)):*` = 每 5 秒 1 次（超出返回 HTTP 429）。
  PoC 对 POST/PUT 自动间隔 5.6 秒，所以一次完整验证约 15–30 秒；手工用 curl 连续 POST 会被 429。
- **未登录时 HTTP 也常是 200**：鉴权/权限失败是 `{"code":401|403,...}` 这种 body 里的业务码，
  只有 `ActionPermissionFilter` 的 403 才是真 HTTP 403。判定别只看 HTTP 状态码。
- **数据范围部门集合的缓存**：登录后要先调一次 `GET /getInfo`（真实前端必调）才会把数据范围部门
  写进缓存；不调的话 `ApplyScope` 退化成"只看自己"。
- `GET /system/user/{userId}`（getInfo）查到被数据范围过滤掉的用户时会 500（`NullReferenceException`），
  属该版本既有缺陷，不影响本交付结论。

## 5. 已知现象（正常，不是镜像坏了）

- 启动日志有 `DataProtection 密钥环未加密（/app/DataProtection）` 警告（Linux 未配证书时的既定行为）。
- 启动日志有 AI 配置告警（`ai.json` 兜底、无启用渠道），不影响任何被复现的路径。
- 日志写到 `/app/logs/*.log`（NLog），容器重启会清空。
- 首次请求略慢（内含 IP 库加载、JIT）；容器启动到可访问约 5–8 秒。
- Swagger 在 `/swagger/index.html`（后台 API 文档）。

## 6. 安全声明

- 镜像内是**弱默认口令**（`admin/123456` 及预置测试账号），且应用按设计能重置任意账号口令。
  **严禁把本容器暴露到公网或不可信网络**；只在本地/隔离实验网使用，用完 `docker rm -f`。
- 镜像以 root 运行、无 TLS；不要挂载宿主敏感目录。

## 7. 交付内容

- `MANIFEST.json` —— 交付契约（镜像 digest、瘦身审计、tar sha256/bytes、每条 CVE 的 verdict/证据/文件）。
- `REPORT-CVE-2026-159432.md`（种子，PASS）、`REPORT-CVE-2026-141312.md`（扩展，PASS）、
  `REPORT-CVE-2026-159431.md`（扩展，UNVERIFIED）、`REPORT-CVE-2026-129464.md`（扩展，FAIL）。
- `poc/cve-2026-159432.py`、`poc/cve-2026-141312.py`、`poc/cve-2026-159431.py`、`poc/cve-2026-129464.py`。
- `evidence/*.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv`（抓包溯源）。
- `docs/CVE-2026-159432-nvd-candidates.md` —— 扩展检索记录与复现结果（含被跳过的候选 ID，仅正文出现）。
- 「复现结果」状态表见下方 STATUS 区块（由 `scripts/status.sh --write-readme` 从 MANIFEST 生成）。

### 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159432 | PASS | 155 | evidence/CVE-2026-159432.pcap | poc/cve-2026-159432.py | REPORT-CVE-2026-159432.md | 受限运营 op159432(部门2/dataScope=3) 的 /system/user/list 只返回本部门 5 个用户，但 PUT /system/user/resetPwd{userId:1} 成功(code=200)，新口令登录 admin 得到 *:*:* 并列出全部 7 个用户，另越权编辑市场部用户 userId=4 成功；匿名访问与匿名 resetPwd 均被拒 code=401；12/12 断言通过 |
| CVE-2026-141312 | PASS | 59 | evidence/CVE-2026-141312.pcap | poc/cve-2026-141312.py | REPORT-CVE-2026-141312.md | 零权限账号 staff141312(permissions=[]) 访问 /system/user/list 与 /system/role/list 均 403，但 GET /system/userRole/GetExcludeUsers?roleId=2 返回 200 并给出 3 个用户的未脱敏 email/phonenumber/loginIP，GET /system/role/4 返回角色记录；匿名访问 GetExcludeUsers 为 code=401；10/10 断言通过 |
| CVE-2026-159431 | UNVERIFIED | 92 | evidence/CVE-2026-159431.pcap | poc/cve-2026-159431.py | REPORT-CVE-2026-159431.md | SqlTaskGuard 绕过成立：plain 形状 `sp_executesql ...`/`drop table ...` 均被拒，而 `sys.sp_executesql @stmt='select 1'` 创建成功(code=200) 并由 /system/Tasks/run 送入存储过程执行点（runTimes=1, lastErrorMsg="The CommandType 'StoredProcedure' is not supported."）；本复现环境后端为 SQLite，不支持 CommandType.StoredProcedure，未能验证 SQL Server 上 sys.sp_executesql 的 DDL/多语句实际执行；8/8 断言通过 |
| CVE-2026-129464 | FAIL | 162 | evidence/CVE-2026-129464.pcap | poc/cve-2026-129464.py | REPORT-CVE-2026-129464.md | 未复现：11 个越界路径（绝对路径 / ../ 序列 / 反斜杠 / 多重 .. / 系统文件）全部被拒 code=110「文件不存在或路径不合法」，正对照 wwwroot 内 ImportTemplate/user.xlsx 200 返回 PK 字节；v4.0.0 已含 IsPathUnder(webRoot) 限制 → 公告版本范围（commit 0ee1ab8..eb9228a）之后的 4.0.0 不受影响；5/5 断言通过 |

总计 4 条：PASS=2 FAIL=1 UNVERIFIED=1
<!-- STATUS:END -->

## 8. 边界：这个环境不展示什么

- 后端是 **SQLite**（上游用 `SqlSugarCoreNoDrive`，构建期补了 `Microsoft.Data.Sqlite` 驱动）。
  因此 **CVE-2026-159431 只能到 UNVERIFIED**：SqlTaskGuard 被绕过、任务被送进存储过程执行点都复现了，
  但 SQLite 不支持 `CommandType.StoredProcedure`，无法验证 SQL Server 上 `sys.sp_executesql` 的 DDL/多语句执行。
- **CVE-2026-129464 在本版本不复现（FAIL）**：v4.0.0 的 `DownloadFile` 已有 `FileUtil.IsPathUnder(webRoot)` 限制；
  公告给的是 commit 范围 `0ee1ab8..eb9228a`，实测 4.0.0 已在修复之后。
- **CVE-2026-141312 只到"零权限用户可调两个无权限过滤器接口并读本部门用户 PII"**：本镜像的
  `staff141312` 角色 dataScope=3（本部门）；`dataScope=1`（全站）的放大、以及公告所称"遍历 roleId 收菜单权限"
  （实测 `menuIds` 为 null、SysRole 也有数据范围过滤）均未复现，详见该报告 §7。
- 未启用 Redis（`RedisServer.open=0`，进程内缓存）、多租户（`UseTenant=0`）、双因子、HTTPS；
  这些开关下的行为未验证。
- 镜像以 `--urls http://+:8888` 覆盖了仓库 `appsettings.json` 的 `urls`（见 §2）；未做暴露面评估
  （Swagger、默认口令等不属于本条目）。
