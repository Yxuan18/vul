# v-hemanth Payroll Management System 1.0 —— 漏洞复现交付

本目录是 **v-hemanth Payroll Management System 1.0**（`loginpage.php` 的 `username` 参数 SQL 注入，CVE-2026-162759）的最小可复现环境交付。
拿到外部 tar 的人按下面步骤即可起环境、重跑 PoC 并复核结论。

## 1. 交付物

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约：镜像 digest、tar 校验和、CVE 条目的 verdict/nonce/pcap 哈希 |
| `REPORT-CVE-2026-162759.md` | 复现报告（结论、环境、步骤、证据、边界） |
| `poc/cve-2026-162759.py` | 单文件标准库 PoC（末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-162759.pcap` | 本次验证的真实抓包（SHA256SUMS / MAP.tsv 同目录） |

镜像 tar 不在本目录内，放在外部 tar 目录中（文件名里不带内部镜像前缀，按 `MANIFEST.json` 的
`tar_sha256` / `tar_bytes` 核对）。导入与校验：

```bash
# 1) 在外部 tar 目录里自发现并校验（sha256 以 MANIFEST.json 的 tar_sha256 为准）
sha256sum *.tar | grep -i "$(python3 -c "import json;print(json.load(open('<本目录>/MANIFEST.json'))['image']['tar_sha256'])")"

# 2) 导入镜像并列出镜像名/tag
docker load -i *.tar
docker images | grep -i payroll
```

- 镜像 tag：`payroll:1.0`
- 镜像 digest：`sha256:990f1a64223016d720ca0988cb082822bf19c563ffc1e42bf0f6641e0c978f11`
- 镜像角色：`repro`（最小复现镜像，不是固件/整机仿真）

## 2. 启动与访问

```bash
docker run -d -P --name payroll-repro payroll:1.0
docker port payroll-repro 80/tcp      # 例：0.0.0.0:32822 —— -P 每次重建都会换端口，务必现查
curl --noproxy '*' -sS http://127.0.0.1:<端口>/loginpage.php     # 应看到 "Login Page" 表单
```

容器内是单容器 LAMP：Apache 2.4 + PHP 8.2（mysqli）+ MariaDB 10.11。入口脚本会初始化数据目录、把
`root@localhost` 设成空口令（对应上游 `configall.php` 的硬编码 `root`/空口令）、建库
`payrollmanagement` 并在表为空时导入 `back_end.sql`。正常启动约需数秒（见下“已知现象”）。
数据在容器内 `/var/lib/mysql`；未声明持久卷，**删容器即丢数据**。

## 3. 默认凭据

- 应用管理员（上游 `back_end.sql` 预置）：`Arjun` / `abc123`
- 数据库：`payrollmanagement`，`root` / 空口令（localhost socket，仅容器内）

这些是上游示例数据里的弱口令，仅用于本复现环境。

## 4. 一键验证

```bash
# 直接跑 PoC（不抓包）
python3 poc/cve-2026-162759.py --target http://127.0.0.1:<端口>
#   -> 对照（正确口令成功、错误口令被拒）+ 注入绕过 + 布尔/时间盲注 + OUTFILE 写读
#   -> 末行 REPRO_VERDICT: PASS ...

# 或者：验证 + 抓包 + 回写 MANIFEST（本次证据就是这么产生的；<kit> 为内部工具包路径）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-162759.py \
    --target http://127.0.0.1:<端口> --cve CVE-2026-162759 \
    --capture-port <端口> --update-manifest
```

预期（对照 → 触发）：

- `username=Arjun&password=wrong-pw-w032` → HTTP 200 + `Invalid username or password`
- `username=' OR 1=1-- -&password=x` → HTTP 302 `location: home.php` + `You have logged in successfully` + `Set-Cookie: PHPSESSID=...`

## 5. 瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- `before_bytes`: 552472055（`debian:bookworm-slim` + 完整 `mariadb-server` + 默认 apt 安装的基线镜像）
- `after_bytes`: 276908827（最终交付镜像，`docker image inspect --format '{{.Size}}'` 实测）
- `methods`: `slim-base-image,no-install-recommends,same-layer-apt-cleanup,mariadb-server-core,drop-docs-man-locale-info`
- `verified_digest`: `sha256:990f1a64223016d720ca0988cb082822bf19c563ffc1e42bf0f6641e0c978f11`

## 6. 已知现象（不是坏了）

- **启动那几秒**：入口脚本先起 MariaDB、等就绪、建库导入 SQL，然后才起 Apache；这段时间 HTTP 还没起来，
  稍等再访问。容器日志里会先出现 InnoDB 提示和一次 `SELECT * FROM department` 的输出（`back_end.sql`
  自带语句），属正常。
- **登录成功后跟随重定向会 404**：上游 `loginpage.php` 成功分支写的是 `location: home.php`，但仓库里
  并没有 `home.php`（只有静态 `homepage.html`），所以手动用浏览器登录会看到 404。判定登录成功看 302 +
  `You have logged in successfully`，不要依赖那个跳转目标页。
- **SQL 出错时返回 HTTP 500 且无错误文本**：PHP 8.2 的 mysqli 默认抛异常、`display_errors=Off`，
  `die(mysqli_error())` 不会打印 SQL 报错。PoC 的 `INTO OUTFILE` 一步就是故意触发这个 500（文件已写入，
  随后用 `LOAD_FILE` 布尔盲注读回确认）。
- **PoC 末尾停顿 1.5 秒**：给 dumpcap 留时间把最后几个请求写盘；不是卡住。

## 7. 安全声明

- 该应用**没有鉴权**（除登录页外多个页面直接拼 SQL 做增删改），数据库账号为 `root` 空口令，
  漏洞可未认证远程认证绕过并读取库数据。**严禁把本容器暴露到公网或不可信网络**；`docker run -P`
  会发布到宿主所有接口，本地复现请只在受控机器上用。
- 复现完成后请 `docker rm -f payroll-repro` 并删除本地镜像。

## 8. 这个环境不展示什么（边界）

- 没有“受会话保护的页面”：上游只有 `loginpage.php` 调 `session_start()`，所以“登录绕过”的证据是服务端
  走了成功分支并下发 `PHPSESSID`，而不是用该会话访问到受保护页面。
- 报错注入（FLOOR 重复键）在本镜像不回显（PHP 8.2 异常 + `display_errors=Off`）；上游 XAMPP 默认环境
  可能会直接打印 SQL 错误文本，这里没有复刻该差异。
- `loginpage.php` 的注入点是单条 `SELECT`，`mysqli_query` 不支持堆叠语句，**不能**经该参数直接
  INSERT/UPDATE 数据库表；本环境演示的“写”是 DB 账号具 FILE 权限下的 `INTO OUTFILE` 写文件（`/tmp`）。
- 未覆盖 `password` 参数单独注入、其它未鉴权页面的 SQL 注入、以及 Windows/XAMPP 原样环境。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162759 | PASS | 118 | evidence/CVE-2026-162759.pcap | poc/cve-2026-162759.py | REPORT-CVE-2026-162759.md | loginpage.php username SQLi: 错误口令遇 "' OR 1=1-- -" 走登录成功分支(302 home.php+PHPSESSID); 布尔盲注读出 admin.password='abc123' 且假条件被拒; SLEEP(2) 延迟 2.00s; INTO OUTFILE 写 /tmp 并经 LOAD_FILE 读回(DB root 具 FILE 权限) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
