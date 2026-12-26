# bensonarts GalleryCMS 2.0 漏洞复现交付（CVE-2026-159272）

本目录是 **GalleryCMS 2.0** 硬编码会话加密密钥（`application/config/config.php` 的 `encryption_key`）漏洞的
可复现环境 + 证据。结论：**CVE-2026-159272 复现成功（PASS）** —— 用公开仓库里的硬编码密钥算出
`md5(serialize($session) . encryption_key)`，未认证即可伪造 `gcms_gcms_sess` cookie（`user_id=1 / logged_in /
is_admin=1`），进入管理员专属页面（`/index.php/user/create` 返回 “Create User” 表单、`/index.php/user` 泄露
账号表），并能通过 `POST /index.php/user/add` 创建一个**真实**的管理员账号，该账号随后用正常登录表单
即可登录并保有管理员权限。对照：无 cookie、以及用错误密钥签名的 cookie 均被 302 拒之门外。
详见 `REPORT-CVE-2026-159272.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、瘦身审计、外部 tar 哈希、CVE 结论/证据字段） |
| `REPORT-CVE-2026-159272.md` | 详细复现报告（前置条件、环境、步骤、判定依据、对照、边界） |
| `poc/cve-2026-159272.py` | 独立 PoC（7 项断言，含 3 项对照；末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-159272.pcap` | 94 帧真实抓包（含本次 nonce 与完整利用链请求） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-159272-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索结果（候选 0 条被选中） |
| `README.md` | 本文件（索引导航 + 环境使用说明） |

## 镜像与外部 tar

- 镜像 tag：`gallerycms:2.0`；镜像 digest：`sha256:c31b195dd13198a17fc975172d09cfdeb8c2b818e652fe93087db79ce005cc90`
  （`docker image inspect gallerycms:2.0 --format '{{.Id}}'`），大小 401,137,007 bytes。
- 镜像 tar **不在本交付目录内**，放在外部目录（本机 `/home/wsl/chat/docker_tar/`），用自发现方式找：
  ```bash
  cd /home/wsl/chat/docker_tar
  sha256sum *.tar        # 与 MANIFEST.json 的 image.tar_sha256 比对（期望 985f7f4c57ebdacbe9d087d944dd14b09b9f2b4dced4bb82931368de60ceabd9）
  stat -c%s *.tar        # 与 MANIFEST.json 的 image.tar_bytes 比对（期望 408420352）
  # 匹配上的那个 tar（gallerycms_*.tar）：
  docker load -i <上面 sha256 与 408420352 都匹配的 tar 文件>
  docker images          # 导入后镜像名：gallerycms:2.0
  ```
- 内容：`debian:bullseye-slim` + Apache 2.4 + PHP 7.4（`libapache2-mod-php7.4` / `php7.4-mysql` / `php7.4-gd`）
  + MariaDB 10.5.29，单容器。应用为上游 `bensonarts/GalleryCMS` master，commit
  `8a70aa1c4cecd0730d57f9c9b650ed1b41e108ac`，放在 `/var/www/html`。
- 与上游的差异（都只是部署配置，**漏洞文件 `application/config/config.php` 未改**）：
  1. `application/config/database.php`：`dbdriver` `mysql`→`mysqli`（PHP 7 无 `mysql` 扩展）、
     `hostname` `localhost`→`127.0.0.1`、`username`/`password` = `gallerycms`/`gallerycms`、`pconnect` FALSE。
  2. `index.php`：`ENVIRONMENT` `development`→`production`（避免 PHP 7 deprecation 输出破坏 `redirect()`）。
  3. MariaDB：`sql_mode = NO_ENGINE_SUBSTITUTION`（2012 年的表结构在 10.5 默认严格模式下装不上）。
  4. 镜像构建期跑过**真实的 Web 安装器**（`POST /index.php/install`），得到的库表+首个管理员被导出为
     `/opt/gallerycms-seed.sql`，容器首次启动时导入。
- 瘦身审计摘要（`MANIFEST.json` → `image.slimming`）：`profile=repro-rebuild`，
  before 515,904,305 bytes → after 401,137,007 bytes（-22.3%）；方法：`no-install-recommends` +
  同层清 apt lists/doc/man/locale + 删掉运行时用不到的 MariaDB 命令行工具（只留 `mariadb` /
  `mariadb-admin` / `mariadb-dump` / `mariadb-install-db` / `my_print_defaults` / `resolveip`）+
  `COPY --chown` 代替 `chown -R` 层。`before` 来自同一 Dockerfile 的 `--build-arg SLIM=0` 变体。
- 构建材料（Dockerfile、setup.sh、entrypoint.sh、上游源码树 app/）在归档目录
  `../gallerycms_2.0_build/docker/`（交付目录里不放构建物）。

## 启动

```bash
IMG=gallerycms:2.0
docker run -d -P --name gallerycms-159272 "$IMG"     # 或 bash <kit>/scripts/run-app.sh "$IMG" gallerycms-159272
docker port gallerycms-159272 80/tcp                 # 拿到宿主机端口（每次重新创建都会变）
```

- 容器内：入口脚本先起 MariaDB（首次启动会 `mariadb-install-db` 并导入 `/opt/gallerycms-seed.sql`），
  再 `exec apache2 -DFOREGROUND`。首次启动约需 10–15 秒；`HEALTHCHECK` 用 PHP 探测 `/index.php/auth`。
- 不需要任何特权（不用 `--privileged` / `--cap-add` / `--device` / `--network host`）。

## 默认凭据（镜像内置的 lab 数据）

| 用途 | 值 | 说明 |
|---|---|---|
| Web 管理员 | `admin@gallerycms.lab` / `GalleryAdmin2026` | 构建期由 Web 安装器创建（`user` 表里密码为 sha1） |
| 数据库 | 库 `gallerycms`，用户 `gallerycms` / `gallerycms` | 只在容器内 `127.0.0.1:3306` 监听，未发布到宿主 |

- 本漏洞**不需要**任何凭据：PoC 直接用公开仓库里的硬编码密钥伪造 cookie。

## 一键验证

```bash
PORT=$(docker port gallerycms-159272 80/tcp | head -1 | sed 's/.*://')
curl --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/index.php/auth"   # 期望 200
# 手工复跑 PoC（不抓包）：
REPRO_NONCE=RV-manual01 python3 poc/cve-2026-159272.py --target "http://127.0.0.1:$PORT"
# 完整验证（抓包 + nonce 绑定 + 回写 MANIFEST）：
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159272.py --target "http://127.0.0.1:$PORT" \
    --cve CVE-2026-159272 --capture-port "$PORT" --iface lo --project . --update-manifest --force
```

- 期望看到：对照（无 cookie / 错误密钥）302 → `/index.php/album`；伪造 cookie 后 `/index.php/user/create`
  200 且含 `Create User` 与 `name="is_admin"`；`/index.php/user` 200 且含 `admin@gallerycms.lab`；
  `POST /index.php/user/add` 302 → `/index.php/user/index` 且列表出现新账号；
  新账号走 `POST /index.php/auth/authenticate` 正常登录后仍能进管理员页。
- 清理：`docker rm -f gallerycms-159272`。

## 已知现象（不是坏了）

- 首次启动慢 10–15 秒（MariaDB 初始化 + 导入 seed）。看到 `AH00558` 警告是正常的（未设 ServerName）。
- `application/config/config.php` 里 `log_threshold = 0`，所以 `application/logs` 基本不产生文件。
- 页面用 `http://<host>:<port>/index.php/<controller>/<action>` 这种带 `index.php` 的 URL；仓库里
  没有 `.htaccess` 重写规则，不带 `index.php` 的路径会 404。
- MariaDB 以非严格模式运行（`sql_mode = NO_ENGINE_SUBSTITUTION`），这是为了兼容 2012 年的表结构；
  不是漏洞点。
- 抓包注意：本机 `dumpcap` 启动后约 1.5–2 秒才开始收包，PoC 在 `REPRO_NONCE` 存在时会先等 3 秒再发
  请求、末尾再等 1 秒让 dumpcap 落盘；抓包接口用 `lo`（`any` 在本机收不到 127.0.0.1 的流量）。

## 安全声明

- 默认管理员口令 `GalleryAdmin2026` 是**弱口令**且写在文档里，仅用于本地隔离的 lab 环境；
  **严禁把该容器暴露到公网或不可信网络**。`docker run -P` 会把 80 端口发布到宿主机所有接口。
- 镜像内的 MariaDB 只监听容器内 `127.0.0.1`，没有对外发布 3306。

## 这个环境不展示什么（边界）

- 只包含 2.0（commit `8a70aa1c...`）；其它版本/补丁状态未测。
- 运行栈是 PHP 7.4 + MariaDB 10.5 + Apache（原厂当年是 PHP 5.2 + MySQL）；为此改了 §「镜像与外部 tar」
  列的 4 处部署配置，漏洞本身与 `config.php` 未改。
- PoC 只做到「读账号表 + 通过伪造 cookie 创建持久管理员 + 该账号正常登录」；没有逐一操作上传/相册
  删除/改密码等其它管理员功能。
- 候选扩展：NVD/CVE.org 检索到 1 条同产品候选 `CVE-2022-27428`（GalleryCMS 2.0 相册名存储型 XSS），
  但被策略判为 `other-product`（NVD CPE 厂商为 `gallerycms_project`，种子为 `bensonarts`）而未选中，
  因此**没有**为它建立任何交付文件；详见 `docs/CVE-2026-159272-nvd-candidates.md`。

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159272 | PASS | 94 | evidence/CVE-2026-159272.pcap | poc/cve-2026-159272.py | REPORT-CVE-2026-159272.md | 伪造 gcms_gcms_sess(md5 用公开 encryption_key 生成) 无需登录即通过 is_logged_in/is_admin: 对照无 cookie 与错误密钥均 302 跳 /album, 伪造 cookie 200 拿到 Create User 管理员表单并读到 admin@gallerycms.lab, 经 POST /user/add 创建真实管理员 atk-RV-780b18910b95cecd8afa553f@g.io 且该账号正常登录后仍可进管理员页; nonce=RV-780b18910b95cecd8afa553f |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
