# OCO-Server 1.2.4 —— 复现镜像 + CVE-2026-160090 复现交付

本目录是交付根目录：一个 OCO-Server **1.2.4**（上游 tag `v1.2.4`）的单容器 LAMP 漏洞复现镜像
（`role=repro`），以及种子 CVE-2026-160090 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160090.md`
- PoC：`poc/cve-2026-160090.py`；证据：`evidence/CVE-2026-160090.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160090-nvd-candidates.md`（`selected=0`，见下）

## 漏洞一句话

OCO-Server < 1.3.0 的 `CoreLogic::createDeploymentRule()` / `editDeploymentRule()`
（`lib/CoreLogic.class.php`）只校验**计算机组/软件包组的写权限**，不校验对组内计算机与软件包的
**部署权限**。仅有组写权限的已认证用户因此可以创建部署规则，规则落库时立即
`evaluateDeploymentRule()` 为组内每台计算机生成 `deployment_rule_job`，被管理主机（未授权）的代理
通过 `oco.agent.hello` 取走 `install_procedure` 并以 root（Linux）/ SYSTEM（Windows）执行
→ 未授权主机以最高权限执行任意安装脚本（CWE-863，CVSS 9.1）。

## 镜像

- 交付镜像 tag：`oco-server:1.2.4-night015`
  （docker 中同一 digest 另有带 image_prefix 的别名，按镜像实际名加载即可）
- digest：`sha256:9d1870eba65e8612a7b05f885b060854062c1ae0346ce6eb4109e04034a9dc57`
- 大小：291,204,182 字节（瘦身前 baseline 593,678,553 → 最终 291,204,182；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`debian-trixie-slim-runtime-base`、
  `php-runtime-only-copy-with-ldd-libs`、`apt-no-install-recommends`、`same-layer-cleanup`、
  `drop-docs-man-locale`、`copy-chown-no-extra-layer`）
- 来源/构成：`schorschii/OCO-Server` tag `v1.2.4` 源码原样（未改应用代码）；
  多阶段构建——builder `php:8.2-apache`（编译 `pdo_mysql`、`zip`，收集 `ldd` 依赖），
  runtime `debian:trixie-slim` + `apache2` + `mariadb-server-core` + 拷贝的 PHP 8.2 runtime + `libphp.so`。
  Apache 文档根 `/var/www/oco/frontend`（`AllowOverride All`、`mod_rewrite`、预 fork MPM），
  PHP 配置 `session.save_path=/tmp`、`display_errors=Off`、`log_errors=On`。
  `entrypoint` 后台起 `mariadbd`（仅 127.0.0.1:3306），首次启动导入上游 `sql/SCHEMA.sql` 并运行
  `/opt/oco-seed/seed.php`，然后 `apache2-foreground`。
  构建材料归档在兄弟目录 `../oco-server_1.2.4_build/`（交付目录里不放构建物）。

### 容器内服务

| 端口 | 说明 |
|---|---|
| 80/tcp（容器内 `:80`，HTTP） | **漏洞靶标** OCO-Server 1.2.4 Web 前端 + 客户端代理 API（`/api-agent.php`） |
| 3306/tcp（容器内仅 `127.0.0.1`） | 内置 MariaDB（不发布到宿主） |

### 镜像内置 lab 数据（全部合成，见 `/opt/oco-seed/lab-info.json`，非 web 可达）

| 对象 | 值 | 说明 |
|---|---|---|
| 超管 | `admin` / `AdminPass2026!` | role 1 Superadmin |
| 攻击者 | `ops_lead` / `OpsLead2026!` | role 2 `Deployment Rule Operator`：**对 Production 只有组写权限、无 deploy 权限**；对 Staging 有 deploy |
| 计算机组 | `Production Servers`(id 1) | 成员 `prod-web-01`(id 1，agent_key `Ag3ntKeyPr0dWeb01Lab2026`) —— 未授权目标 |
| 计算机组 | `Staging Lab`(id 2) | 成员 `staging-box-01`(id 2，agent_key `Ag3ntKeyStagingBox01Lab2026`) —— 正向对照 |
| 软件包组 | `Production Packages`(id 1) | `Fleet Provisioning Script (1.0.0)`(id 1)：root 脚本（写 `/root/oco-cve-2026-160090-proof.txt`，marker `OCO-CVE-2026-160090 ROOT-EXECUTION MARKER 7f3a9c2e`） |
| 软件包组 | `Staging Packages`(id 2) | `Staging Echo Utility (1.0.0)`(id 2)：无害回显（marker `…2b6e1d40`） |
| 数据库 | `oco` / `oco` / `OcoLabDbPass2026`（仅 127.0.0.1） | 客户端 API（`api-client.php`）默认关闭 |

## 导入镜像

```bash
# tar 在交付目录之外（外部目录 docker_tar/；由 MANIFEST 的 tar_sha256 / tar_bytes 绑定，无伴生 .sha256）
cd /home/wsl/chat/docker_tar
sha256sum *.tar    # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':1\.2\.4-night015$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name oco-night015 -p 127.0.0.1::80 oco-server:1.2.4-night015
PORT=$(docker port oco-night015 80/tcp | head -1 | sed 's/.*://')
# 约 3-5 秒后 /login.php 返回 200
curl -s --noproxy '*' "http://127.0.0.1:$PORT/login.php" | grep -o '<title>[^<]*</title>'
```

> **安全警告**：本镜像的账号口令、计算机/软件包/部署规则数据都是合成测试夹具，镜像内是完整的
> OCO-Server 1.2.4 漏洞应用（且带弱默认口令）。**不要**把镜像发布到公网或不可信网络，
> 仅在本机 `127.0.0.1` 验证；验证完 `docker rm -f oco-night015`。

## 状态与可重跑验证

**每次验证必须用全新容器**（攻击会在容器内 MariaDB 里创建部署规则与任务；PoC 的第一步对照要求
受害主机「攻击前」没有待处理任务）：

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/oco-server_1.2.4

docker rm -f oco-night015 2>/dev/null
docker run -d --name oco-night015 -p 127.0.0.1::80 oco-server:1.2.4-night015
# 等 /login.php 返回 200 后：
PORT=$(docker port oco-night015 80/tcp | head -1 | sed 's/.*://')

bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160090.py \
  --target "http://127.0.0.1:$PORT" --cve CVE-2026-160090 \
  --capture-port "$PORT" --force --update-manifest
# 末行应为 REPRO_VERIFY: PASS

# 或单独跑 PoC（不抓包，同样需要全新容器）
python3 poc/cve-2026-160090.py --target "http://127.0.0.1:$PORT"
```

PoC 步骤（细节与对照表见 `REPORT-CVE-2026-160090.md`）：
1. 对照：受害代理 `oco.agent.hello`（`prod-web-01`）→ `software-jobs: []`
2. 攻击者 `ops_lead` 登录 web 前端（会话 Cookie `OCOSESSID`）
3. 对照：`ops_lead` 走合法部署路径（`POST /ajax-handler/job-containers.php`，Production Servers +
   Production Packages）→ **HTTP 400** `Your request did not produced any jobs…`（无 deploy 权限被过滤）
4. 对照：匿名 POST `/ajax-handler/deployment-rules.php` → **HTTP 401**
5. 触发：`ops_lead` POST `/ajax-handler/deployment-rules.php`（`edit_deployment_rule_id=-1`、
   `computer_group_id=1`、`package_group_id=1`）→ **HTTP 200**，返回规则 ID
6. 攻击者自己的规则页 `views/deployment-rules.php?id=<id>` 显示规则、`Production Servers` 与
   `prod-web-01` → `Fleet Provisioning Script (1.0.0)` 任务行
7. 受害代理再次 `oco.agent.hello` → `software-jobs[0]` 的 `procedure` 即 root 安装脚本全文
   （marker `OCO-CVE-2026-160090 ROOT-EXECUTION MARKER 7f3a9c2e`）
8. 正向对照：`ops_lead` 对 Staging Lab / Staging Packages 创建规则（有 deploy 权限）→ 200，
   `staging-box-01` 代理收到其无害任务

说明：PoC 为纯 Python 标准库（`http.client`，保持 `x-oco-agent-signature` 小写头名），不走宿主代理；
开头/结尾各有几秒等待，分别用于等 `dumpcap -i any` 真正开始抓包与让抓包落盘（否则 pcap 可能缺首/尾请求）。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160090 | PASS | 106 | evidence/CVE-2026-160090.pcap | poc/cve-2026-160090.py | REPORT-CVE-2026-160090.md | ops_lead (group write only; direct job-container deploy of Production Servers/Packages rejected HTTP 400 'did not produced any jobs'; anonymous rule creation HTTP 401; staging positive control rule OK) POSTed /ajax-handler/deployment-rules.php edit_deployment_rule_id=-1 computer_group_id=1 package_group_id=1 -> HTTP 200 rule_id=1; victim agent prod-web-01 oco.agent.hello then returned software job with procedure containing 'OCO-CVE-2026-160090 ROOT-EXECUTION MARKER 7f3a9c2e' |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
