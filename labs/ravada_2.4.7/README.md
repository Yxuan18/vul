# UPC Ravada 2.4.7 —— 复现镜像 + CVE-2026-162564 复现交付

本目录是交付根目录：一个 UPC Ravada **2.4.7** Web 前端（`rvd_front`，Mojolicious/Perl，容器内 3000/tcp）
复现镜像（`role=repro`），以及 **CVE-2026-162564**（`/login_openid` 信任客户端提供的
`OIDC_CLAIM_preferred_username` / `OIDC_CLAIM_at_hash` 头而不校验 OIDC token，未认证即可冒用任意既有用户
或（默认 `auto_create_users=1`）自动建号登录；随后 `POST /user_settings` 的 `language` 参数未校验直接落库，
`_logged_in()` 将其传入 `Mojolicious::Plugin::I18N` 的 `languages()` → `_load_module`，语言值被拼入
`eval qq(require "$file.pm")`，双引号闭合后任意 Perl / OS 命令以 rvd_front 进程权限执行）的
PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、slimming）
- 漏洞报告：`REPORT-CVE-2026-162564.md`
- PoC：`poc/cve-2026-162564.py`；证据：`evidence/CVE-2026-162564.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选检索记录：`docs/CVE-2026-162564-nvd-candidates.md`

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162564 | PASS | 101 | evidence/CVE-2026-162564.pcap | poc/cve-2026-162564.py | REPORT-CVE-2026-162564.md | CVE-2026-162564: rvd_front 2.4.7 信任客户端 OIDC_CLAIM_preferred_username/at_hash 头，未认证获得既有管理员 daemon 会话及自动创建新用户 oidc_attacker_RV_98180f0d1b6a1ec927f6437f（/user.json 200, /list_users.json 200）；POST /user_settings language 注入 Perl 代码经 Mojolicious::Plugin::I18N eval 执行，写出 /ravada/public/repro_rce_RV_98180f0d1b6a1ec927f6437f.txt 内容 PWND:RV_98180f0d1b6a1ec927f6437f 并经 HTTP 取回验证 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 交付镜像 tag：`ravada:2.4.7`；digest：
  `sha256:e2479a8c22b5dc0d6893a6bbfa3ad389a2a2649cb0c413d22513d63e9c26c9d3`
- 交付 tar：放在交付目录之外的外部 tar 目录（本轮：`/home/wsl/chat/docker_tar/ravada_2.4.7_w004.tar`），
  `tar_bytes=275151872`，`tar_sha256=7dacd3bfd763cf21661ad69ae0f030914af94508cf090af0ccd0a392e60ad58d`
  （以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准；交付目录内不含 tar）
- 构建来源：ubuntu:20.04 底座 + Ubuntu 20.04 发行版 Perl 依赖包（`libmojolicious-perl` 8.33、
  `libmojolicious-plugin-i18n-perl` 1.60、`libdbd-sqlite3-perl` 等，与上游 `dockerfy/dockers/front/Dockerfile`
  的包清单一致并补 `iproute2`）+ 上游 GitHub `UPC/ravada` tag **v2.4.7** 源码（原样，仅删除测试/打包目录）。
  数据库为 SQLite `/var/lib/ravada/ravada.db`（`/etc/ravada.conf`: `db.driver: SQLite`、`vm: [Void]`），
  首次启动由入口脚本 `Ravada->_install(add_user_admin=>0)` 建表并写入默认设置
  （`$Ravada::CAN_FORK=0`，等价 `rvd_back --no-fork`，避免 SQLite 下 `_install_grants` fork 写锁冲突），
  之后 `morbo -l 'http://*:3000' /ravada/script/rvd_front` 启动前端。
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：`profile=repro-rebuild`，
  `before_bytes=268907817`（初始可用镜像，已装 `iproute2`）→ `after_bytes=264948087`，
  `methods=["apt-no-install-recommends-same-layer-clean","drop-doc-man-locale-i18n","dockerignore-drop-tests-and-debian-dirs"]`，
  `verified_digest` 与镜像 digest 一致。

## 导入镜像

```bash
docker load -i <外部 tar 目录>/ravada_2.4.7_w004.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep ':2\.4\.7$'   # 应看到 ravada:2.4.7
sha256sum <外部 tar 目录>/ravada_2.4.7_w004.tar   # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker image inspect ravada:2.4.7 --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照
```

## 启动

```bash
docker run -d --name ravada-2.4.7 -p 127.0.0.1::3000 ravada:2.4.7
docker port ravada-2.4.7   # 3000/tcp -> 127.0.0.1:<随机宿主端口>；-P 随机端口每次重建都会变，需现查
PORT=$(docker port ravada-2.4.7 3000/tcp | sed 's/.*://')
for i in $(seq 1 30); do c=$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' "http://127.0.0.1:$PORT/"); [ "$c" = "401" ] && break; sleep 1; done
```

- 容器内端口：`3000/tcp`（rvd_front 唯一端口；静态资源与 Web 路由同端口）
- 配置：`/etc/ravada.conf`（YAML: SQLite DB、`vm: [Void]`）、`/etc/rvd_front.conf`（Perl 哈希语法：
  session `secrets => ['rvd-front-repro-secret']`、`config => '/etc/ravada.conf'`）
- 环境变量：`PERL5LIB=/ravada/lib:/ravada`（镜像内置）
- **默认凭据**：无 Web 登录口令；数据库由安装器预置管理员用户 `daemon`（`is_admin=1`，`password='*LK* no pss'`，
  设计上用于守护进程/外部认证），本镜像 `add_user_admin=0` 未创建 `admin` 账号。
  CVE 复现**不需要任何凭据**（`/login_openid` 接受伪造请求头）。
- 数据：SQLite 在容器内 `/var/lib/ravada/ravada.db`（如需保留可 `-v <宿主目录>:/var/lib/ravada`）。

## 一键验证

```bash
curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' "http://127.0.0.1:$PORT/"                 # 期望 401（需登录）
curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' "http://127.0.0.1:$PORT/login_openid"     # 期望 403（无 OIDC 头被拒）
python3 poc/cve-2026-162564.py --target "http://127.0.0.1:$PORT"    # 末行 REPRO_VERDICT: PASS ...
```

PoC 末行应为 `REPRO_VERDICT: PASS ...`，过程中会：
1. 未登录访问 `/user_settings` → 401；
2. 不带 OIDC 头访问 `/login_openid` → 403（对照）；
3. 带 `OIDC_CLAIM_preferred_username: daemon` 头 → 302 建立管理员会话，`/user.json` 200、`/list_users.json` 200；
4. 以随机用户名的相同头 → 302 自动建号并登录；
5. 以新会话 `POST /user_settings` 注入 `language` Perl payload，写出 `/ravada/public/repro_rce_<nonce>.txt`；
6. 以干净会话 `GET /repro_rce_<nonce>.txt` 取回 `PWND:<nonce>`。

## 已知现象

- 首次启动约 5–10 秒（建 SQLite 表、写默认设置）；容器日志出现
  `[entrypoint] starting rvd_front on :3000` 后即可访问。
- 容器日志会反复出现 `Error: Unknown config entry { 'driver' => 'SQLite' }` —— 这是
  `Ravada::_check_config` 的配置键白名单不含 `db.driver` 的警告，不影响连接与运行。
- 未登录访问 `/` 等页面返回 **HTTP 401**（`before_routes` 钩子要求登录，渲染登录页），属正常现象。
- 触发 PoC 后会在 `/ravada/public/` 下留下 `repro_rce_<nonce>.txt`，并在 SQLite `users.language` 中留下注入值；
  重新 `docker run` 新容器即恢复干净状态。
- 镜像裁剪了 `/usr/share/doc`、`/usr/share/man`、`/usr/share/locale`、`/usr/share/i18n` 与 `/ravada/t` 测试目录，
  不影响 Web 前端与漏洞复现。
- 本镜像只配置 SQLite + `Void` 虚拟化后端：**没有 KVM/libvirt 虚拟机功能**（节点/虚拟机列表为空），
  与漏洞复现无关的虚拟机管理页面不会工作。
- 版本号显示为 `2.4.7`（来自源码 `Ravada::VERSION`/`package.json` 等）。

## 安全声明

- 本镜像**无 Web 登录口令且包含未认证 RCE 漏洞**，仅用于隔离环境的漏洞复现与安全研究，
  **严禁暴露到公网或不可信网络**。只绑定 `127.0.0.1` 或可信内网，并用防火墙限制来源。
- 启动命令不要加 `--privileged`、`--network host`、`--cap-add`、`--device` 等；容器以 root 运行
  （与上游官方前端容器一致，rvd_front 需要写 `/ravada/public`、SQLite 文件）。

## 交付边界（这个环境不展示什么）

- 只验证受影响版本 **2.4.7**（修复版本为 v2.4.8）；未构建 2.4.8 镜像做动态对照
  （修复差异：`/login_openid` 增加 OIDC token/JWKS 校验、`/user_settings` 增加 `_valid_language` 白名单）。
- 后端为 **SQLite**：`users.language` 列在 SQLite 中不受 `char(3)` 长度限制，payload 可完整落库。
  MySQL/MariaDB 后端未动态验证（MySQL `char(3)` 在严格模式下可能截断 payload）。
- 未接入真实 OpenID Connect 提供方；未测试 KVM/libvirt 虚拟机操作、LDAP/SSO 登录路径。
- 扩展检索（NVD API + CVE.org，关键词 `ravada`）只命中种子自身，无新增候选。

## 边界与取证

- 证据链（PCAP/nonce/sha256）与判定标准见 `REPORT-CVE-2026-162564.md`；结构门禁与动态验证分开复核。
- tar 与镜像名不含内部镜像命名空间前缀，导入后按 `ravada:2.4.7` 引用即可。
