# HestiaCP 1.10.5 —— 复现镜像 + CVE-2026-160185 复现交付

本目录是交付根目录：一个 HestiaCP **1.10.5**（面板 API 容器）的单容器漏洞复现镜像（`role=repro`），
以及种子 CVE-2026-160185 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160185.md`
- PoC：`poc/cve-2026-160185.py`；证据：`evidence/CVE-2026-160185.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160185-nvd-candidates.md`

## 漏洞一句话

HestiaCP ≤ 1.10.5 的 `/usr/local/hestia/bin/v-change-web-domain-ftp-path` 不对第 4 个参数 `ftp_path`
做格式校验，直接拼进 `sed -i "$str s%$old_path%$ftp_path_a%g" /etc/passwd`。经面板 legacy API
（`POST /api/`，`cmd=v-change-web-domain-ftp-path`，参数经 `quoteshellarg()`）提交含 `%g;e <cmd>` 的
`ftp_path`，GNU sed 的 `e` 命令以 root（脚本经 sudo 运行）执行任意 shell 命令（CWE-77/78，CVSS 9.9）。
修复版本 1.10.6（提交 `cd8970d37cf1d12584071ee057a186f68e42ee5f` / PR #5777）新增
`is_dir_path_format_valid()` 拒绝 shell/sed 元字符，并把改 `/etc/passwd` 的 sed 换成 `usermod -d`。

## 镜像

- 交付镜像 tag：`hestiacp:1.10.5-w010`
- digest：`sha256:c8ad287214af4da29db4d2e9dc7d6537b2b8fc54c7a493055ae2d700a171b110`
- 大小：211,755,404 字节（瘦身前 baseline 489,209,057 → 最终 211,755,404；
  `profile=repro-rebuild`，methods：`multi-stage-composer-vendor`、`slim-source-copy(no-docs/src/test)`、
  `apt-no-install-recommends`、`same-layer-purge(ppa-helper-curl-gnupg)`、`same-layer-apt-lists-cleanup`）
- 外部 tar：`/home/wsl/chat/docker_tar/hestiacp_1.10.5_w010.tar`，219,703,808 字节，
  sha256 `87159d4e8c19926d2a9d987378d523c0649224971cee93a003bc73c1d48ab379`（与 `MANIFEST.json` 一致）
- 来源/构成：HestiaCP tag `1.10.5` 发布源码**原样**（`bin/ func/ web/ install/` → `/usr/local/hestia/`，
  未改任何应用脚本）；`web/inc/vendor` 在多阶段构建里按仓库 `composer.lock` 由 `composer install` 生成；
  底座 Ubuntu 22.04 + 发行版 nginx + PHP 8.5（`ppa:ondrej/php`，与 HestiaCP 官方 Ubuntu 22.04 安装脚本
  使用同一 PHP 源）。构建材料归档在兄弟目录 `../hestiacp_1.10.5_w010_build/`。
- 镜像名不带 `image_prefix` 前缀，沿用既有项目交付惯例（交付文本/文件名/MANIFEST 不含该字面量）。

### 容器内服务与 lab 数据

| 项 | 值 |
|---|---|
| 端口 | 8083/tcp（HTTP；面板 API `http://127.0.0.1:<宿主端口>/api/`） |
| 启动命令 | 镜像 ENTRYPOINT：php-fpm8.5（unix:/run/hestia-php.sock，用户 hestiaweb）+ nginx 前台 |
| 面板用户 | `admin` / `HstAdmin2026!`（ROOT_USER；yescrypt 口令哈希） |
| FTP 账户 | `admin_ftpuser` / `FtpPass2026!`（由真实脚本 `bin/v-add-web-domain-ftp` 创建） |
| web 域 | `example.com`，根 `/home/admin/web/example.com/public_html` |
| 面板 API 开关 | `conf/hestia.conf`：`API='yes'`、`API_ALLOWED_IP='allow-all'` |
| 管理员提权 | `/etc/sudoers.d/hestiaweb`：`hestiaweb ALL=NOPASSWD:/usr/local/hestia/bin/*`（上游同款） |

数据布局（构建脚本见 `../hestiacp_1.10.5_w010_build/work/docker/`，已归档）：

| 路径 | 内容 |
|---|---|
| `/usr/local/hestia/bin/` | HestiaCP 1.10.5 原始 CLI 脚本（含漏洞脚本 `v-change-web-domain-ftp-path`） |
| `/usr/local/hestia/func/`、`web/`、`install/` | 1.10.5 原始源码（`web/api/index.php` 为面板 API 入口） |
| `/usr/local/hestia/data/users/admin/{user.conf,web.conf}` | 真实脚本 `v-add-user` / `v-add-web-domain-ftp` 生成的账户/域名数据 |
| `/usr/local/hestia/web/` | 面板 nginx 文档根（marker 落盘位置，同上游） |

## 导入镜像

```bash
# tar 在交付目录之外（外部目录 docker_tar/；由 MANIFEST 的 tar_sha256 / tar_bytes 绑定，无伴生 .sha256）
cd /home/wsl/chat/docker_tar
sha256sum hestiacp_1.10.5_w010.tar   # 87159d4e8c19926d2a9d987378d523c0649224971cee93a003bc73c1d48ab379
docker load -i hestiacp_1.10.5_w010.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':1\.10\.5-w010$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name hestia-w010-repro -p 127.0.0.1:18083:8083 hestiacp:1.10.5-w010
# 约 2-3 秒就绪；API 无参数 POST /api/ 返回 405 + "data received is null or invalid"
curl -s --noproxy '*' -X POST http://127.0.0.1:18083/api/
```

## 一键验证

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
cd /home/wsl/chat/hestiacp_1.10.5_w010
python3 poc/cve-2026-160185.py --target http://127.0.0.1:18083
# 末行应为 REPRO_VERDICT: PASS ...
# 或带抓包 + nonce 校验 + MANIFEST 回写（一体化抓包；交付证据的手工同 nonce 复核见下）：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160185.py \
    --target http://127.0.0.1:18083 --cve CVE-2026-160185 \
    --capture-port 18083 --update-manifest
```

交付证据（PCAP/MAP.tsv/SHA256SUMS/MANIFEST 共用同一 nonce）采用手工抓包 + 同 nonce 复核：
`capture-pcap.sh start CVE-2026-160185 --port 18083`（记下 nonce）→
`REPRO_NONCE=<nonce> python3 poc/cve-2026-160185.py --target http://127.0.0.1:18083` →
`capture-pcap.sh stop/archive` → 删除容器内本次 marker →
`repro-verify.sh ... --nonce <同一 nonce> --update-manifest`（`REPRO_VERIFY: PASS`）。
一体化 `--capture-port` 模式会让 `MAP.tsv` 的 `nonce` 列记录抓包会话 nonce，与 `MANIFEST.json` 的
PoC nonce 不同，属脚本设计（PCAP 与 MANIFEST 仍以 PoC nonce 绑定）。

预期：对照组 6 条 + 触发 1 条全部 `[PASS]`，最后一行为
`REPRO_VERDICT: PASS 认证后 API v-change-web-domain-ftp-path 的 ftp_path 触发 GNU sed e 命令注入…`。
验证完 `docker rm -f hestia-w010-repro`。

## 已知现象 / 非直觉的坑

- **`ftp_path` 里不能有字面 `/`**：脚本先 `readlink -f "$HOMEDIR/$user/web/$domain/$ftp_path"`，
  路径中间分量必须存在才会返回；因此 PoC 的注入命令用 `$(printf '\\57')` 拼 `/`
  （sed 的 `e` 命令会吃掉一层反斜杠，所以 payload 里是两个反斜杠 `\\57`）。
- **注入命令落在哪**：`sed -i` 的 `e` 执行结果不回显到 HTTP 响应；PoC 让注入命令把
  `echo <nonce> $(id)` 写到面板文档根 `/usr/local/hestia/web/w010-pwn-<nonce>.txt`，
  再由同一个 nginx 用 HTTP 取回（`uid=0(root)`）。
- **触发后脚本仍返回 200 OK**：注入在 `sed -i /etc/passwd` 这步发生，脚本随后继续执行
  （`/etc/passwd` 中 `admin_ftpuser` 的 home 被改成 `/home/admin/web/example.com/x`，`web.conf` 的
  `FTP_PATH` 变成 `/x`，还会在域名目录下 `mkdir -p` 出名为 `x%g;e … #` 的目录）。
- **验证镜像与真实安装的差异**：面板 vhost 改成明文 HTTP 8083（原版 `hestia-nginx` 是 8083 TLS，
  改明文是为了让 PCAP 能看到请求/响应与 nonce）；用发行版 nginx + 精简 vhost 与 `php8.5-fpm` 替代
  自编译的 `hestia-nginx`/`hestia-php`；无 systemd；`hestia.conf` 只保留本路径需要的键。
- **API 认证走文件/PAM 流**：`v-get-user-salt` + `v-check-user-password`（yescrypt 用 `mkpasswd`，
  来自 `whois` 包）→ `v-check-user-hash`；登录失败返回 HTTP 401 `Error: authentication failed`。

## 安全声明

**本镜像的账号口令、域名数据都是合成测试夹具，且默认口令弱。不要把镜像发布到公网或不可信网络，
只在本机 `127.0.0.1` 验证；验证完 `docker rm -f hestia-w010-repro`。**

## 这个环境不展示什么（边界）

- 只复现 1.10.5 一个版本（受影响范围 `<= 1.10.5` 同源脚本）；1.10.6 修复版未构建对照（静态核对 diff）。
- 只走 legacy API `/api/` 入口；Web UI `/edit/web/` 同样调用该脚本、同样 `quoteshellarg`，未单独实测。
- 未认证路径不成立（API 先做认证，错误口令 401）。
- 复现镜像未装完整 HestiaCP 栈（无 mail/DNS/DB/防火墙/配额、无 systemd、无 TLS），
  但不影响漏洞触发与 root 命令执行证据。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160185 | PASS | 80 | evidence/CVE-2026-160185.pcap | poc/cve-2026-160185.py | REPORT-CVE-2026-160185.md | 认证后 API v-change-web-domain-ftp-path 的 ftp_path 触发 GNU sed e 命令注入，注入命令以 root 执行并写入 /usr/local/hestia/web/w010-pwn-RV-1e6a0afcabc7bf3726bf407f.txt 且经 HTTP 取回：'RV-1e6a0afcabc7bf3726bf407f uid=0(root) gid=0(root) groups=0(root)'；对照：错误口令 401 拒绝、合法路径返回 OK 且均未生成 marker |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
