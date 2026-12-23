# WordPress + atec Debug 1.2.38 —— 复现镜像 + CVE-2026-149114 复现交付

本目录是交付根目录：一个 WordPress 7.2 **多站点（multisite）** 单容器复现镜像（`role=repro`，同一镜像内
同时提供 atec Debug **1.2.38** 漏洞版与 **1.2.40** 修复版对照），以及 CVE-2026-149114 的 PoC、抓包证据与报告。

- CVE-2026-149114（CVSS 7.2，CWE-94）：atec Debug < 1.2.40 把 `WP_MEMORY_LIMIT` 用户输入原样拼进
  `wp-config.php` 的 `define()` 单引号字符串，且未限制该写入仅超级管理员可做；多站点网络中**子站管理员**
  （非 super admin）即可注入 PHP 代码，整个网络共享 `wp-config.php`，随后任意未登录请求即执行（RCE）。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-149114.md`
- PoC：`poc/cve-2026-149114.py`；证据：`evidence/CVE-2026-149114.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索（expand）：未执行 —— 本轮为多 CVE 批量任务（非单一种子），见报告 §7

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 证据 | 报告 |
|---|---|---|---|
| CVE-2026-149114 | PASS | `poc/cve-2026-149114.py` / `evidence/CVE-2026-149114.pcap` | `REPORT-CVE-2026-149114.md` |
<!-- STATUS:END -->

## 镜像

- 交付镜像 tag：`atec-debug:1.2.38`；digest：`sha256:7f077635a6717cf084f37aaadf40bd218b46544d2d9d894360c6b8568c969ad8`
- 交付 tar：项目根 `atec-debug_1.2.38.tar`（校验和/字节数见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`；
  不保留 `.tar.sha256` 伴生文件）
- 镜像内容（单容器全栈）：
  - `debian:bookworm-slim` + `apache2`（mod_php8.2、rewrite、headers）+ PHP 8.2（`php8.2-{mysql,xml,mbstring,curl,gd,zip}`）
  - `mariadb-server` 10.11（容器内 `127.0.0.1:3306`，数据目录 `/var/lib/mysql`）
  - WordPress 7.2（wordpress.org `latest.tar.gz`），两份安装：`/var/www/html`（1.2.38）与 `/var/www/html40`（1.2.40）
  - atec Debug **1.2.38**（`/opt/atec/1.2.38`）与 **1.2.40**（`/opt/atec/1.2.40`），均为网络启用（network-activated）
- 构建文件与源码分析材料已归档到兄弟目录 `atec-debug_1.2.38_build/`（不在交付目录内）。
- 镜像交付 tag 不含私有命名空间前缀；带前缀的本地 tag 由构建者本机决定（私有前缀不在交付件里写出）。

## 导入镜像

```bash
docker load -i atec-debug_1.2.38.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^atec-debug:1\.2\.38$' | head -1)
echo "$IMG"                                  # atec-debug:1.2.38
sha256sum atec-debug_1.2.38.tar              # 与 MANIFEST.json 的 image.tar_sha256 对照
```

## 启动

```bash
# 单容器：漏洞版 1.2.38 -> :80，修复版 1.2.40 -> :8080（各自独立多站点网络 + 数据库）
docker run -d --name atec-lab -p 127.0.0.1:19680:80 -p 127.0.0.1:19681:8080 atec-debug:1.2.38

# 等就绪（首次约 20–40 秒：mariadb initdb + 两份多站点 WordPress 安装）
for i in $(seq 1 60); do
  c=$(curl -s --noproxy '*' -H 'Host: 127.0.0.1' -o /dev/null -w '%{http_code}' \
          http://127.0.0.1:19680/site2/wp-login.php || true)
  [ "$c" = "200" ] && break; sleep 2
done
docker logs atec-lab 2>&1 | grep '^\[lab'
```

- 端口：上面是固定映射 `127.0.0.1:19680->80`（1.2.38 漏洞版）与 `127.0.0.1:19681->8080`（1.2.40 修复版）。
  若改用 `-P` 必须 `docker port atec-lab` 现查 —— 端口每次不同，PoC/报告里的 19680/19681 不再适用。
- **Host 头**：WordPress 多站点按 `HTTP_HOST` 匹配网络域名，且 `ms-settings.php` 只剥离 `:80`/`:443`；
  因此访问任意非 80 宿主端口时要带 `-H 'Host: 127.0.0.1'`（PoC 已自动带），TCP 仍连 `127.0.0.1:<宿主端口>`。
- 环境变量（可选）：`LAB_ADMIN_PASS`（super admin 密码）、`LAB_SUB_PASS`（子站管理员密码）。
- 站点与默认凭据（实验用弱口令）：
  - 两个网络各自：主站 `/`（标题 `Atec Debug Lab`）+ 子站 `/site2/`
  - 网络超级管理员 `admin` / `Admin-Passw0rd!2026`（`site_admins=[admin]`）
  - 子站 `/site2/` 管理员 `site2admin` / `Site2-Passw0rd!2026`（**不是** super admin，`is_super_admin()=false`）
  - 数据库 `wplab38`（1.2.38）/ `wplab40`（1.2.40），用户 `wp` / `wppass`（仅容器内 `127.0.0.1`）
- 数据持久化：数据库在容器内 `/var/lib/mysql`（镜像声明为 `VOLUME`）。**不挂卷删容器即丢数据**（重新自动安装）；
  同一容器重启复用已安装的库。
- 安全提示：容器内是**弱口令 + 可被 www-data 写入的 wp-config.php + 已激活的 atec Debug** 的实验环境，
  默认 `docker run -P` 会发布到宿主所有接口 —— **严禁暴露到公网/不可信网络**，仅在本机回环使用。

## 复现（PoC + 抓包）

```bash
export ATEC_CONTROL_TARGET=http://127.0.0.1:19681     # 1.2.40 修复版对照实例
python3 poc/cve-2026-149114.py --target http://127.0.0.1:19680

# 带抓包与 nonce 绑定的一体化验证（生成/覆盖 evidence/CVE-2026-149114.pcap 并回写 MANIFEST）
bash $KIT/scripts/repro-verify.sh poc/cve-2026-149114.py \
    --target http://127.0.0.1:19680 --cve CVE-2026-149114 \
    --project "$PWD" --capture-filter "tcp port 19680 or tcp port 19681" --iface lo \
    --update-manifest --force
```

PoC 末行 `REPRO_VERDICT: PASS ...`：子站管理员 `site2admin` 提交 `action=memlimit` 注入 payload →
未登录 `GET /site2/?x=id` 与 `GET /?x=whoami` 执行注入代码（`ATECMARK:uid=33(www-data)...` / `ATECMARK:www-data`）；
错误 nonce、无 `?x`、以及 1.2.40 修复版（子站管理员被 “Only a super admin …” 拒绝，super admin 被
“Invalid memory limit …” 拒绝）均无注入。详见 `REPORT-CVE-2026-149114.md`。

## 文件清单

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1）：镜像 digest、tar 校验和、CVE 条目、nonce、PCAP 绑定 |
| `REPORT-CVE-2026-149114.md` | 复现报告（结论 PASS） |
| `poc/cve-2026-149114.py` | 可独立运行的 PoC（含修复版对照组） |
| `evidence/CVE-2026-149114.pcap` | 540 帧真实抓包（`repro-verify.sh` 自动抓取/归档，nonce 绑定） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | pcap 校验和与抓包溯源 |
| `atec-debug_1.2.38.tar` | 镜像交付 tar（`docker load -i` 导入） |
