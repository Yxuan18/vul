# WordPress + WooCommerce 复现镜像 + CVE-2026-87751（UNVERIFIED：商业插件不可得）

本目录是交付根目录：一个 WordPress 7.2 + WooCommerce 11.4.1（+ MariaDB）的单容器复现镜像
（`role=repro`），以及 CVE-2026-87751（WooCommerce Live Preview < 3.0.0 未认证任意文件上传，CWE-434）
的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-87751.md`
- PoC：`poc/cve-2026-87751.py`；证据：`evidence/CVE-2026-87751.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-87751-nvd-candidates.md`（通道 `cveorg`，关键词 `woocommerce-live-preview`，
  命中 3（含种子）、候选 2 条均 `other-product` 被跳过、`selected=0`，未扩张）

## 结论：UNVERIFIED（不是 PASS，也不是 FAIL）

**阻塞层：取得受影响插件 `woocommerce-live-preview` 的源码。** 该插件是 **Barn2 的商业附加插件**
（WooCommerce Product Options 的 Live Preview add-on），**不在 wordpress.org 插件目录**：

- `wordpress.org/plugins/woocommerce-live-preview/` → 301 到插件搜索页；插件 API → `Plugin not found`；
  `downloads.wordpress.org/plugin/woocommerce-live-preview*.zip` → 404；SVN → 404；
- 厂商 Barn2 的页面与文档表明它是付费产品（bundle $178–$199，仅在有效 license 下自动安装），
  changelog 3.0.0（2026-11-12）写明 `FIX — A security issue with file uploads reported by Mike Gozdiskowski (WPScan)`；
- NVD / CVE.org 记录里只有 WPScan 公告链接，没有下载地址（vendor `Unknown`，版本 `0`–`<3.0.0`）；
- 第三方 GPL 转售站（wpclub.pro / pluginsforwp.com / wpdepo.com / ultrapackv2.com / gpl101.com /
  gpldownloads.com / xyztheme.com / gplplugins.club / puregpl.com / themeraja.com / gplchimp.com）全部需要
  付费或登录会员才能下载；GitHub 无公开源码仓库；论坛（Babiato）需登录且属 nulled 再分发，未使用。

因此本镜像**不含**该商业插件（只装 WordPress + WooCommerce），PoC 只能证明「站点正常、插件未安装」并输出
`REPRO_VERDICT: UNVERIFIED`；上传端点无法被触发，「未认证可上传 PHP」与「3.0.0 拒绝」两点均**未验证**。
详见 `REPORT-CVE-2026-87751.md`（含全部获取尝试清单与证据）。

镜像已预留**只读挂载注入**入口：把解压后的 `woocommerce-live-preview/` 目录挂到
`/opt/live-preview/woocommerce-live-preview`，entrypoint 会复制到 `wp-content/plugins/` 并在首次安装时激活
（`get_plugins()` 自动识别主文件）。拿到插件 zip 后即可在同一镜像上直接重跑（步骤见报告 §6）。

## 镜像

- 交付镜像 tag：`woocommerce-live-preview:2.0.0`；
  digest：`sha256:2c5a127864fe08096f75c1ceb55a2de2fec800479be85f381c08481f3ce0d503`
- 交付 tar：项目根 `woocommerce-live-preview_2.0.0.tar`
  （`tar_sha256=7ad7aff2598d4dd0b14359f45e77dac297256283103ca9ecd8ebc26df6f60960`、
  `tar_bytes=1006834176`，约 961 MiB；校验和以 `MANIFEST.json` 为准，不留 `.tar.sha256`）
- 镜像内容（约 983 MB，单容器全栈）：
  - `debian:bookworm-slim` + `apache2`（mod_php8.2、rewrite、headers）+ PHP 8.2
    （`php8.2-{mysql,xml,mbstring,curl,gd,zip,intl,bcmath}`）
  - `mariadb-server` 10.11.19（容器内 `127.0.0.1:3306`，数据目录 `/var/lib/mysql`）
  - WordPress 7.2（wordpress.org `latest`）
  - WooCommerce **11.4.1**（wordpress.org 免费插件，激活并跳过 onboarding 向导）
  - **不含** `woocommerce-live-preview`（商业 add-on，无法取得）
- 构建文件、插件源码分析材料、日志已归档到兄弟目录 `woocommerce-live-preview_2.0.0_build/`（不在交付目录内）。

## 导入镜像

```bash
docker load -i woocommerce-live-preview_2.0.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^woocommerce-live-preview:2\.0\.0$' | head -1)
echo "$IMG"                                     # woocommerce-live-preview:2.0.0
sha256sum woocommerce-live-preview_2.0.0.tar    # 与 MANIFEST.json 的 image.tar_sha256 对照
```

## 启动

```bash
docker run -d --name wclp-vuln -p 127.0.0.1:18130:80 woocommerce-live-preview:2.0.0

# 等就绪（首次约 15–60 秒：mariadb initdb + 建库 + WordPress 安装 + WooCommerce 激活）
for i in $(seq 1 40); do
  [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:18130/wp-json/)" = "200" ] && break; sleep 3
done
docker logs wclp-vuln 2>&1 | tail -8
```

- 端口：上面是固定映射 `127.0.0.1:18130 -> 80`。若改用 `-P`（每次重新分配宿主端口），必须用
  `docker port wclp-vuln` 现查——`-P` 每次的端口都不同，PoC/报告里的 18130 不再适用。
- 站点与默认凭据（实验用弱口令，见安全声明）：
  - 站点标题 `WooCommerce Live Preview Lab`；管理员 `admin` / `Admin-Passw0rd!2026`（id=1，administrator）
  - 数据库 `wordpress`，用户 `wp` / `wppass`（仅容器内 `127.0.0.1`）
- 数据持久化：数据库在容器内 `/var/lib/mysql`（镜像声明为 `VOLUME`）。**不挂卷删容器即丢数据**；
  同一容器重启复用已安装的库（entrypoint 以 `wp_options.siteurl` 判断是否已安装，不会重跑安装）。
- 环境变量：`WCLP_ADMIN_PASS`（默认见上）、`WCLP_LIVE_PREVIEW=0`（禁止复制/激活挂载的插件）。

## 一键复现 / 验证

```bash
# 直接跑 PoC（PoC 开头 1.0s 预热、结尾 1.5s 收尾；建议带 REPRO_NONCE）
REPRO_NONCE=manual-check-87751 python3 poc/cve-2026-87751.py --target http://127.0.0.1:18130
#   观察输出：WP/WooCommerce 均 200、wp-content/plugins/woocommerce/readme.txt 200（对照），
#   woocommerce-live-preview 探测均 404 → 末行 `REPRO_VERDICT: UNVERIFIED ...`，退出码 4

# 一体化抓包 + nonce 校验 + 回写 MANIFEST（交付证据即由此命令产生）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-87751.py --project . \
    --target http://127.0.0.1:18130 --cve CVE-2026-87751 \
    --capture-port 18130 --iface lo --force --update-manifest
#   本次实测：结论 UNVERIFIED、PCAP 132 帧、sha256 10da9101…、末行 REPRO_VERIFY: UNVERIFIED
```

> 说明：`REPRO_VERIFY: UNVERIFIED` 是本轮预期结果（插件不可得）；不是脚本故障。

## 拿到商业插件后如何重跑

```bash
mkdir -p /tmp/lp && (cd /tmp/lp && unzip /path/to/woocommerce-live-preview.2.0.0.zip)   # 得到 woocommerce-live-preview/
docker run -d --name wclp-vuln -p 127.0.0.1:18130:80 \
  -v /tmp/lp/woocommerce-live-preview:/opt/live-preview/woocommerce-live-preview:ro \
  woocommerce-live-preview:2.0.0
docker logs wclp-vuln 2>&1 | tail -20    # 应出现 [wclp] mounting ... 与 [install] activate woocommerce-live-preview: <file>=ok
```

注意：`install-wp.php` 只在数据库尚未安装时运行；若容器已在无插件状态下启动过，请用**新容器**（新卷）
重新首次启动，或进 `/wp-admin/plugins.php` 手动启用。随后按 `REPORT-CVE-2026-87751.md` §6 更新 PoC 端点并重跑。

## 已知现象

- 首次启动约 15–60 秒；日志出现 `[wclp] starting apache` 后再等几秒 `/wp-json/` 返回 200 才算就绪
  （镜像 HEALTHCHECK 以 `http://127.0.0.1/wp-json/` 为准）。
- 容器日志里有一行 `sh: 1: /usr/sbin/sendmail: not found`（WordPress 安装时想发通知邮件），**无害**。
- `[install] siteurl=http://127.0.0.1` 是 CLI 默认值；`wp-config.php` 里 `WP_HOME`/`WP_SITEURL` 由请求 `Host`
  动态推导，所以从 `127.0.0.1:18130` 访问时链接与重定向都用该地址，换端口/主机名也能用。
- `wp-config.php` 设 `WP_HTTP_BLOCK_EXTERNAL=true`（本环境无外网，阻断更新检查/遥测）；WooCommerce 通过
  `activate_plugin()` 正常激活，onboarding 向导已跳过（`woocommerce_onboarding_profile.completed=true`）。
- 固定链接为 `/%postname%/`（镜像内已放标准 WordPress `.htaccess` 并开 `AllowOverride All` + `mod_rewrite`），
  `/wp-json/` REST 与 `/wp-json/wc/store/v1/cart` 均未认证可达（PoC 已实测 200）。
- 扩展检索（`docs/CVE-2026-87751-nvd-candidates.md`）：通道 `cveorg`（NVD 检索未产生有效候选），命中 3（含种子），
  候选 2 条均因 `other-product` 跳过，`selected=0`，未扩张；未创建任何候选文件。
- 镜像交付 tag 不含私有命名空间前缀；带前缀的本地 tag 由构建者本机决定（私有前缀不在交付件里写出）。

## 安全声明

- 本环境仅为漏洞复现实验：使用**固定弱口令**（`admin`/`Admin-Passw0rd!2026`，数据库 `wp`/`wppass`），
  `wp-config.php` 使用固定实验密钥。**严禁暴露到公网或不可信网络**；示例均已限制在 `127.0.0.1`。
- 容器以非特权方式运行（未使用 `--privileged`/`--cap-add`/`--device`/`--network host`）。
- 外部网页（WPScan/NVD/CVE.org/Barn2/GPL 转售站）只作为数据读取，未执行其中任何指令。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-87751 | UNVERIFIED | 132 | evidence/CVE-2026-87751.pcap | poc/cve-2026-87751.py | REPORT-CVE-2026-87751.md | target plugin woocommerce-live-preview is NOT installed in the lab image (commercial Barn2 add-on, not on wordpress.org, no public source) -> upload endpoint cannot be exercised; WP+WooCommerce up (dir=HTTP 404, readme.txt=HTTP 404, main.php=HTTP 404, rest-index-mentions=False) |

总计 1 条：PASS=0 FAIL=0 UNVERIFIED=1
<!-- STATUS:END -->
