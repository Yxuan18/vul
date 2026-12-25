# WooCommerce Multiple Email Recipients (WordPress 插件) 1.2.16 漏洞复现交付

WordPress 7.2 + WooCommerce 11.4.1 + **WooCommerce Multiple Email Recipients 1.2.16**（漏洞，端口 80）
与 **原厂 1.3.0**（修复对照，端口 8080）单容器最小复现环境，用于
**CVE-2026-144413**（未认证权限提升 / 账户接管，CVSS 3.1 9.1 CRITICAL，CWE-269）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-144413 | PASS | 328 | evidence/CVE-2026-144413.pcap | poc/cve-2026-144413.py | REPORT-CVE-2026-144413.md | unauth lost-pw POST _wmep_email_2 -> customer_reset_password To: 'admin@wmep.test, attacker@wmep.test' (key leaked) -> admin password reset -> login + /wp-admin/users.php 200; controls: fixed 1.3.0 no attacker mail, no-param no attacker mail |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付物

- 镜像：`woocommerce-multiple-email-recipients:1.2.16`（构建时命名为 `<image_prefix>/woocommerce-multiple-email-recipients:1.2.16`）
  - digest：`sha256:9ed642683b6449d57cc560b24008c854f444762dea8ae20976a0f3bb1f8eb959`
  - 导出 tar：`woocommerce-multiple-email-recipients_1.2.16.tar`（sha256/字节数登记在 `MANIFEST.json` 的 `image.tar_sha256`/`tar_bytes`；校验和以 MANIFEST 为准）
- PoC：`poc/cve-2026-144413.py`（末行 `REPRO_VERDICT: PASS ...`）
- 报告：`REPORT-CVE-2026-144413.md`
- 证据：`evidence/CVE-2026-144413.pcap`（328 帧，sha256 见 `evidence/SHA256SUMS`；`evidence/MAP.tsv` 记录抓包参数与 nonce）
- 扩展检索候选：`docs/CVE-2026-144413-nvd-candidates.md`（命中 1 = 种子自身，候选 0，已选 0）

## 导入与启动

```bash
docker load -i woocommerce-multiple-email-recipients_1.2.16.tar
# 容器 80 端口   = 漏洞版 1.2.16（DB wmep_vuln）
# 容器 8080 端口 = 原厂 1.3.0 修复对照（DB wmep_fixed）
docker run -d --name wmep-lab \
  -p 127.0.0.1:28080:80 -p 127.0.0.1:28081:8080 \
  woocommerce-multiple-email-recipients:1.2.16
```

首次启动自动拉起 MariaDB（数据目录烘在镜像里）与 Apache，约 15-25 秒就绪；
`curl --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28080/my-account/` 返回 200 即就绪。
停止并回到干净初始态：`docker rm -f wmep-lab`（再 `docker run` 数据即重置）。

- 端口：容器 80 → 宿主 28080（1.2.16 漏洞）；容器 8080 → 宿主 28081（1.3.0 修复对照）
- 站点 URL 由请求 `Host` 头派生（`wp-config.php`），任意宿主端口映射都可用（对照站点默认取 target 端口 +1）

## 默认凭据（仅限一次性实验容器）

- WordPress 管理员：`admin` / `Wmep-Admin-Passw0rd!2026`（`admin@wmep.test`，PoC 接管目标）
- 第二个管理员：`opsadmin` / `Wmep-Ops-Passw0rd!2026`（`opsadmin@wmep.test`，只用于「不带注入参数」对照）
- MariaDB：`wmep` / `WmepLabDb2026!`（DB `wmep_vuln` / `wmep_fixed`）

> **安全警告**：这是漏洞复现实验镜像，口令弱、明文 HTTP、且含实验用的读信接口
> `/_lab/mailbox.php`（无鉴权，返回捕获到的邮件原文）。**严禁**暴露到公网或不可信网络；
> 只在一次性本地/隔离环境里运行，用完 `docker rm -f` 删掉。不要在此镜像里放真实数据。

## 镜像里的实验专用改造（与真实站点的差异）

1. **漏洞版插件是「重构 1.2.16 行为」**：原厂 1.2.16 安装包无法从公开渠道取得
   （wordpress.org 没有该商业插件；公告 remediation 的 Dropbox 链接现在给的是 1.3.0）。
   漏洞侧 =
   原厂 1.3.0 按 1.3.0 changelog 与公告把「安全修复」回退（`src/Emails_Service.php` 去掉
   `is_new_account_request()` 门闸、`src/Fields_Manager.php` 读 `$_REQUEST`），版本号改为 1.2.16；
   插件目录内有 `RECONSTRUCTION-NOTES.md`。**对照站点是原样原厂 1.3.0**。详见报告 §7。
2. **许可**：插件 `Emails_Service` 是 `Premium_Service`，仅 license 有效才加载；镜像写入
   `barn2_plugin_license_220192 = {license:"WMEP-LAB-OVERRIDE", status:"active", override:true, …}`
   （barn2-lib 自带的 `override` 字段）。
3. **邮件捕获**：两站点 vhost 的 `php_admin_value sendmail_path` 分别指向
   `/usr/local/bin/wmep-mailcap` / `wmep-mailcap-fixed`，把 `wp_mail()` 交给 PHP `mail()` 的原始邮件
   落盘到 `/var/lib/wmep-lab/mail/{vuln,fixed}/*.eml`（本地替代生产 SMTP）。
4. **读信接口**：`/_lab/mailbox.php`（每个站点各一份，返回 JSON：`count` + 每封 `raw`），供 PoC 读
   攻击者收到的重置邮件。
5. **实验镜像不访问互联网**：`WP_HTTP_BLOCK_EXTERNAL=true`、`DISABLE_WP_CRON=true`；WordPress 与
   WooCommerce 版本固定为 7.2 / 11.4.1；pretty permalinks 已开启（`/my-account/lost-password/` 端点）。

## 预置数据

- 两个独立站点：`/var/www/html`（DB `wmep_vuln`，插件 1.2.16 重构）与 `/var/www/html-fixed`
  （DB `wmep_fixed`，插件 1.3.0）。
- WooCommerce 标准页面已建（my-account 页 id=8），`woocommerce_coming_soon=no`（站点不再「即将上线」门禁）。
- 插件 `customer_reset_password` 的「Additional recipients」开关为默认 `yes`
  （构建日志实测 `multiple_email_recipients_enabled=yes`）。
- 两个管理员账号名下都没有 `_wmep_email_*` usermeta（攻击走 request 回退分支）。

## 验证方式

```bash
# PoC 直跑（漏洞 1.2.16 在 28080；对照 1.3.0 默认取 target 端口 +1）
REPRO_NONCE=manual-run-0001 python3 poc/cve-2026-144413.py --target http://127.0.0.1:28080

# 验证器一体化抓包 + nonce 绑定 + 回写 MANIFEST（本交付采用的方式）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-144413.py \
  --target http://127.0.0.1:28080 --cve CVE-2026-144413 \
  --capture-port 28080 --update-manifest

# 交付门禁
bash "$KIT/scripts/clean-delivery.sh" .
```

PoC 每跑一次都会把漏洞站点 `admin` 的密码改成随机新密码（这就是「账户接管」判据）；要回到初始口令就
`docker rm -f wmep-lab` 后重新 `docker run`。

## 目录

- `poc/cve-2026-144413.py` —— 未认证接管链 PoC（抓 nonce → 注入 `_wmep_email_2` → 读攻击者邮件拿 key →
  改 admin 密码 → 以 admin 登录访问 `/wp-admin/users.php`；含 3 个对照）
- `REPORT-CVE-2026-144413.md` —— 复现报告（含 pcap 逐流表与边界说明）
- `evidence/` —— `CVE-2026-144413.pcap`、`SHA256SUMS`、`MAP.tsv`
- `docs/CVE-2026-144413-nvd-candidates.md` —— NVD/CVE.org 关键词扩展候选文档
- `MANIFEST.json` —— 交付契约（schema=1）
