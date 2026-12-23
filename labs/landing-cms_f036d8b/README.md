# Landing-CMS f036d8b —— CVE-2026-156598 复现交付

本目录是交付根目录。包含一个基于 Landing-CMS 滚动发布 commit
`f036d8bfa3795e797ca4201f8ef7178fe9084568`（官方 PHP Web 应用，无数据库）的复现镜像
（`role=repro`，单容器内含 **受害版本** 与 **参考修复对照** 两个 Apache 监听）和一条漏洞的
复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156598`：内置 Responsive FileManager 9.12.1
  （`assets/vendor/responsive_filemanager_9.12.1/filemanager/`）**缺失认证**（CVSS 7.3 HIGH，
  CWE-287 / CWE-306）。`USE_ACCESS_KEYS=false`、`access_keys` 为空 → 匿名
  `GET dialog.php?lang=en_EN` 就写入 `$_SESSION['RF']['verify']="RESPONSIVEfilemanager"`；
  `execute.php`/`ajax_calls.php` 只认这个会话标记，于是匿名可 `create_file` 向 Web 可直接访问的
  `assets/_cms/uploads/tinymce/source/` 写任意 HTML/JS（同源持久化 XSS），也可用
  `ajax_calls.php?action=get_file&sub_action=preview&preview_mode=text&file=../..` 越界读
  上传目录与 DocumentRoot 之外的文本类文件
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156598.md`
- PoC：`poc/cve-2026-156598.py`
- 证据：`evidence/CVE-2026-156598.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156598-nvd-candidates.md`（本轮扩展检索 `NVD_SEARCH: OK found=5
  selected=0 channel=api+cveorg`：4 条候选均为其它产品而跳过，已选 0 条，详见报告 §9）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156598 | PASS | 157 | evidence/CVE-2026-156598.pcap | poc/cve-2026-156598.py | REPORT-CVE-2026-156598.md | Landing-CMS f036d8b RFM 9.12.1 missing auth: anonymous dialog.php gave PHPSESSID and RFM verify marker; execute.php?action=create_file wrote rfm-poc-RV-d82c654bdad31bb643b98b42.html to the web root upload dir, served 200 text/html with stored <script> carrying nonce RV-d82c654bdad31bb643b98b42; ajax_calls.php get_file preview traversed to /var/www/private/rfm-private.html outside DocumentRoot (secret RFM_PRIVATE_TRAVERSAL_SECRET_6b1e9c0d7a4f42d1); direct /private GET 404; control execute.php without dialog.php returned 'forbiden' and wrote nothing; fixed 18092 returned 403 on dialog/execute/ajax_calls |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum landing-cms_f036d8b.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i landing-cms_f036d8b.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | command grep ':f036d8b$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`landing-cms:f036d8b` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f landing_cms_cve156598 >/dev/null 2>&1 || true
docker run -d --name landing_cms_cve156598 \
    -p 127.0.0.1:18091:80 -p 127.0.0.1:18092:8082 \
    "$IMG"
# 等 Apache 就绪（约 1-2 秒）
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18091/index.php
```

（`run-app.sh` 用 `-itdP` 随机宿主端口；本交付的固定映射是 18091→80、18092→8082，仅绑定
回环 127.0.0.1，**不要暴露到公网/不可信网络**：该应用本身无管理员认证门，任何能访问到 18091 的人
都可匿名写站内文件。）

| 宿主端口（固定映射） | 容器端口 | 实例 | 角色 |
|---|---|---|---|
| 127.0.0.1:18091 | 80 | Landing-CMS f036d8b（`/var/www/html`，RFM 9.12.1 官方原样） | **受害目标** |
| 127.0.0.1:18092 | 8082 | 同检出 + 参考认证补丁（`/var/www/html-fixed`） | **修复对照** |

- 运行时：PHP 7.4.33（`php:7.4-apache` 镜像，mod_php + Apache 2.4，worker 用户 `www-data`）。
  RFM 9.12.1 在 PHP 8 下 `config/config.php:7` 的 `mb_http_input('UTF-8')` 会抛 ValueError 致命
  错误，Landing-CMS README 声明支持 PHP 5.2+/7.x，故环境固定 PHP 7.4。
- 上传目录 `assets/_cms/uploads/tinymce/source/`、`.../thumbs/` 按官方 README 设 0777。
- 8082 的修复对照是本项目自写的参考补丁（上游 HEAD 即 `f036d8b`，无官方修复）：5 个 RFM 入口
  （`dialog.php`/`execute.php`/`ajax_calls.php`/`upload.php`/`force_download.php`）统一要求
  `$_SESSION['CMS_ADMIN_AUTHENTICATED']`，否则 HTTP 403。
- 容器内 `/var/www/private/rfm-private.html`（DocumentRoot 之外、root:root 0644）是越界读诱饵，
  含标记 `RFM_PRIVATE_TRAVERSAL_SECRET_6b1e9c0d7a4f42d1`。

## 一键验证

```bash
# 跑 PoC（经 repro-verify 绑定 nonce + 抓包时使用 --capture-filter；见报告 §4）
python3 poc/cve-2026-156598.py --target http://127.0.0.1:18091 --fixed-target http://127.0.0.1:18092
# 末行应为：REPRO_VERDICT: PASS .
```

PoC 会做：未握手对照（直接 `execute.php` → `forbiden`、文件 404）→ 匿名 `dialog.php?lang=en_EN`
拿会话 → `create_file` 写含 nonce 的 `<script>` 到上传目录 → 匿名访问该文件确认 200
`text/html` 原样内容 → `ajax_calls.php` preview 越界读 DocumentRoot 外文件（直连 404 作对照）→
8082 修复对照全部 403。完整证据见 `REPORT-CVE-2026-156598.md` 与 pcap。

## 与公告的差异 / 边界

- issue #12 的 `robots.txt` 越界读示例按代码**不成立**（4 层解析到不存在的
  `/var/www/html/assets/robots.txt`；5 层到 `/var/www/html/robots.txt` 但 `txt` 不在可预览
  扩展名白名单）。越界读需目标扩展名在 `previewable_text_file_exts`（html/js/css/xml 等）内；
  本交付用 DocumentRoot 外的 `.html` 文件动态证明。
- Zip Slip（CWE-23）仅静态确认，未动态验证（镜像 PHP 7.4 未编译 `zip` 扩展）。
- 管理员 Cookie 无 HttpOnly 为静态确认，未做浏览器端到端 Cookie 外带。
- 详见 `REPORT-CVE-2026-156598.md` §7。
