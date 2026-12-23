# ArticleCMS（commit 2b548eec）—— CVE-2026-156341 复现交付

本目录是交付根目录。包含一个基于开源项目 woider/ArticleCMS（commit
`2b548eecb82e7e902aea445e377c204a9a36dba2`）的复现镜像（`role=repro`，单容器内含
**漏洞版**与**修复对照版**两个 Apache 站点）以及一条漏洞的复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156341`：`application/admin/controller/Ajax.php::ajaxUploadImage()`
  （路由 `POST /ajax_upload_image`）没有登录校验、只检查大小与 finfo MIME（`image/jpeg`），
  客户端文件名后缀被保留（`.php` 不在 ThinkPHP 严格图片校验名单里），文件落到
  `public/image/<Ymd>/<md5(microtime(true))>.php`，随后 `Image::open()` 重编码失败被 `catch`
  吞掉但文件不删 —— 匿名上传即可在 web 根写 PHP 并以 `www-data` 执行（CWE-434 / CWE-306，
  CVSS 7.3 HIGH；上游 issue #10）
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156341.md`
- PoC：`poc/cve-2026-156341.py`
- 证据：`evidence/CVE-2026-156341.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156341-nvd-candidates.md`（关键词 `articlecms`，通道 `api+cveorg`，命中 5 条、候选 4 条全部因 `other-product` 跳过，已选 0 条 —— 未扩张出可复现候选）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156341 | PASS | 9732 | evidence/CVE-2026-156341.pcap | poc/cve-2026-156341.py | REPORT-CVE-2026-156341.md | unauthenticated JPEG-magic poc.php upload to /ajax_upload_image stored public/image/<Ymd>/<md5(microtime(true))>.php and executed as www-data (id => uid=33(www-data), nonce echoed by the command); fixed control rejects the same upload ('请先登录') and writes nothing; plain-PHP negative control rejected |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum articlecms-2b548eec.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i articlecms-2b548eec.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | command grep ':2b548eec$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`articlecms:2b548eec` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f articlecms-repro >/dev/null 2>&1 || true
docker run -d --name articlecms-repro \
    -p 127.0.0.1:18081:80 -p 127.0.0.1:18082:8082 \
    "$IMG"
# 等就绪（Apache 约 1-2 秒；MariaDB 初始化约 2-5 秒）
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/login
```

（`run-app.sh` 用 `-itdP` 随机宿主端口，每次重新分配；本交付验证用的固定映射是
18081→80、18082→8082。PoC 的 `--control` 默认取 `--target` 端口 +1，用随机端口时需显式传
`--control http://127.0.0.1:<控制端口>`。）

容器内两个 Apache 监听（同一个 mod_php worker，运行用户 `www-data`，uid=33）：

| 宿主端口（固定映射） | 容器端口 | 实例 | 角色 |
|---|---|---|---|
| 127.0.0.1:18081 | 80 | ArticleCMS `2b548eec`（`/var/www/articlecms`） | **受害目标** |
| 127.0.0.1:18082 | 8082 | ArticleCMS 修复对照（`/var/www/articlecms_fixed`） | **修复版对照** |

- 应用默认凭据（上游 README）：后台 `root` / `root`（`cms_struct.sql` 里 `user` 表 root 的
  `sha1('root')`），后台入口 `/login`（GET）、`/login/check`（POST）；前台 `/`。
- 数据库：容器内 MariaDB，库 `cms`，应用连接用 `cms` / `cms`（`application/database.php` 已按此
  配置，镜像内 entrypoint 首次启动时导入 `cms_struct.sql`）。本漏洞的利用路径不访问数据库。
- 修复对照版与漏洞版是同一份源码，只差 `ajaxUploadImage()`（diff 见 `REPORT-CVE-2026-156341.md`
  §3 与构建材料 `docker/Ajax.fixed.php`）：新增 `\think\Session::has('admin')` 登录校验
  （返回 `{"success":false,"message":"请先登录"}`）与 `'ext' => 'jpg,jpeg'` 后缀白名单。
- 运行时：Debian bullseye-slim + Apache 2.4 + PHP 7.4（mod_php）+ MariaDB 10.5。
  **ThinkPHP 5.0.3 用到 PHP 8 已移除的 `each()`，不能直接用 PHP 8 镜像。**

## 一键验证

```bash
# 单独跑 PoC（不抓包；本轮正式证据由 repro-verify.sh 抓包生成）
python3 poc/cve-2026-156341.py --target http://127.0.0.1:18081
# 末行应为：REPRO_VERDICT: PASS ... uid=33(www-data) ... fixed control rejects ...
```

PoC 会做：基线合法 JPEG 上传（确认 `md5(microtime(true))` 命名模型）→ 修复对照匿名 `.php`
上传（被拒 `请先登录` + 候选扫描无命中）→ 漏洞版匿名 JPEG 签名 `.php` 上传 → 按请求时间窗枚举
`md5(microtime(true)).php` 候选 → 命中后执行 `id; echo <nonce>` 与 `cat /etc/hostname` →
负对照（纯 PHP 无 JPEG 签名被 MIME 校验拒绝）。修复对照地址默认取目标端口 +1（`--control` 可改）。

直接用 repro-verify 重放并抓包（证据绑定 nonce）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156341.py \
  --target http://127.0.0.1:18081 --cve CVE-2026-156341 \
  --capture-filter "tcp and (port 18081 or port 18082)" --iface lo \
  --update-manifest --force --timeout 120
```

> 说明：`--capture-filter`/`--capture-port` 与 `--iface lo` 由本机环境决定；抓包覆盖 18081/18082
> 两个循环接口流量，PCAP 约 52 MB（约 9.7k 帧，主要是候选文件名枚举请求）。

## 已知现象（不是镜像坏了）

- **PoC 开头等 1.0s、结尾等 1.5s**（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包
  留出排空缓冲的时间。
- 漏洞版上传 `poc.php` 的响应是 **HTTP 200 空响应体**（`Image::open()` 抛异常后 `return null`），
  文件此时已经写入 web 根；这是正常现象，不是镜像坏了。
- 命中文件名依赖客户端与目标时钟一致：PoC 用请求前后时间 `[t0-0.05, t1+0.05]`（约 1000 个候选，
  `POC_ENUM_MARGIN` 可调），找不到会自动加宽再试（`POC_ENUM_BROAD_MARGIN`）。同机（同内核时钟）
  下窗口约 0.1 s；跨主机远程利用时需按目标时钟差放宽（issue #10 估算 10^4 候选/秒）。
- 候选枚举会打大量请求（每次约 1000 个 GET，404 页面约 5-10 KB），所以 pcap 体积偏大（~52 MB）。
- `docker logs` 里 MariaDB 启动阶段的 `AH00558: Could not reliably determine the server's fully
  qualified domain name` 是 Apache 无害告警；MariaDB 首次初始化日志在容器 `/var/log/mariadb.log`。
- 健康检查每 10s 请求容器内 `/login`，访问日志里是 `127.0.0.1` 的 GET。
- MariaDB 若在你的环境启动失败，容器仍会运行 Apache，`/login` 与漏洞利用路径不受影响；只有 `/`
  首页与后台登录会查库报错（本漏洞不依赖数据库）。

## 安全声明

- 该镜像是**故意包含漏洞的靶场**：无需任何凭据即可向 web 根上传并执行 PHP（以 `www-data` 身份）。
  默认映射只绑 `127.0.0.1`；**严禁**改成 `0.0.0.0` 或 `-P` 发布到公网/不可信网络。
- 默认凭据是弱口令（后台 `root/root`；数据库 `cms/cms`）且写在本文档里；仅用于隔离实验。
- 容器内 `www-data` 对 `/var/www/articlecms/runtime` 与 `public/image` 有写权限（上传目录正常
  部署如此）；RCE 后权限限于容器内 `www-data`，没有额外能力/特权（无 `--privileged`/`--cap-add`/
  `--device`，无 host 网络）。
- 做完实验请 `docker rm -f articlecms-repro`。

## 这个环境不展示什么（边界）

- 修复对照只验证了匿名上传被登录校验拦截；未建登录会话去验证 `ext => 'jpg,jpeg'` 白名单分支；
- 只测 PHP 7.4 + Apache mod_php；未测 PHP 5.x/8.x、nginx/php-fpm、Windows/IIS；
- 未测公告提到的磁盘填充（无速率限制）影响，也未测大文件、并发；
- 未测跨主机的文件名枚举耗时/成功率（本机同内核时钟，窗口约 0.1 s）；
- `.htaccess` 重写依赖 Apache `AllowOverride All`（镜像已配置）；nginx 部署需另配伪静态；
- 完整边界与对照表见 `REPORT-CVE-2026-156341.md` §2、§6、§7。
