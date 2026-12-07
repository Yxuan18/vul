# 交付说明 — CVE-2026-142691 / Dolibarr WebDAV 未认证文件写入

## 镜像

| 镜像 | 状态 |
|---|---|
| `yixuan/dolibarr:24.0.4` | 有漏洞（24.0.4 是最新发布版，修复尚未进发布） |

单容器：MariaDB + Apache + Dolibarr，`docker run -itdP` 即用。
从官方 24.0.4 发布 tarball 构建，只有 `DOLI_VERSION` 一个版本变量。

**修复版镜像没有构建**（用户决定跳过）。修复分析基于已发布 diff，
漏洞侧已端到端验证并附抓包。

## tar 包 + 校验

```bash
sha256sum -c yixuan-dolibarr-24.0.4.tar.sha256
docker load -i yixuan-dolibarr-24.0.4.tar
```

| tar | 大小 | sha256 |
|---|---|---|
| `yixuan-dolibarr-24.0.4.tar` | 1.5 GB | `cfcbd23aed121f1dc58d8a0766b9a12fc07e564806d3fd4f471aae0861a5764f` |

由 `export-image.sh` 导出，含 `docker load` 回环验证；导出后独立再跑
`sha256sum -c`，OK。

## 验证记录（实测，非"构建成功即交付"）

| 项 | 结果 |
|---|---|
| `verify-image.sh --port 80 --wait 75 --path /` | HTTP 200，7760 B，标题 `Login @ 24.0.4`，✓ 通过 |
| 首页 | HTTP 200 |
| 安装（CLI 装，不走网页向导） | 通过，275 张表，`install.lock` 正确 |
| admin 凭据（DAV 校验） | `-u admin:adminpass` → 200；无凭据 → 401 |
| `poc.py --expect vulnerable`（全新容器） | 8 行全 OK，退出码 **0** |
| 反向：`--expect fixed` 打漏洞版 | 3 行 MISMATCH，退出码 **1** |
| pcap | 74 帧；两条 MOVE 的 `Destination` header 均可从包中读出 |
| COPY | 单独验证：public→private 201，文件落地，内容正确 |

## 关键实测结论

### 1. 这是两个能力，不是一个

公告混在一起写，实测必须分开：

| | 需要点段？ | 可达 | 认证 |
|---|---|---|---|
| **A** DAV 树内跨目录 MOVE | **不需要** | `private/`、`temp/`、`ecm/` | 绕过 |
| **B** 逃出 DAV 根 | 需要 | 任何 www-data 可写路径 | 绕过 |

A 更值得警惕：不带任何编码技巧，只要 `Destination` 指向兄弟目录就能落文件。
只测 `%2e%2e` 会漏掉它。

### 2. 请求路径不能作为向量，`Destination` header 才是

Apache 在 PHP 之前就归一化了请求路径。URL 里带 `%2e%2e` 到 PHP 时已被折叠，
不再匹配 `public` 判断，返回 401。`Destination` header 不经 Apache 归一化，
原样进 Sabre，穿越在那里发生。

两个坑：
- `curl` 默认也归一化点段，必须 `--path-as-is`，否则测的是折叠后的 URL。
- 只测请求路径的人会误判"已修复"。

我在开发中先踩了 `curl` 这个坑，得到过一批假结果，已作废重测。

### 3. RCE 在默认权限下不成立

公告的落点是种 PHP 实现 RCE。**厂商镜像的默认权限下不可达，本实验不声称。**

镜像以 `chmod -R u-w /var/www/html` 收尾，实测 `/var/www/html` 下
**可写目录数为 0**，Web 进程是 `www-data`。所以无论 DAV 层放行什么，
都写不进 webroot。

开发中把 webroot 临时放开后，完整链确实跑通了
（`GET /shell2.php` → `RCE-OK-www-data`）。那证明的是"链条成立"，
不是"shipped 镜像可打"，报告里就是这么写的。

文件**写入**是真的，未认证，可达 `www-data` 能写的任何地方
（`/var/tmp`、documents 卷、同主机其他应用的可写目录）。要转成执行，
还需要一个既可写又被执行的路径——默认镜像故意没给这个。

### 4. 没有可用于测试的修复版发布

24.0.4 发布于 2026-11-25，修复 PR #43743 于 2026-12-01 合并。
所以公告的 `8.0.0 … 24.0.4` 确实包含最新发布版，这不是"老软件"问题。
已用 24.0.4 tag 的 `fileserver.php` 与公告引用 blob（`4865620`）逐字节比对，
完全相同。

## 没做到的 / 未验证

- **修复版镜像未构建**。修复是从已发布 diff 读出来的，不是实验隔离出来的。
  `poc.py --expect fixed` 已实现，但没有可测的成品。
- **RCE 未在默认权限下复现**（见上）。
- **`DAV_ALLOW_PUBLIC_DIR=1` 是本实验开的**。它默认关闭，是厂商向量里的
  `AT:P` 前提。开了才有的可复现性，报告里明确写了这一条。
- **ECM 目录未测**。DAV 模块还能暴露 `ecm/`，本实验只开了 public。

## 环境注意

- 访问宿主机映射端口必须 `--noproxy '*'`（本机有全局代理）。
- 首次启动要装库，约 60 秒，等日志出现 `[entrypoint] starting apache`。
- `-P` 每次重建端口都会变，用 `docker port` 现查。
- `DOLI_URL_ROOT` 要与实际访问地址一致，否则生成的链接指向错主机。
- `/var/lib/mysql` 和 `/var/www/documents` 是匿名卷，`docker rm` 重建会拿新卷，
  不会残留上一次的数据。

## 第二个漏洞（同一镜像）：hashp 未认证文件读取

这个**不在 NVD 那 190 条里**，因为它是**回移缺失**：修复（PR #44033）只进了
`develop`，24.0 分支没拿到，所以 24.0.4 仍然可打。

`document.php` 用 `isset($_GET["hashp"])` 就定义 `NOLOGIN`，之后又用
`GETPOST('hashp','aZ09')` 把同一个参数清成空串。于是 `hashp=%21` 让页面以匿名
身份运行，而 `$hashp` 是空的，无条件放行读的 modulepart 直接吐文件。

| 项 | 结果 |
|---|---|
| `poc_hashp.py --expect vulnerable` | 6 行全 OK，退出码 **0** |
| `poc_hashp.py --expect fixed`（已打 #44033） | 6 行全 OK，退出码 **0** |
| 反向：`--expect fixed` 打漏洞版 | 3 行 MISMATCH，退出码 **1** |
| 反向：`--expect vulnerable` 打修复版 | 3 行 MISMATCH，退出码 **1** |
| pcap | 50 帧；frame 16 = 登录页（对照），frame 26 = `POC-SENTINEL-abc123`（泄露） |

**影响范围：仅 documents 目录内。** `..` 会被归一化掉，
`file=../../../../etc/passwd` 返回"不存在"，PoC 把它作为对照行断言。
实测可读：`mycompany`、`companylogo`、`users/0/`。

**不能和 DAV 漏洞串成链。** DAV 写入 `dav/private/`，而 hashp 只能读各自
modulepart 映射的目录，`modulepart=dav` 直接 Access denied——已实测。

**`fckeditor` 没有复现成功**：它虽然在 `files.lib.php:4003` 的无条件列表里，
但请求返回"文件不存在"，有更早的检查拦住了。报告里明确标为未复现，不算数。


## 需认证方向的三条（结论：1 条成立，2 条不成立）

详细见 `report/post-24.0.4-fixes.md`。这三条都是 24.0.4 之后 master 上的修复，
但**只有一条是安全漏洞**：

| commit | 是不是漏洞 | 实测 |
|---|---|---|
| `bfaef2fc` | **是**——未认证信息泄露 | 公开支付页吐出完整 SQL + 错误码 + 管理员邮箱 |
| `54cfb372` | **不是**——功能失效 | admin 和普通用户**都** 403；对照 `/users` 正常 |
| `def12f0e` | **不是**——失败即拒绝 | `'tasks'` 查不存在的表，SQL 失败 `return false` |

### bfaef2fc 的边界（必须写清，否则夸大一个量级）

- **需要合法 securekey**：`sha1(md5(PAYMENT_SECURITY_TOKEN + source + ref))`，
  token 安装时随机生成，猜不到。`PAYMENT_SECURITY_ACCEPT_ANY_TOKEN` 默认关闭。
- **真实路径是过期链接**：支付链接发给客户，客户重开一个已删除订单的链接时
  看到 SQL 转储。这是对不受信方的内部信息泄露，不是"未认证读数据库"。
- **不是注入**：`ref` 进了 SQL 但被转义，实测 `ref=' OR '1'='1` 变成
  `c.ref = \' OR \'1\'=\'1\'`。
- 无 CVE，厂商按 bug 处理。

### 环境前提（复现的人会踩）

- API 模块默认关闭，`/api/index.php/*` 返回 **200 但 body 是 Module Api must be enabled**
- `login` API 默认禁用，要用 `DOLAPIKEY`
- `/webhooks`（复数）是 501，正确路由是 `/webhook`
- **直接往 llx_const 写 `MAIN_MODULE_*` 不会注册权限**，必须用 `activateModule()`；
  这一条让 webhook 的测试结果一度看起来很奇怪
- 支付页需要至少一个在线支付模块，否则在第 400 行就退出，够不到漏洞代码

## 目录

```
README.md                           面向使用者：怎么起、怎么验、边界在哪
DELIVERY.md                         本文件：交付清单与实测记录
poc/poc.py                          CVE-2026-142691，--expect vulnerable|fixed
poc/poc_hashp.py                    hashp 文件读取，--expect vulnerable|fixed
report/CVE-2026-142691.md           DAV 源码分析 + 行号定位 + 实测偏差
report/Dolibarr-24.0.4-hashp.md     hashp 分析 + 回移历史
report/post-24.0.4-fixes.md         三条后续修复的判定（1 成立 2 不成立）
captures/CVE-2026-142691-*.pcap     74 帧，含两条穿越 MOVE 的 Destination
captures/Dolibarr-24.0.4-hashp-read.pcap  50 帧，登录页 vs 泄露文件
captures/poc-run-vulnerable.txt     PoC 输出
captures/poc-hashp-run.txt          PoC 输出
docker/                             镜像定义（DOLI_VERSION 是唯一版本变量）
docker/fix_44033.diff               验证修复时用的上游补丁
```

镜像与 tar 在实验环境，不在 `captures/` 所在目录。
