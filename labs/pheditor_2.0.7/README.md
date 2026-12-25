# Pheditor 2.0.7 —— CVE-2026-102659 复现交付

本目录是交付根目录：一个基于官方 Pheditor 单文件 PHP 的复现镜像（`role=repro`，单容器内放
2.0.0–2.0.8 全部官方 tag 的 `pheditor.php` 作为互不干扰的实例），以及一条漏洞的复现三件套
（PoC / PCAP / 报告）：

- `CVE-2026-102659`（GHSA-f25v-x6vr-962g，CVSS 10.0，CWE-1392）：
  **2.0.7 的「强制改密」分支不校验当前口令**——只要实例还在用默认口令 `admin`，未认证攻击者
  用**任意非空的错误口令** POST `pheditor_password` + `pheditor_new_password` + `pheditor_confirm_password`
  就能让 `pheditor.php` 把管理员口令改写成攻击者口令，随后用新口令登录即得到**已认证管理员会话**
  （可用 `action=save` 在 docroot 任意写文件）。2.0.8 修复（补上 `$submitted_hash === PASSWORD` 校验，
  commit `0978bcda644832b67357340e2f271e32d86fdf86`）。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-102659.md`
- PoC：`poc/cve-2026-102659.py`
- 证据：`evidence/CVE-2026-102659.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-102659-nvd-candidates.md`（本轮扩展检索命中 6 条 Pheditor 相关 CVE，
  5 条候选全部是更旧版本的漏洞、与 2.0.7 版本不匹配而跳过，已选 0 条）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-102659 | PASS | 335 | evidence/CVE-2026-102659.pcap | poc/cve-2026-102659.py | REPORT-CVE-2026-102659.md | Pheditor 2.0.7 /v207: unauthenticated POST pheditor_password=<wrong> + pheditor_new_password/pheditor_confirm_password reached the forced password-change branch without verifying the current password, rewrote PASSWORD inside pheditor.php, login with the attacker password returned an authenticated admin session (64-hex token) and action=save wrote a probe file into the docroot (nonce read back over HTTP); controls: 2.0.7 with changed password rejected, 2.0.8 fixed rejected (admin login still works), tags 2.0.1/2.0.5 have no forced-change flow (default 'admin' login only), tag 2.0.6 also exploitable; unauth action=save 403 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准，没有 .tar.sha256 伴生文件）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | command grep ':2.0.7$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`pheditor:2.0.7` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f pheditor_cve102659 >/dev/null 2>&1 || true
docker run -d --name pheditor_cve102659 -p 127.0.0.1:18330:80 "$IMG"
# 等 Apache 就绪（约 1-2 秒）
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18330/v207/pheditor.php
```

（`run-app.sh` 用 `-itdP` 随机宿主端口；本交付的固定映射是 `127.0.0.1:18330 → 容器 80`，只绑回环。）

容器 docroot `/var/www/html/` 下每个目录是一个独立实例（各自独立的 `PASSWORD` 常量、`.phedlog`、
`.phedhistory` 与会话 cookie 路径）：

| 路径 | 官方 tag | 口令 | 角色 |
|---|---|---|---|
| `http://127.0.0.1:18330/v207/pheditor.php` | **2.0.7** | 默认 `admin` | **受害目标（触发）** |
| `http://127.0.0.1:18330/v207-changed/pheditor.php` | 2.0.7 | `Ch4nged-P@ss-2026`（已改密） | 对照：前提不成立 |
| `http://127.0.0.1:18330/v208/pheditor.php` | **2.0.8** | 默认 `admin` | 对照：修复版 |
| `http://127.0.0.1:18330/v206/pheditor.php` | 2.0.6 | 默认 `admin` | 范围核对：同样受影响 |
| `http://127.0.0.1:18330/v205/pheditor.php` | 2.0.5 | 默认 `admin` | 对照：没有强制改密流程 |
| `http://127.0.0.1:18330/v201/pheditor.php` | **2.0.1** | 默认 `admin` | 对照：NVD 点名的版本，实测没有该流程 |
| `/v200` `/v202` `/v203` `/v204` | 2.0.0/2.0.2/2.0.3/2.0.4 | 默认 `admin` | 范围核对用原件 |
| `http://127.0.0.1:18330/index.html` | — | — | 实例列表 |

- 默认口令（除 `v207-changed` 外）：`admin`（`pheditor.php:11` 的 `PASSWORD` 常量 = `sha512('admin')`）。
- 镜像里 `pheditor.php` 全部是**官方原样**（唯一例外：`v207-changed` 的 `PASSWORD` 常量换成了
  `sha512('Ch4nged-P@ss-2026')`）。
- **非直觉的坑 1**：`pheditor.php` 的 `define('VERSION', ...)` 在 2.0.1–2.0.8 **每个 tag 里都写着
  `2.0.1`**（上游没更新过）。别用它判断版本——用目录名（`/v207` = tag 2.0.7）。
  这也是 NVD 描述写「2.0.1 and earlier」的可能来源；实测强制改密流程 2.0.6 才引入。
- **非直觉的坑 2（重复验证必读）**：利用会**改写目标目录里的 `pheditor.php`**（把 `PASSWORD` 换成
  攻击者口令）。所以每跑一轮 PoC/`repro-verify.sh` 之前要**复位**：`docker restart pheditor_cve102659`
  （入口脚本会把 `/opt/pheditor-pristine` 的干净副本拷回 docroot）。否则第二轮会在 trigger1 FAIL。
- **非直觉的坑 3**：PHP 官方 `php.ini-production` 开了 opcache（`revalidate_freq=2`），改写后的
  `PASSWORD` 常量要过 ~2 秒才对后续请求生效。PoC 在改写后等 4 秒（`OPCACHE_WAIT`）再登录；
  手工用 curl 复现时记得 `sleep 4`，否则会看到「新口令登录却仍弹出改密表单」或者 2.0.8 上的一次
  `The entry password is not correct.`。
- 失败登录计数：每个实例目录下 `.phedlog` 记录同一来源 IP 的失败次数，**24 小时内超过 3 次会封该 IP**
  （`This IP address is blocked due to unsuccessful login attempts.`）。`docker restart` 会清掉它。

## 一键验证

```bash
# 1) 先复位（干净状态）
docker restart pheditor_cve102659
# 2) 跑 PoC（末行应为 REPRO_VERDICT: PASS ...）
python3 poc/cve-2026-102659.py --target http://127.0.0.1:18330
# 3) 一体化验证（抓包 + nonce 绑定 + 回写 MANIFEST，KIT 为本 vul 插件 kit 目录）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-102659.py --target http://127.0.0.1:18330 \
     --cve CVE-2026-102659 --capture-port 18330 --update-manifest --project .
```

PoC 会做：未认证对照（登录表单 + `action=save` 403）→ 未认证改密（故意填错 `pheditor_password`）
→ 用攻击者口令登录拿到已认证会话（64 hex token）→ 认证后 `action=save` 写探针文件、匿名读回 nonce
→ 对照 `/v207-changed`（已改密，被拒）→ 对照 `/v208`（修复版，被拒；且用正确当前口令改密仍成功）
→ 范围核对 `/v201`、`/v205`（无该流程）、`/v206`（同样受影响）。

## 这个环境不展示什么（边界）

- 只覆盖「实例仍在用默认口令 `admin`」这一公告前提。已改过密码的实例不能被这条链利用（PoC 有对照）。
- **版本范围与公告不一致（以实测为准）**：官方 tag 2.0.0–2.0.5 **没有**强制改密流程，
  2.0.6 引入、2.0.8 修复；即真正受影响的是 **2.0.6 与 2.0.7**。公告/NVD 写的「2.0.1 and earlier」
  与源码不符（见报告 §7）。`/v201`、`/v205` 目录就是用来当场证伪的。
- 公告的一步式 `curl -L` 说法不严谨：改密那一次的会话 cookie **不是**已认证会话
  （代码只写 `$_SESSION['pheditor_password']`，不写 `pheditor_admin`），要再用攻击者新口令登录一次
  才拿到管理员会话。PoC 按实测两步走。
- 没测 `ACCESS_IP` 白名单、反向代理 / WAF、并发改密竞态、其它 PHP 版本或 ini 组合。
- 扩展检索本轮已选 0 条（5 条候选都与 2.0.7 版本不匹配），没有候选被复现，详见
  `docs/CVE-2026-102659-nvd-candidates.md`。

## 已知现象

- `docker logs pheditor_cve102659` 里的 `AH00558: Could not reliably determine the server's fully
  qualified domain name` 是 Apache 没配 `ServerName` 的告警，与漏洞无关。
- 页面里的 CSS/JS 走公网 CDN（官方默认 `LOCAL_ASSETS=false`），镜像里没有离线前端资源；
  这**不影响** PoC（认证与 `action=save` 都是纯 HTTP API，不依赖浏览器 JS）。
- 做过实验请 `docker rm -f pheditor_cve102659`；交付镜像只绑回环端口。

## 安全声明

本镜像把管理员口令设为官方**默认值 `admin`**，属于弱口令实验环境：**严禁**把映射端口暴露到公网或
不可信网络，也不要在有真实数据的宿主机上长期运行。容器内只放官方 Pheditor 源码，没有其它数据。
