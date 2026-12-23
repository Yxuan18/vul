# Pheditor 2.0.6 —— CVE-2026-97391 复现交付

本目录是交付根目录。包含一个基于官方 Pheditor `2.0.6` 单文件 PHP 的复现镜像（`role=repro`，单容器
内含 **受害 2.0.6** 与 **修复 2.0.7 对照** 两个 Apache 实例）和一条漏洞的复现三件套
（PoC / PCAP / 报告）：

- `CVE-2026-97391`（GHSA-g3hq-hphg-8fhh）：Pheditor 2.0.6 的 terminal 功能只做「命令前缀」白名单
  匹配且不校验参数，白名单内自带执行能力的二进制（`find -exec`、`php -r` 等）可用不含任何被拒元字符的
  参数执行任意命令，以 web server 用户（`www-data`）权限运行；2.0.7 修复（CVSS 3.1 8.8 HIGH，
  CWE-78 / CWE-88；修复 commit `f40f5070d5a171b65359bc87568734d31de498e1`）
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-97391.md`
- PoC：`poc/cve-2026-97391.py`
- 证据：`evidence/CVE-2026-97391.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-97391-nvd-candidates.md`（本轮扩展检索命中 6 条 Pheditor 相关
  CVE，全部是更旧版本的漏洞、与 2.0.6 版本不匹配而跳过，已选 0 条，见报告 §7）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-97391 | PASS | 136 | evidence/CVE-2026-97391.pcap | poc/cve-2026-97391.py | REPORT-CVE-2026-97391.md | Pheditor 2.0.6 terminal allowlist bypass via argument injection: 'find . -maxdepth 0 -exec sh -c 'id' {} +' returned uid=33(www-data) as www-data; 'find . -maxdepth 0 -exec echo RV-55aad53ee6bcc36ba5f1540c {} +' echoed the run nonce; 'php -r' also executes id; 2.0.7 control rejects both payloads while ls still works; negative controls: unauth 403, 'id' and 'ls; id' rejected |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum pheditor_2.0.6.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i pheditor_2.0.6.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | command grep ':2.0.6$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`pheditor:2.0.6` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f pheditor_cve97391 >/dev/null 2>&1 || true
docker run -d --name pheditor_cve97391 \
    -p 127.0.0.1:18081:80 -p 127.0.0.1:18082:8082 \
    "$IMG"
# 等 Apache 就绪（约 1-2 秒）
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18081/index.php
```

（`run-app.sh` 用 `-itdP` 随机宿主端口；本交付的固定映射是 18081→80、18082→8082。）

容器内两个 Apache 监听（同一个 mod_php worker，运行用户 `www-data`，uid=33）：

| 宿主端口（固定映射） | 容器端口 | 实例 | 角色 |
|---|---|---|---|
| 127.0.0.1:18081 | 80 | Pheditor **2.0.6**（`/var/www/html/index.php`） | **受害目标** |
| 127.0.0.1:18082 | 8082 | Pheditor **2.0.7**（`/var/www/html207/index.php`，官方修复版） | **修复版对照** |

- 登录口令（实验值，镜像内 `PASSWORD` 常量 = 其 sha512）：`Pheditor-Lab-2026`
  - 官方默认 `PASSWORD` 是 `sha512('admin')`，首次用 admin 登录会进「Change Password」表单；
    本镜像把常量设成了实验口令（模拟真实部署改过密码后的状态）。
- 两个版本只差官方源码本身（2.0.6 用前缀匹配 + `shell_exec`，2.0.7 用 `proc_open($argv)` + 精确
  二进制 + 危险参数黑名单）；`PERMISSIONS` 都是官方默认（含 `terminal`）。

## 一键验证

```bash
# 跑 PoC（经 repro-verify 绑定 nonce + 抓包时使用 --capture-port；见报告 §4）
python3 poc/cve-2026-97391.py --target http://127.0.0.1:18081
# 末行应为：REPRO_VERDICT: PASS ... 'find . -maxdepth 0 -exec sh -c 'id' {} +' returned uid=33(www-data) ...
```

PoC 会做：未登录 control（403）→ 2.0.6 登录 → 合法 `ls` → 否定对照（`id` / `ls; id` 被拒）→
触发（`find -exec`、nonce 回显、`php -r`、读 `/etc/passwd`）→ 2.0.7 对照（`ls` 正常、同载荷被拒）。
2.0.7 对照地址默认取目标端口 +1（`--control http://host:port` 可改）。

直接跑 PoC（不经 repro-verify）时 `REPRO_NONCE` 未设置，PoC 用占位串 `STANDALONE-NONCE`；
正式证据以 `repro-verify.sh` 的 `--capture-port 18081 --iface lo` 运行为准。

## 已知现象（不是镜像坏了）

- **PoC 开头等 1.0s、结尾等 1.5s**（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包留出
  排空缓冲的时间；抓包在 PoC 退出后立刻被 stop，最后几毫秒的包可能来不及读走。
- 2.0.6 的 `shell_exec` 只返回 stdout；`id .` 这类报错在 stderr（容器
  `/var/log/apache2/error.log`），不会出现在 JSON 响应里。
- 2.0.6 terminal 响应里的 `dir` 是命令最后一行（`pwd`），响应 JSON 的 `result` 是前面输出经
  `htmlspecialchars` 转义后的文本（`>` 会显示为 `&gt;`）。
- 登录失败会在 webroot 写 `.phedlog`（2.0.6/2.0.7 同逻辑）：**同一 IP 一天内累计 3 次失败登录会被
  封 24 小时**（`This IP address is blocked due to unsuccessful login attempts.`）。演练时别用错口令；
  被误封就 `docker rm -f pheditor_cve97391` 重建容器（或删容器内 `.phedlog`）。
- `docker logs pheditor_cve97391` 里的 `AH00558: Could not reliably determine the server's fully
  qualified domain name` 是 Apache 的无害告警（未设 `ServerName`）。
- 健康检查每 10s 请求一次 `127.0.0.1/index.php`（容器内），在访问日志里是 `127.0.0.1` 的 GET。

## 安全声明

- 该镜像是**故意包含 RCE 漏洞的靶场**：2.0.6 的 terminal 可被已登录用户用来执行任意命令（以
  `www-data` 身份），且攻击者拿到会话后仍然需要口令登录。实验口令是弱口令且写在本文档里。
  默认映射只绑 `127.0.0.1`；**严禁**改成 `0.0.0.0`/`-P` 发布到公网或不可信网络。
- 容器内 `www-data` 对 `/var/www/html*` 有写权限（Pheditor 是文件编辑器，正常部署如此）；
  RCE 后权限限于容器内 `www-data`，没有额外能力/特权。
- 做完实验请 `docker rm -f pheditor_cve97391`。

## 这个环境不展示什么（边界）

- 未测官方默认 `admin` 口令链（GHSA-p4h7-p9rj-2pq2）：镜像用实验口令，模拟部署改过密码的状态；
- 未测 `< 2.0.6` 的旧版元字符注入（其他 GHSA，2.0.6 已修）；
- 未测 `git -c`、`tar --checkpoint-action` 等其它白名单二进制的参数注入变体（只实测 `find -exec`、
  `php -r`）；
- 2.0.7 对照流量不在 pcap 内（抓包 filter 只覆盖 18081）；其结论来自 PoC 输出与容器日志；
- 未测 WAF/代理、`disable_functions` 加固部署。
- 完整边界与对照表见 `REPORT-CVE-2026-97391.md` §2、§6、§7。
