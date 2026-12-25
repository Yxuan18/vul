# Kodbox 1.70.03 漏洞复现环境 —— CVE-2026-158243

本目录是 **CVE-2026-158243**（Kodbox < 1.71.04 `KodSSO::checkToken()` Host 头伪造认证绕过 → 内置 Adminer）
的可复现 Docker 环境与证据交付。详细结论、PCAP 逐流摘要与边界见 `REPORT-CVE-2026-158243.md`。

镜像里同时跑两个 kodbox 实例（同一份 PHP 配置）：

| 宿主机端口 | 容器端口 | 实例 | 角色 |
|---|---|---|---|
| 18170 | 80 | Kodbox **1.70.03** | 受影响（漏洞复现目标） |
| 18171 | 8080 | Kodbox **1.71.04** | 修复版对照（公告称已修复的版本） |

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 digest、tar 校验和、CVE 条目、nonce、PCAP 绑定）
- `REPORT-CVE-2026-158243.md` —— 复现报告（结论：**PASS**）
- `poc/cve-2026-158243.py` —— PoC（自带攻击者 JSON 服务器；末行 `REPRO_VERDICT: PASS ...`）
- `evidence/CVE-2026-158243.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 抓包证据与校验
- `docs/CVE-2026-158243-nvd-candidates.md` —— 单跳扩展检索（NVD + CVE.org）候选文档（本次 0 条入选）
- 顶层 `*.tar` —— 导出镜像（`MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为校验和）

## 导入与校验

```bash
# 镜像 tar（校验和以 MANIFEST.json 的 image.tar_sha256 为准）
sha256sum *.tar          # 与 MANIFEST.json 的 image.tar_sha256 比对
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'kodbox:1\.70\.03$' | head -1)
docker image inspect --format '{{.Id}}' "$IMG"     # = MANIFEST.json image.digest
```

## 一键启动

```bash
docker run -d --name kodbox-repro -p 18170:80 -p 18171:8080 "$IMG"
# 若想用随机宿主端口（每次不同），改用 -P，然后用 docker port 查映射：
#   docker run -d --name kodbox-repro -P "$IMG" && docker port kodbox-repro
docker port kodbox-repro          # 80/tcp -> 0.0.0.0:18170, 8080/tcp -> 0.0.0.0:18171
```

就绪检查（两个实例都应返回 `200` 且 `<title>kodbox - Powered by kodbox</title>`）：

```bash
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18170/
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18171/
```

## 一键验证（漏洞复现）

```bash
python3 poc/cve-2026-158243.py --target 127.0.0.1:18170
# 末行应为：REPRO_VERDICT: PASS ...
```

如需带抓包 + nonce 绑定 + 回写 MANIFEST（需要 kit 的 repro-verify.sh）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-158243.py \
     --target 127.0.0.1:18170 --cve CVE-2026-158243 \
     --capture-filter "tcp port 18170 or tcp port 18171 or tcp port 18999" \
     --project . --update-manifest
```

PoC 会在宿主 **0.0.0.0:18999** 起一个临时 HTTP 服务器（攻击者 JSON 服务器），容器通过 docker0 网关
**172.17.0.1** 访问它。若宿主网关不同，加 `--attacker-host <容器可达的宿主 IP>`；端口被占用时加
`--attacker-port <其它端口>`（并同步调整 `--capture-filter`）。
默认读取的 kodbox 数据库文件：`/var/www/html/data/system/y8BdTPF658HX.php`（可用 `--db` 覆盖）。

PoC 依次验证：对照（无输入 / 有无效 token 但不伪造头，均进不了 Adminer）→ `X-Forwarded-Host`
指向攻击者服务器（kodbox 回连 `apiCheckToken`、接受伪造管理员 JSON、签发 `kodTokenApi-*` cookie）→
带 cookie 重放得到 Adminer 界面（200）→ Adminer 任意口令登录列出 sqlite 库表 →
`Host` 头变体同样成功 → 1.71.04 实例被挡（302 登录页、无回连、无 cookie）。

## 默认凭据与配置

- Kodbox 已安装（sqlite3），管理员账号 `admin`；kodbox 正常登录口令与本次复现无关（漏洞无需任何凭据）。
- 内置 Adminer（`/plugins/adminer/adminer/index.php`）的插件代码 `login($login,$password){return true;}`
  接受**任意**用户名口令；sqlite 驱动需把口令留空。
- PHP 配置：`/usr/local/etc/php/conf.d/zz-repro.ini` → `disable_functions=shell_exec`（两个实例共用）。
- 1.71.04 实例：`/var/www/html171`，Apache `/etc/apache2/conf-enabled/kodbox171.conf`（`Listen 8080`）。

## 已知现象（不是坏了）

- 无伪造头的请求若带 `kodTokenApi` 参数，18170 上会返回 `200` 且 body 为空（容器内 `file_get_contents`
  访问宿主映射端口失败）；这不是通过，没有 cookie、没有 Adminer 页面。
- 1.71.04 实例对同样的伪造头请求返回 `302`（跳登录页）——这是修复生效的表现。
- 容器启动时 Apache 会打印 `AH00558: Could not reliably determine the server's fully qualified domain name`，无害。
- 多次运行 PoC 会在 kodbox 的 `data/temp/_cache/` 留下 `cache_api_*.php` 缓存文件，不影响后续运行
  （每次 nonce 不同 → token 不同 → 缓存键不同）。

## 安全声明

- 这是**故意脆弱**的复现环境（认证绕过 + 数据库管理界面暴露），默认口令/配置很弱，
  **严禁暴露到公网或不可信网络**，只在隔离的实验网络/本机回环使用。
- 容器用完请 `docker rm -f kodbox-repro`；不要把它当生产环境。

## 这个环境不展示什么（边界）

- 本环境按公告/原始 issue 的前提把 PHP 的 `shell_exec` 禁用（`disable_functions=shell_exec`，共享主机/NAS
  常见配置）。在默认 PHP 镜像（`shell_exec` 可用）下我们实测发现：**1.70.03 与 1.71.04 都能被同样的
  Host 头绕过**（无效 token 的本地 CLI 输出是 `[error]:[API LOGIN]`、不以 `{` 开头，`checkToken()`
  仍会回退到 `file_get_contents($host.'?'.$uri)`）。1.71.04 的修复只覆盖“`shell_exec` 不可用 → 直接
  return false”这条路径（另加 `../` 守卫与 `host()` 去除空白）。该差异以实测为准，详见复现报告 §7。
- 只覆盖 `X-Forwarded-Host` 与 `Host` 两种头（未单独断言 `X-Forwarded-Server`，代码走同一 `host()` 分支）。
- 只验证到 Adminer 列出数据库表（读库级），未演练写数据/进一步提权。
- 仅 sqlite3 部署；未覆盖 MySQL 等其他 kodbox 部署形态。
- 扩展检索（NVD + CVE.org，关键词 `kodbox`）命中 29 条、入选 0 条（14 条版本不匹配、13 条其它产品、
  1 条 AV 非网络），因此没有额外的候选 CVE 复现；见 `docs/CVE-2026-158243-nvd-candidates.md`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158243 | PASS | 209 | evidence/CVE-2026-158243.pcap | poc/cve-2026-158243.py | REPORT-CVE-2026-158243.md | Kodbox 18170 未认证伪造 X-Forwarded-Host 指向攻击者 172.17.0.1:18999，KodSSO 回连 apiCheckToken 接受伪造管理员 JSON -> Set-Cookie 凭据 -> Adminer 界面 200 -> 读 sqlite 库表（回连 4 次）；对照被拒 302；修复实例 18171 被挡 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
