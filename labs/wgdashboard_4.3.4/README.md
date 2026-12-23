# WGDashboard 4.3.4 —— 复现镜像 + CVE-2026-156555 / CVE-2026-156557 复现交付

本目录是交付根目录：一个 WGDashboard **4.3.4** 复现镜像（`role=repro`，gunicorn 上游默认
`workers=1 / threads=2 / gthread`），以及两条漏洞的 PoC、抓包证据与复现报告：

- **CVE-2026-156555**（种子）：`auth_req` before_request 把 API key 校验结果写入进程全局
  `DashboardConfig.APIAccessed`，并发有效 API key 请求时向 `POST /api/authenticate` 发送无效
  登录请求即可拿到管理员会话（CWE-362；CVSS 4.0 9.2 CRITICAL / CVSS 3.1 8.1 HIGH）。
- **CVE-2026-156557**（扩展复现，`discovered_from: CVE-2026-156555`）：客户端
  `POST /client/api/signin/totp` 的 `SignIn_GetTotp` 不校验 TOTP Token 是否属于当前会话的
  客户端，受害者会话提交攻击者自签账号的 Token+TOTP 码即可通过 TOTP 校验，读取受害者的
  WireGuard 对等体配置（CWE-287，CVSS 3.1 5.3）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 报告：`REPORT-CVE-2026-156555.md`、`REPORT-CVE-2026-156557.md`
- PoC：`poc/cve-2026-156555.py`、`poc/cve-2026-156557.py`
- 证据：`evidence/CVE-2026-156555.pcap`、`evidence/CVE-2026-156557.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索文档：`docs/CVE-2026-156555-nvd-candidates.md`

## 镜像

- 交付镜像 tag（本地命名）：`wgdashboard:4.3.4`
- digest：`sha256:5b293dfb80caa7a19944932631e9be3c594a3e42291b82711f4944d6294c7a69`
- 交付 tar：项目根 `wgdashboard_4.3.4.tar`
  （sha256 `61748622daeb82c9e5535faac65754ccfb65434550c545e553c47a267b9f191f`，300389888 字节；
  与 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 一致）
- 构建内容（构建文件归档在兄弟目录 `wgdashboard_4.3.4_build/`，不在交付目录内）：
  - 基础镜像 `docker.1ms.run/library/python:3.12-slim`
  - 源码：WGDashboard `v4.3.4` tag（GitHub `WGDashboard/WGDashboard`），`requirements.txt` 原样 pip 安装
  - 系统包：`wireguard-tools`（`wg`/`wg-quick`）、`iproute2`、`iptables`、`procps`、`curl`、`bash`
  - 入口：`/entrypoint.sh` → `bootstrap.py` 写 `wg-dashboard.ini` + 插入测试 API key →
    `gunicorn --config /opt/wgdashboard/gunicorn_fg.conf.py`（exec 上游 `gunicorn.conf.py`，
    仅置 `daemon=False`；其余 worker/线程/端口/日志沿用上游）
  - 内置 `/etc/wireguard/wg0.conf`：一对 WireGuard 密钥 + 一个 `[Peer]`（`#Name# = victim-peer`）；
    容器内无真实 wg 接口（`status=stopped`），WGDashboard 照常加载配置与 peer
  - 未包含：admin/client 前端构建产物（跳过 node 阶段）；后端 API 与上游一致

## 导入镜像

```bash
docker load -i wgdashboard_4.3.4.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'wgdashboard:4\.3\.4$' | head -1)
echo "$IMG"
sha256sum wgdashboard_4.3.4.tar     # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name wgdashboard_156555 -p 127.0.0.1:18095:10086 "$IMG"
for i in $(seq 1 40); do
  [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:18095/api/getDashboardVersion)" = "200" ] && break
  sleep 1
done
docker logs wgdashboard_156555 | tail -5
```

- 容器内 `:10086` = gunicorn 直接提供的 WGDashboard 后端（无 nginx、无前端构建产物）。
- 镜像内测试配置（`wg-dashboard.ini`，repro 专用弱口令，**严禁暴露公网/不可信网络**）：
  - 管理员 `admin` / `Wgd-Repro-Pass-2026`；`welcome_session=false`
  - `Server.auth_req=true`、`Server.dashboard_api_key=true`
  - API key：`wgd-repro-apikey-156555-2026`（`bootstrap.py` 写入 `DashboardAPIKeys` 表；
    容器日志 `[bootstrap] api key (repro only) = ...` 也会打印）
  - `Clients.enable=true`、`Clients.sign_up=true`（默认值，供 CVE-2026-156557 客户端自签）
  - WireGuard 配置 `wg0`（`/etc/wireguard/wg0.conf`），peer `victim-peer`（AllowedIPs `10.10.0.2/32`）

## 一键验证

### CVE-2026-156555（auth_req 竞态 → 管理员会话）

```bash
cd /home/wsl/chat/wgdashboard_4.3.4
python3 poc/cve-2026-156555.py --target http://127.0.0.1:18095
# 末行：REPRO_VERDICT: PASS ...
```

PoC 行为：先做 6 项对照（匿名管理接口 401、无效 API key 401、单发错误口令被拒、失败登录 cookie
无效、有效 API key 200、单发超长口令被拒），再并发循环——有效 API key 请求（`GET
/api/getDashboardVersion`）+ 无效登录请求（`POST /api/authenticate`，**先发请求头、延迟几毫秒再发
JSON body**，把竞态窗口从微秒放大到毫秒级）。命中后（HTTP 200 + `authToken` cookie + `status:true`）
用该会话读取 `/api/getDashboardConfiguration`、`/api/getDashboardAPIKeys`，并通过
`/api/updateDashboardConfigurationItem` 写入含 nonce 的 `Server.dashboard_theme`，由公开接口
`/api/getDashboardTheme` 回读验证（随后恢复原值）。

### CVE-2026-156557（客户端 TOTP Token 混淆 → 读取 victim 的 WireGuard 对等体配置）

```bash
python3 poc/cve-2026-156557.py --target http://127.0.0.1:18095
# 末行：REPRO_VERDICT: PASS ...
```

PoC 行为：环境准备（victim 账号自签/复用、管理员 API key 把 `wg0` 的 `victim-peer` 分配给 victim，
victim 完成一次自己的 TOTP 注册）→ 对照（匿名 401、victim 口令登录但未 TOTP 时读配置 401、错误 TOTP
码被拒、正常自签账号流程 200 且返回 `[]`）→ 触发（攻击者自签账号拿到自己的 TOTP Token+码；新建
victim 会话只做口令步骤，提交攻击者 Token+码到 `POST /client/api/signin/totp` → `status=true`；
随后 `GET /client/api/configurations` 200 返回 `victim-peer` 配置）。

## 严格判定（抓包 + nonce 绑定）

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156555.py --target http://127.0.0.1:18095 \
  --cve CVE-2026-156555 --capture-port 18095 --iface lo --update-manifest --project .
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156557.py --target http://127.0.0.1:18095 \
  --cve CVE-2026-156557 --capture-port 18095 --iface lo --update-manifest --project .
# 末行均应为：REPRO_VERIFY: PASS
```

## 目录

- `poc/cve-2026-156555.py` —— 种子 CVE PoC（竞态：延迟 body 放大窗口 + 管理员会话重放）
- `poc/cve-2026-156557.py` —— 候选 CVE PoC（客户端 TOTP Token 混淆）
- `evidence/CVE-2026-156555.pcap` —— 276 帧；`evidence/CVE-2026-156557.pcap` —— 270 帧；
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `REPORT-CVE-2026-156555.md`、`REPORT-CVE-2026-156557.md` —— 结论、环境、步骤、证据、对照、边界
- `docs/CVE-2026-156555-nvd-candidates.md` —— 扩展检索候选（命中 6、候选 5、已选 1 并复现）
- `MANIFEST.json` —— 交付契约

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156555 | PASS | 276 | evidence/CVE-2026-156555.pcap | poc/cve-2026-156555.py | REPORT-CVE-2026-156555.md | race won at invalid-login attempt 5 of 5 (0.2s, body delay 27.0ms): POST /api/authenticate returned HTTP 200 status=true + authToken cookie; replaying that session read admin-only /api/getDashboardConfiguration and /api/getDashboardAPIKeys (200) and wrote Server.dashboard_theme with the nonce (echoed by /api/getDashboardTheme); controls (anon=401, wrong api key=401, single invalid login rejected) hold |
| CVE-2026-156557 | PASS | 270 | evidence/CVE-2026-156557.pcap | poc/cve-2026-156557.py | REPORT-CVE-2026-156557.md | victim session (password step only, /client/api/configurations HTTP 401 before TOTP) POSTed attacker-account TOTP Token+code to /client/api/signin/totp -> status=true, then GET /client/api/configurations -> HTTP 200 returning victim's assigned wg0 peer 'victim-peer' incl. peer_configuration_data (PublicKey/PresharedKey/Endpoint); controls: anon 401, no-TOTP victim 401, wrong TOTP rejected, normal self-signup flow returns [] |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
