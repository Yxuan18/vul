# Nginx UI 2.8.4 —— 复现镜像 + CVE-2026-156548 复现交付

本目录是交付根目录：一个 Nginx UI **2.8.4**（`0xJacky/nginx-ui` v2.8.4 官方 linux-64 发布二进制）
复现镜像（`role=repro`），以及一条漏洞的 PoC、抓包证据与复现报告：

- **CVE-2026-156548**（种子，CVSS 8.8 HIGH / CWE-862）：`internal/middleware/proxy.go` 的
  `Proxy()` 在把请求转发给集群节点前，没有对原始调用者重新执行被代理路由的
  `RequireSecureSession()`（secure-session step-up）守卫。已登录会话（开启 OTP/2FA 的管理员）
  只要在请求上加 `X-Node-ID: <已注册节点 id>`，`AuthRequired` 记下 `ProxyNodeID`，
  `Proxy()` 便以该节点身份（`X-Node-Secret` / 节点签名）把请求转发到节点 URL；被代理请求在
  目标侧被 `AuthRequired` 识别为 **node principal**，而 `RequireSecureSession()` 对 node
  principal 无条件放行。结果：**无需新鲜的 `X-Secure-Session-ID`（不重新做 OTP/passkey
  step-up）即可调用受保护操作**，例如写 nginx 配置（本 PoC 实测，含 `nginx -t` + reload）、
  创建/覆盖指向攻击者端点的 S3 自动备份配置（含 `s3_secret_access_key`）等。修复版本 2.9.0
  新增 `internal/middleware/proxy_authorization.go`（`authorizeProxyRequest()` 在代理前按
  方法+路由对原始调用者重放守卫，并传递防伪的 verified-2FA 证明）。

- **CVE-2026-144962**（扩展候选，`discovered_from: CVE-2026-156548`；CVSS 3.1 7.2，AV:N）：
  `internal/config/validation.go` 的 nginx 配置词法器把任意位置的 `#` 当注释起点（nginx 只在
  token 起点如此），在黑名单受禁指令前加 `add_header X-Repro a#;` 即可让 2.8.4 校验器把
  `; perl_set ...` 当注释跳过，而 nginx 照常执行该指令。修复版本 2.9.2 让词法器对齐 nginx 的
  `last_space` 规则。本 PoC 实测：对照被拒（code 40017），绕过写法 200 落盘、`nginx -t`+reload
  通过，且被夹带的 `perl_set` 子程序在 nginx worker 中执行（响应头 `X-Perl` 返回本次 nonce）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 报告：`REPORT-CVE-2026-156548.md`、`REPORT-CVE-2026-144962.md`
- PoC：`poc/cve-2026-156548.py`、`poc/cve-2026-144962.py`
- 证据：`evidence/CVE-2026-156548.pcap`、`evidence/CVE-2026-144962.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索文档：`docs/CVE-2026-156548-nvd-candidates.md`

## 镜像

- 交付镜像 tag（本地命名）：`nginx-ui:2.8.4`
- digest：`sha256:a2c174b618ee2cd30757e9a53ef21f39795b9565adb3fbcae3686bc8c8b16a40`
- 交付 tar：项目根 `nginx-ui_2.8.4.tar`
  （sha256 `bfec570355204c973a7002b06693f9ce58ef290d1f60a8ef0bbcb39a50d12d09`，422186496 字节；
  与 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 一致）
- 构建内容（构建文件归档在兄弟目录 `nginx-ui_2.8.4_build/`，不在交付目录内）：
  - 基础镜像 `library/debian:bookworm-slim`（经配置的镜像加速器拉取）
  - Nginx UI 2.8.4 发布产物：`nginx-ui-linux-64.tar.gz` 内的 `/usr/local/bin/nginx-ui`
    （静态 Go 二进制，内嵌前端 app-dist），版本自检 `nginx-ui 2.8.4`
  - 系统包：`nginx`（apt，容器内运行，供 nginx-ui 的 `nginx -t` / `nginx -s reload` 使用）、
    `libnginx-mod-http-perl`（提供被黑名单拦截的 `perl_set` 指令的可执行实现，供 CVE-2026-144962
    复现；对 CVE-2026-156548 无影响）、`ca-certificates`
  - 配置 `/etc/nginx-ui/app.ini`：`[server] Port=9000`、`RunMode=release`、
    `[node] SkipInstallation=true`（Nginx UI 官方免安装模式；启动时用环境变量
    `NGINX_UI_PREDEFINED_USER_NAME/PASSWORD` 创建管理员）、固定 `[app] JwtSecret`、
    固定 `[node] Secret = repro-node-secret-156548-2026-nginxui`、`SecureSessionTimeoutMinutes=10`
  - 入口 `/entrypoint.sh`：先起 `nginx`（daemon），再 `exec nginx-ui -config /etc/nginx-ui/app.ini`
  - 未包含：s6-overlay（上游官方镜像用它分别管 nginx 与 nginx-ui；本镜像直接由 entrypoint 起两者）

## 导入镜像

```bash
docker load -i nginx-ui_2.8.4.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^nginx-ui:2\.8\.4$' | head -1)
echo "$IMG"
sha256sum nginx-ui_2.8.4.tar     # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name nginxui_156548 \
  -p 127.0.0.1:18100:9000 -p 127.0.0.1:18101:80 \
  -e NGINX_UI_PREDEFINED_USER_NAME=admin \
  -e 'NGINX_UI_PREDEFINED_USER_PASSWORD=NginxUI-Repro-156548!' \
  "$IMG"
for i in $(seq 1 30); do
  [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:18100/healthz)" = "200" ] && break
  sleep 1
done
curl -s --noproxy '*' http://127.0.0.1:18100/healthz     # {"status":"ok"}
docker logs nginxui_156548 | tail -5
```

- 容器内 `:9000` = Nginx UI 管理 API + 内嵌 Web 前端（`GET /` 返回 SPA，标题 `Nginx UI`），
  映射到宿主 `127.0.0.1:18100`（PoC 的 `--target`）；容器内 nginx `:80` 映射到宿主
  `127.0.0.1:18101`（CVE-2026-144962 的 `--perl-url` 默认值）。
- 镜像内测试配置（**repro 专用弱口令，严禁暴露公网/不可信网络**）：
  - 管理员 `admin` / `NginxUI-Repro-156548!`（预定义用户，免安装向导）
  - `[node] Secret = repro-node-secret-156548-2026-nginxui`（集群节点共享密钥；PoC 用它注册
    legacy 节点 `repro-peer`）
  - 2FA/OTP 初始未开启；PoC 会用固定 base32 密钥 `JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP` 通过
    `POST /api/otp_enroll` 注册 OTP（之后管理员访问受保护路由必须带新鲜的 `X-Secure-Session-ID`）
  - 容器内 nginx 监听 80（默认站点）与触发写入的 18080（`/etc/nginx/conf.d/repro-156548-trigger.conf`）

## 一键验证

### CVE-2026-156548（X-Node-ID 绕过 secure-session step-up）

```bash
cd /home/wsl/chat/nginx-ui_2.8.4
python3 poc/cve-2026-156548.py --target http://127.0.0.1:18100
# 末行：REPRO_VERDICT: PASS ...
```

PoC 行为（详见脚本头部注释）：
1. `/healthz` 探活；`POST /api/crypto/public_key` 取 RSA 公钥（登录/安装参数强制
   `EncryptedParams`），纯 Python 实现 PKCS#1 v1.5 加密调用 `POST /api/login`。
2. 登录管理员（首次运行时 2FA 未注册，这个登录会话不含任何 2FA 证明，PoC 把它保留为
   “无 step-up 会话”）；随后 `POST /api/otp_enroll` 注册固定密钥 TOTP，再用 TOTP 登录拿到
   真实 `secure_session_id`（只用于注册节点与清理前置状态）。
3. 用真实 secure-session 调 `POST /api/nodes` 注册聚类节点 `repro-peer`
   （`url=http://127.0.0.1:9000`，即容器内自身端口；`legacy_secret` = 实例 `[node] Secret`；
   `enabled=false` —— 代理查找节点不要求 enabled，且避免旧节点凭据自动升级任务）。
4. 对照：`POST /api/configs` 无 `X-Secure-Session-ID` → 401；伪造 ssid → 401；未知节点
   `X-Node-ID: 999999` → 503；目标文件不存在；真实 ssid → 200；`POST /api/auto_backup`
   无 ssid → 401。
5. 触发（同一 JWT + `X-Node-ID: 1`、不带 ssid）：`POST /api/configs` 200 写入含 nonce 的
   nginx 配置并 `GET /api/config` 读回；`POST /api/auto_backup` 200 创建指向攻击者 S3 端点
   `http://127.0.0.1:19999/<nonce>`、`s3_access_key_id=AKIA<nonce>` 的 `storage_type=s3`
   自动备份并 `GET /api/auto_backup` 读回。
6. 用真实 ssid 清理触发写入（可重复运行，幂等）。

### CVE-2026-144962（`#;` 绕过 nginx 配置指令黑名单 → perl_set 注入并执行）

```bash
python3 poc/cve-2026-144962.py --target http://127.0.0.1:18100 --perl-url http://127.0.0.1:18101
# 末行：REPRO_VERDICT: PASS ...
```

PoC 行为：登录（固定 TOTP 密钥；RSA PKCS#1 v1.5 加密登录）拿 JWT + secure-session；对照写
`conf.d/repro-144962-control.conf`（含被禁的 `perl_set`，无前缀）→ 校验器拒绝 500 / code 40017；
触发写 `conf.d/repro-144962-trigger.conf`（首行 `add_header X-Repro a#; perl_set $pwn 'sub { return
"pwned-<nonce>"; }';`，随后 `server { listen 80; ... add_header X-Perl $pwn; return 200 "ok"; }`）
→ 200、`nginx -t`+reload 通过、`GET /api/config` 读回含 nonce 内容；再 `GET http://127.0.0.1:18101/`
→ 200 且响应头 `X-Perl: pwned-<nonce>`（perl 子程序在 nginx worker 执行）；最后删除触发文件。

## 严格判定（抓包 + nonce 绑定）

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156548.py --target http://127.0.0.1:18100 \
  --cve CVE-2026-156548 --capture-port 18100 --iface lo --update-manifest --project . --force
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-144962.py --target http://127.0.0.1:18100 \
  --cve CVE-2026-144962 --capture-filter "tcp port 18100 or tcp port 18101" --iface lo \
  --update-manifest --project . --force
# 末行均应为：REPRO_VERIFY: PASS
```

本次验证（均在该镜像 digest 上）：`REPRO_VERIFY: PASS` ×2；
- `evidence/CVE-2026-156548.pcap` 292 帧，sha256 `8861d2340b4135ac921fa416b198963739ebf6e018fea0e7acc1fb063323ba7e`，
  运行 nonce `RV-640376466ebcff7599e295ac`
- `evidence/CVE-2026-144962.pcap` 156 帧，sha256 `b001061f213e3ba8dfd7df562d0d3e85d47b2a89c379ec85e6030f6cd67d7d03`，
  运行 nonce `RV-61f136a9739459acbe02a24e`

（nonce 均可在对应 PCAP 原始字节中检索到，详见各报告 §5.1。）

## 目录

- `poc/cve-2026-156548.py` —— 种子 CVE PoC（X-Node-ID 绕过 secure-session，配置写入 + S3 备份配置）
- `poc/cve-2026-144962.py` —— 扩展候选 PoC（`#;` 绕过指令黑名单 → perl_set 注入执行）
- `evidence/CVE-2026-156548.pcap` —— 292 帧；`evidence/CVE-2026-144962.pcap` —— 156 帧；
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- `REPORT-CVE-2026-156548.md`、`REPORT-CVE-2026-144962.md` —— 结论、环境、步骤、证据、对照、边界
- `docs/CVE-2026-156548-nvd-candidates.md` —— 扩展检索候选（命中 55、候选 54、已选 1 并复现）
- `MANIFEST.json` —— 交付契约
- `nginx-ui_2.8.4.tar` —— 镜像交付物

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156548 | PASS | 292 | evidence/CVE-2026-156548.pcap | poc/cve-2026-156548.py | REPORT-CVE-2026-156548.md | MFA-enabled admin session without X-Secure-Session-ID got 401 'Secure Session ID is empty' on POST /api/configs and /api/auto_backup; adding X-Node-ID: 1 (registered legacy-secret peer node -> node principal bypasses RequireSecureSession) returned 200 and wrote nginx config /etc/nginx/conf.d/repro-156548-trigger.conf containing nonce RV-640376466ebcff7599e295ac (read back via GET /api/config) plus an S3 auto-backup pointing at attacker endpoint http://127.0.0.1:19999/<nonce>; bogus ssid 401, unknown node 503, valid ssid 200 |
| CVE-2026-144962 | PASS | 156 | evidence/CVE-2026-144962.pcap | poc/cve-2026-144962.py | REPORT-CVE-2026-144962.md | 2.8.4 validator rejected perl_set (HTTP 500 code 40017 'restricted nginx directive: perl_set'); prefixing the line with 'add_header X-Repro a#;' made POST /api/configs return 200, nginx -t + reload accepted the smuggled perl_set (read back via GET /api/config with nonce RV-61f136a9739459acbe02a24e) and a GET to nginx :80 returned X-Perl: pwned-RV-61f136a9739459acbe02a24e (perl sub executed in the nginx worker) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
