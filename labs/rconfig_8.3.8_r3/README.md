# rConfig Core 8.3.8 — CVE-2026-159435 复现项目

rConfig Core **8.3.8**（受影响版本）ResetPasswordController 认证绕过：未审批的 SSO 账号
（`is_socialite=1, is_socialite_approved=0`）可以走标准密码重置流程，`POST /password/reset`
在改密后直接 `guard()->login()` 建立已认证会话，绕过管理员审批。

- 交付契约：`MANIFEST.json`（`schema: 1`，镜像 role=repro）
- 报告：`REPORT-CVE-2026-159435.md`
- PoC：`poc/cve-2026-159435.py`
- 抓包：`evidence/CVE-2026-159435.pcap`（238 帧，sha256 `7329a795296e52b356589ea234898ee2542480d6cd5c4db6d1ba3dec39f38000`）

## 镜像

- 标签：`rconfig:8.3.8_r3`（digest `sha256:6fdef326b097f8ab533118c20b81dc64d831045e42d2d28d08ffc7c02ef97164`，role=repro）
- 该镜像由 rConfig Core 8.3.8 的 php:apache 应用树 + 容器内 MariaDB/Redis + lab 启动脚本构成，
  入口为 `/usr/local/bin/entrypoint.sh`；首次启动会跑全部迁移（约 20–60 秒）。
- 瘦身：`repro-rebuild`，1880681607 → 1196883381 字节（复用同代 r2 构建的扁平化瘦身结果：
  export/import 扁平化、移除 headless Chromium/Node 实验件、移除 gcc 工具链与头文件源码、
  移除 doc/man/locale、清 apt 缓存；详见 `MANIFEST.json` 的 `image.slimming`）。
- 镜像 tar 在交付目录之外（`/home/wsl/chat/docker_tar/rconfig_8.3.8_r3.tar`），
  sha256/字节数登记在 `MANIFEST.json`（`image.tar_sha256` / `image.tar_bytes`）。

## 起环境

```bash
docker run -d --name rconfig-159435 -P rconfig:8.3.8_r3
P=$(docker port rconfig-159435 80/tcp | head -1 | sed 's/.*://'); echo "host port: $P"
curl --noproxy '*' -s -o /dev/null -w 'login=%{http_code}\n' "http://127.0.0.1:$P/login"
```

PoC 需要 `docker exec` 进入同名容器做可逆的对照配置（邮箱 sink、未审批 SSO 账号、修复对照补丁与还原），
容器名可自动从发布端口发现，或用 `--container <name>` 指定：

```bash
REPRO_NONCE=RV-manualtest01 python3 poc/cve-2026-159435.py \
    --target http://127.0.0.1:$P --container rconfig-159435
```

正式验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-159435.py --target http://127.0.0.1:$P \
    --cve CVE-2026-159435 --project . --capture-port $P --force --update-manifest --timeout 240
# 末行：REPRO_VERIFY: PASS（18/18 checks）
```

收尾：`docker rm -f rconfig-159435`

（`<kit>` 指 vul 插件脚本目录，不在交付目录内。）

## 已知现象（不是坏的）

- **启动慢**：首次启动要跑完全部迁移（约 20–60 秒），期间 `/login` 可能 500 或连接失败，属正常。
- **随机端口与 Sanctum stateful 源**：镜像 `.env` 模板（`/opt/rconfig-lab/rconfig.env`）已把
  `SANCTUM_STATEFUL_DOMAINS` 设成 `127.0.0.1:*`，因此 `/api/user/profile` 等 `auth:api`（sanctum
  guard）接口在随机宿主端口下也能用 web 会话访问（生产 80/443 不需要该配置）。
- **lab 邮箱 sink**：镜像原 `settings` 表的邮件主机 `devmailer.rconfig.com:1025` 不可达；PoC 在容器内
  起 `127.0.0.1:1025` 的 SMTP sink（邮件落 `/var/log/labmail/*.eml`）并把 `settings.mail_host/port`
  指过去，代表攻击者自己的收件箱。该改动只在容器内。
- **不挂卷**：容器重建 = 数据重置（DB 在容器内），保证每次启动都是干净可复现的状态。

## 安全声明

- 镜像内含**弱默认口令**（`admin@domain.com / admin`）、HTTP 明文管理面：只在本机/隔离实验网使用，
  **严禁暴露公网或不可信网络**（默认 `-P` 会发布到宿主所有接口）。
- 容器内没有开启额外特权；PoC 的修复对照会**临时**改写容器内 1 个应用文件
  （`ResetPasswordController.php`，仅容器内），结束时自动还原并校验 sha256。

## 本环境不展示什么（边界）

- 镜像只有 **8.3.8 受影响版本**；官方 8.3.11 修复代码不可得，修复对照为**容器内可逆补丁**。
- lab 的 IdP 只是 SAML 元数据主机，不签发真实 SAML 断言；「未审批 SSO 账号」前置状态由 PoC 直接写入
  `users` 表（与 `Saml2Auth::register()` 的 `updateOrCreate` 结果一致），其余全部通过真实 HTTP 交互。
- 未覆盖 rConfig **Pro**（闭源）；未做 NVD / CVE.org 扩展检索（固定队列单条任务，见 `docs/`）。
- 构建材料与归档在 `clean-delivery.sh` 归档的兄弟目录 `rconfig_8.3.8_r3_build/`，不在交付目录内。

## 证据目录结构

```
poc/cve-2026-159435.py                   PoC（18 项断言：匿名对照 / SSO 门 / 重置成功建会话 / 登录被拒 / 修复对照）
evidence/CVE-2026-159435.pcap            238 帧（any，tcp port 32802，nonce RV-8556a4111fd589cc678a7a5a）
evidence/SHA256SUMS                      pcap 的 sha256
evidence/MAP.tsv                         抓包溯源（iface/filter/时间/帧数/sha256/nonce）
docs/CVE-2026-159435-nvd-candidates.md   未扩展检索的原因说明
```

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159435 | PASS | 238 | evidence/CVE-2026-159435.pcap | poc/cve-2026-159435.py | REPORT-CVE-2026-159435.md | rConfig Core 8.3.8: an unapproved SSO account (is_socialite=1, is_socialite_approved=0, role User) requested a password reset, POST /password/reset returned 302 /dashboard and the resulting session read GET /api/user/profile 200 (email=sso-cf398e24@lab.test, is_socialite=1, is_socialite_approved=0) although POST /login with the same credentials is refused by LoginController and the reversible ResetPasswordController is_socialite_approved patch blocks the same flow; 18/18 checks |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
