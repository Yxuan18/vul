# Joomla OAuth 2.0 Server 1.1.0 漏洞复现交付（CVE-2026-154652）

本目录是 **CVE-2026-154652**（Joomla 扩展 Jefferson49 / Joomla OAuth 2.0 Server 1.0.0–1.1.0 的
OAuth 2.0 授权码流程 MFA 绕过，CVSS 8.2 HIGH / CWE-304）的可复现环境 + 证据。结论见
`REPORT-CVE-2026-154652.md`，本文件只做导航。

## 目录

| 路径 | 说明 |
|---|---|
| `joomla-oauth2-server_1.1.0.tar` | 镜像 tar（约 968MB，`docker load -i` 导入） |
| `MANIFEST.json` | 交付契约（镜像 digest、tar sha256/字节数、CVE 结论、nonce、pcap） |
| `REPORT-CVE-2026-154652.md` | 复现报告（结论 **PASS**，含判定依据、对照、边界） |
| `poc/cve-2026-154652.py` | 可独立运行的 PoC（末行 `REPRO_VERDICT: ...`） |
| `evidence/CVE-2026-154652.pcap` | 306 帧抓包（含本次 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-154652-nvd-candidates.md` | 自动扩展检索（NVD/CVE.org）的候选记录 |

## 镜像

- 导入（tar 校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准，没有伴生 `.tar.sha256`）：
  ```bash
  sha256sum *.tar          # 应为 a33e0856b00cde16ce8b5a21441c15c3cf80ae2b84e1fd68114f028a7016c6b2
  stat -c%s *.tar          # 应为 1014870016
  docker load -i *.tar
  docker images            # 查导入后的镜像名：joomla-oauth2-server:1.1.0
  ```
  镜像 tag 为 `joomla-oauth2-server:1.1.0`（构建时也按内部约定打了 `<prefix>/joomla-oauth2-server:1.1.0`
  的本地 tag，两者 digest 相同；`<prefix>` 见 `config.json` 的 `image_prefix`）。镜像 digest：
  `sha256:8683236ec65ebe3bf29d9c7674efc19e73fecc67498eb08176f34d1fc254efb0`。
- 内容：debian:bookworm-slim + apache2 + PHP 8.2（mod_php）+ MariaDB，Joomla 5.4.12 官方完整包，
  Joomla OAuth 2.0 Server **1.1.0**（官方 `joomla-oauth2-server_v1.1.0.zip`，**未改动**）与
  **1.1.1**（官方 `joomla-oauth2-server_v1.1.1.zip`，修复版对照）。数据库随镜像落盘。
- 两个站点（同镜像、两个 Apache 监听）：
  | 容器端口 | DocumentRoot | 扩展 | 用途 |
  |---|---|---|---|
  | 80 | `/var/www/html` | **1.0.0–1.1.0 线（此处 1.1.0）** | 受害目标 |
  | 8080 | `/var/www/html-fixed` | **1.1.1** | 修复版对照 |
- 启动（只绑 127.0.0.1）：
  ```bash
  docker run -d --name joomla-oauth2-lab \
      -p 127.0.0.1:18130:80 -p 127.0.0.1:18131:8080 joomla-oauth2-server:1.1.0
  ```
  启动后约 5–10 秒才可用（entrypoint 先起 MariaDB 再起 Apache）。容器内不申请任何特权，
  不需要 `--privileged` / `--network host` / 额外 `--cap-add`。
- 默认凭据（实验用，**弱口令**，请勿原样用于任何对外环境）：
  - Joomla 超级管理员：`admin` / `JoomlaAdmin#2026`（后台 `/administrator/`）
  - 前台 MFA 用户：`mfauser` / `MfaUserPass#2026`（已绑定 TOTP MFA，口令登录后停在 captive 页）
  - 前台普通用户：`plainuser` / `PlainUserPass#2026`（无 MFA，对照用）
  - OAuth 客户端：`client_id=oauth2-poc-client`、`client_secret=oauth2-poc-secret-7f3a9c`、
    `authorized_uri=http://127.0.0.1:19999/oauth-callback`
  - 数据库：库 `joomla`（对照站 `joomla_fixed`），用户 `joomla` / `JoomlaLab2026`（仅 127.0.0.1）

## 一键验证

```bash
docker run -d --name joomla-oauth2-lab \
    -p 127.0.0.1:18130:80 -p 127.0.0.1:18131:8080 joomla-oauth2-server:1.1.0
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18130/index.php   # 200
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18131/index.php   # 200

python3 poc/cve-2026-154652.py --target http://127.0.0.1:18130 --control http://127.0.0.1:18131
# 末行应为：REPRO_VERDICT: PASS ...
```

带 nonce 绑定与抓包的严格复现（在交付目录里跑；需要本机 `dumpcap`）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-154652.py --cve CVE-2026-154652 \
    --target http://127.0.0.1:18130 \
    --capture-filter "tcp port 18130 or tcp port 18131" --iface lo \
    --project . --update-manifest
```

## 已知现象（不是坏了）

- 容器启动需要 5–10 秒（MariaDB 先起）；`HEALTHCHECK` 稍后才稳定。
- `mfauser` 口令登录后，浏览器总是被 307 到 `/index.php/component/users/captive` —— 这是 Joomla
  的 MFA 拦截页，**1.1.0 的漏洞正是在这个状态下仍然发放了 OAuth 授权码**。
- `redirect_uri`（`http://127.0.0.1:19999/oauth-callback`）只是授权响应里的重定向目标，
  环境中该端口没有服务，PoC 也不会去访问它。
- 两个站点共用同一个 MariaDB 实例（库 `joomla` / `joomla_fixed`）。

## 安全声明

- 镜像里的口令（`admin` / `JoomlaAdmin#2026`、`JoomlaLab2026` 等）是**实验弱口令**，没有任何加固。
- 这是一个**故意存在 MFA 绕过**的靶场镜像：**严禁**把 80 / 8080 端口暴露到公网或不可信网络；
  建议按上面的命令只绑定 `127.0.0.1`，用完 `docker rm -f joomla-oauth2-lab`。
- 默认不要用 `docker run -P`（它会发布到宿主所有接口）。

## 边界：这个环境不展示什么

- 只证明了 OAuth 2.0 Server **1.1.0** 在 Joomla 5.4.12 + PHP 8.2 + MariaDB 上、用户绑定 TOTP MFA 时
  可在口令登录后（MFA 尚未完成）拿到授权码并换 token；1.1.1 同流程被拒并跳到 MFA 页。
- 没有验证 Joomla 4.x/6.x、其它 MFA 方式、完成 MFA 后的正常发码路径（用无 MFA 用户对照替代）、
  以及 OAuth 扩展的其它入口/版本。
- 详见 `REPORT-CVE-2026-154652.md` 的 §2（前置条件）与 §7（没测/边界）。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-154652 | PASS | 306 | evidence/CVE-2026-154652.pcap | poc/cve-2026-154652.py | REPORT-CVE-2026-154652.md | 1.1.0 issues an OAuth authorization code (state=state-mfa-rv-a2308b011) right after the password login of MFA-enabled user mfauser, while GET com_users profile still bounces to the captive MFA page; the code exchanged for a Bearer token that returns mfauser's profile ('{\n    "id": 85,\n    "name": "MFA User",\n    "username": "mfauser",\n    "email": '); patched 1.1.1 refuses to issue a code (redirects to captive MFA 'http://127.0.0.1:18131/index.php/component/users/captive') while a non-MFA user still gets a working code |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
