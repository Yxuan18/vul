# Hanko 3.0.5（认证后端）漏洞复现交付镜像

单容器最小复现环境，用于 **CVE-2026-157933**（Hanko before 3.1.0：Flow API OAuth/OIDC 账号关联
跳过邮箱验证 → 账号接管，CVSS 9.1，CWE-287）。

容器内同时运行：

- **Hanko v3.0.5**（漏洞版后端，public 端口 8000）——真实上游源码（tag `backend/v3.0.5`）构建
- **Hanko v3.1.0**（修复对照，public 端口 8010）——真实上游源码（tag `backend/v3.1.0`）构建
- PostgreSQL 16（内嵌，`127.0.0.1:5432`）
- mock OAuth/OIDC provider（`:9000`，返回攻击者控制的 identity：邮箱 = 受害者邮箱、`email_verified=false`）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157933 | PASS | 78 | evidence/CVE-2026-157933.pcap | poc/cve-2026-157933.py | REPORT-CVE-2026-157933.md | vuln v3.0.5 Flow API login with custom_mockidp identity (email=victim@example.org, email_verified=false) linked to existing victim account: /thirdparty/callback issued one-time hanko_token, exchange_token reached success (claims.subject=04806386-fb6d-4f4e-925b-d740f9d01be8, amr=ext:custom_mockidp) and session replay GET /me 200 victim email verified; attacker identities attached; controls: /me w/o creds 401, fixed v3.1.0 callback error=unverified_email no token |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付物

- 镜像：`hanko-lab:3.0.5`（构建时打标 `<image_prefix>/hanko-lab:3.0.5`）
  - digest：`sha256:a32186079eb20229ef0dbc552739c4e4f150f4da4531dec32dcf41cfdac4f646`
  - 导出 tar：`hanko-lab_3.0.5.tar`（sha256 `bdbfeae4be7c4acfb3e78959df703e772b49217cd4af6c9fba3ee52c0dd3dbd0`，
    580525056 字节；校验和以 `MANIFEST.json` 的 `image.tar_sha256`/`tar_bytes` 为准）
- PoC：`poc/cve-2026-157933.py`（主漏洞）
- 报告：`REPORT-CVE-2026-157933.md`（PASS）
- 证据：`evidence/CVE-2026-157933.pcap`（78 帧；sha256 见 `evidence/SHA256SUMS`；`evidence/MAP.tsv` 记录抓包参数）
- 扩展检索候选：`docs/CVE-2026-157933-nvd-candidates.md`

## 导入与启动

```bash
docker load -i hanko-lab_3.0.5.tar
docker run -d --name hanko-lab \
  -p 127.0.0.1:28000:8000 -p 127.0.0.1:28001:8010 -p 127.0.0.1:29000:9000 \
  hanko-lab:3.0.5
```

- 容器 8000 → 宿主 28000：**v3.0.5 漏洞版**；容器 8010 → 宿主 28001：**v3.1.0 修复对照**
- 容器 9000 → 宿主 29000：mock OIDC provider（PoC 用它模拟浏览器完成 provider 侧授权）
- 首次启动自动：初始化 PostgreSQL（约 2-5 秒）→ `hanko migrate up` → 启动 mock OIDC →
  启动两个 Hanko 实例 → 用 admin API 预置受害者账号 `victim@example.org`（邮箱 `is_verified: true`）
- 就绪检查（约 10-20 秒）：
  `curl --noproxy '*' http://127.0.0.1:28000/health/alive` 与
  `curl --noproxy '*' http://127.0.0.1:28001/health/alive` 都返回 `{"alive":true}`
- 停止并回到干净初始态：`docker rm -f hanko-lab`（再 `docker run` 数据即重置；DB 不落宿主卷）

## 验证方式

```bash
# 一键验证（抓包 + nonce + 回写 MANIFEST）
bash repro-verify.sh poc/cve-2026-157933.py --target http://127.0.0.1:28000 \
  --cve CVE-2026-157933 --capture-port 28000 --update-manifest

# 也可以直接跑 PoC（不需要抓包）
python3 poc/cve-2026-157933.py --target http://127.0.0.1:28000
```

PoC 末行 `REPRO_VERDICT: PASS ...` 为协议行；判定以验证器与 `MANIFEST.json` 为准。

## 实验账号与实验专用改造（与真实部署的差异）

1. **受害者账号预置**：容器启动时调 admin API（`POST /users`）创建
   `victim@example.org`（已验证主邮箱）。漏洞前提是「受害者已有已验证邮箱的账号」，等价于真实已注册用户。
2. **mock OIDC provider**（`/usr/local/bin/hanko-lab idp`）：`/authorize` 发一次性 code 并 302 回 Hanko
   回调；`/token` 换 access_token；`/userinfo` 返回 `sub=attacker-sub-<rand>`、
   `email=victim@example.org`、`email_verified=false`。每次授权生成新的 `sub`（模拟攻击者在 provider 侧
   重新注册的账号），使重复运行始终走「关联（link）」路径。
3. **自定义 OIDC provider**（`third_party.custom_providers.mockidp`，`allow_linking: true`，
   `use_discovery: false` 指向容器内 mock 端点）——真实部署中对应 Google/Microsoft 等内置 provider
   （内置 provider 也需要 `allow_linking: true` 才会自动关联邮箱）。
4. **实验配置**：`/etc/hanko/vuln.yaml`、`/etc/hanko/fixed.yaml` 关闭了 `email_delivery` 与 `rate_limiter`
   （离线、可重复运行），设置固定 `secret_keys`、`database.url`；`email.require_verification: true`
   与 Hanko 默认一致（也是漏洞检查分支的前提）。
5. **admin API 只绑定容器内 127.0.0.1**（8001/8011），不对外发布；未发布管理端口。
6. 容器内无外网访问依赖；所有服务均为静态二进制（Hanko v3.0.5 / v3.1.0 / hanko-lab）+ 官方 postgres 镜像。

> **安全警告**：这是漏洞复现实验镜像：明文 HTTP、固定实验密钥、内置 mock OIDC provider 与预置账号、
> 且 `rate_limiter` 已关闭。**严禁**暴露到公网或任何不可信网络；只在一次性本地/隔离环境运行，
> 用完 `docker rm -f hanko-lab` 删除。不要在此镜像中放真实数据或复用其中的密钥/口令。

## 已知现象

- v3.0.5 上同一 PoC 可重复运行：每次都会把一个新的 `attacker-sub-*` identity 关联到受害者账号
  （`GET /me` 的 `identities` 数量随之增加）。
- v3.1.0 对照实例上同样的请求在 `/thirdparty/callback` 被拒：
  `307 -> http://127.0.0.1:8888?error=unverified_email&error_description=third+party+provider+email+must+be+verified`，
  不签发 `hanko_token`。
- 抓包时若 PoC 在 dumpcap 就绪前就开始请求可能抓不到帧：PoC 开头有 2 秒等待（等抓包挂载），
  末尾有 1 秒等待（让最后几个帧落盘）。

## 边界

- 详细依据、pcap 帧摘要、对照组见 `REPORT-CVE-2026-157933.md`。
