# xwiki_16.10.17 — XWiki Platform 16.10.17 + OpenID Connect Authenticator 2.25.2

交付镜像：`xwiki:16.10.17-oidc`，role=repro；
digest 与外部 tar 校验和见 `MANIFEST.json`。

## 漏洞

- CVE-2026-160938：XWiki OpenID Connect Authenticator（`org.xwiki.contrib.oidc:oidc-authenticator`）
  2.25.2 的 `CallbackOIDCEndpoint` 在授权响应不带 `iss` 参数时不校 ID token 签名，匿名攻击者可用
  `alg=none` 的伪造 ID token 登录任意已与 OIDC 绑定的用户（含管理员）。详见 `REPORT-CVE-2026-160938.md`。
- CVE-2026-161494：XWiki OpenID Connect（`org.xwiki.contrib.oidc:oidc-consent` 2.25.2 + `token-authenticator` 2.25.2）
  的 access token 未与承载 consent 的文档绑定；普通账号在自己资料页创建 token 后，用页面复制 UI 把用户页复制成
  页名为 `superadmin` 的文档（新空间 `<space>.superadmin`），复制来的 consent XObject 保留原 token 哈希，同一 token
  即可认证为 `superadmin`（admin/programming 权限）并用 `{{groovy}}` 宏在服务端执行任意代码。
  **仅启用 token authentication 的实例受影响**（见下节运行期配置）。详见 `REPORT-CVE-2026-161494.md`。

## 复现（三件套）

- `poc/cve-2026-160938.py` — PoC（纯标准库）
- `evidence/CVE-2026-160938.pcap` — 抓包证据（校验和见 `evidence/SHA256SUMS`）
- `REPORT-CVE-2026-160938.md` — 复现报告

```bash
docker load -i <交付的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':16.10.17-oidc$' | head -1)
docker run -d --name xwiki-oidc-test -p 127.0.0.1:18118:8080 "$IMG"
# 等 http://127.0.0.1:18118/bin/view/Main/ 返回 200
python3 poc/cve-2026-160938.py --target http://127.0.0.1:18118
docker rm -f xwiki-oidc-test
```

## 复现 CVE-2026-161494（需运行期启用 token authentication；镜像 digest 不变）

该 CVE 前提是实例启用 OIDC Token Authenticator。镜像默认 `xwiki.authentication.authclass` 为
`org.xwiki.contrib.oidc.auth.OIDCAuthServiceImpl`（CVE-2026-160938 用），**默认启动未启用 token authentication**；
复现时在运行的容器内改 `WEB-INF/xwiki.cfg` 一行并重启容器（不改镜像、不改 tar；`token-authenticator-2.25.2.jar`
等组件已在镜像内）：

```bash
docker run -d --name xwiki-161494-test -p 127.0.0.1:18159:8080 "$IMG"
# 等 /bin/view/Main/ 返回 200
docker exec xwiki-161494-test sed -i \
  's#^xwiki.authentication.authclass=.*#xwiki.authentication.authclass=org.xwiki.contrib.oidc.token.TokenAuthService#' \
  /usr/local/tomcat/webapps/ROOT/WEB-INF/xwiki.cfg
docker restart xwiki-161494-test
# 等就绪
python3 poc/cve-2026-161494.py --target http://127.0.0.1:18159
docker rm -f xwiki-161494-test
```

- `poc/cve-2026-161494.py` — PoC（纯标准库；自动注册普通账号 → 资料页创建 token → `?xpage=copy` 复制到
  `<随机空间>.superadmin` → 同 token 认证为 superadmin → `{{groovy}}` 执行 `sh -c "id; echo RCE_<nonce>"`）
- `evidence/CVE-2026-161494.pcap` — 抓包证据（校验和见 `evidence/SHA256SUMS`）
- `REPORT-CVE-2026-161494.md` — 复现报告

## 环境说明与警告

- 单容器：Tomcat 9.0.125 + XWiki 16.10.17（WAR）+ XWiki Standard Flavor 16.10.17 + OIDC 扩展 2.25.2 +
  内嵌 HSQLDB（数据随镜像交付，无外部依赖）。认证服务已配置为
  `org.xwiki.contrib.oidc.auth.OIDCAuthServiceImpl`，provider 为占位域 `http://idp.oidc.test/realms/xwiki`。
  镜像**默认未启用** OIDC Token Authenticator（`token-authenticator` 2.25.2 jar 已内置）；复现
  CVE-2026-161494 需按上节在运行期切换 `xwiki.authentication.authclass=org.xwiki.contrib.oidc.token.TokenAuthService`。
- 预置账号：管理员 `XWiki.Admin` / `XwikiAdminPass2026`；`xwiki.superadminpassword=system`。
  均为弱口令，**仅供隔离环境复现，严禁暴露到公网或不可信网络**；`-p 8080:8080` 默认发布到所有接口。
- 预置数据：`XWiki.Admin` 带 `XWiki.OIDC.UserClass` 对象（issuer=`http://idp.oidc.test/realms/xwiki`、
  subject=`admin-oidc-subject`，模拟管理员已通过 OIDC 登录过），以及验证页 `OIDCProof.WhoAmI`。

## STATUS

（状态表由 `status.sh --write-readme` 自动维护）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160938 | PASS | 224 | evidence/CVE-2026-160938.pcap | poc/cve-2026-160938.py | REPORT-CVE-2026-160938.md | unsigned alg=none ID token (iss=http://idp.oidc.test/realms/xwiki sub=admin-oidc-subject) accepted via implicit response params; session became XWiki.Admin admin=True; anon control user=XWiki.XWikiGuest admin=False; proof PUT=201 author=XWiki.Admin |
| CVE-2026-161494 | PASS | 640 | evidence/CVE-2026-161494.pcap | poc/cve-2026-161494.py | REPORT-CVE-2026-161494.md | token xwiki:XWiki.pocatk4fdaf6e83c^XWiki.OIDC.ConsentClass[0] copied with user page to PocSpace4fdaf6e83c.superadmin (copy UI) authenticates as user=PocSpace4fdaf6e83c.superadmin admin=True (attacker token control user=XWiki.pocatk4fdaf6e83c admin=False; anon user=XWiki.XWikiGuest admin=False; wrong-random control user=XWiki.XWikiGuest admin=False); superadmin groovy macro executed sh: uid=0(root) gid=0(root) groups=0(root) \| RCE_RV_6cfe6d49beb795a54dbc0859 \|&nbsp; |
| CVE-2026-160920 | PASS | 638 | evidence/CVE-2026-160920.pcap | poc/cve-2026-160920.py | REPORT-CVE-2026-160920.md | registered ordinary user (self-registered pocatk*) POSTed oidc_consent_delete on own profile page (CSRF form_token from /bin/edit) with consent_id=ConfSpace<rand>.Confidential^XWiki.XWikiRights[0], deleting the access-rights object of an admin-only confidential page; controls before-delete/wrong-CSRF/nonexistent-object views=403 with marker absent; after delete same user GET=200 and confidential marker CONFIDENTIAL_W036_<rand> present, REST objects shows 0 XWikiRights objects; pcap 638 frames bound to nonce |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
