# xmlseclibs 3.2.0 —— CVE-2026-160417 复现镜像与交付

本目录是交付根目录：一个 `robrichards/xmlseclibs` **3.2.0**（受影响版本）的最小 SAML Service Provider
演示镜像（`role=repro`，PHP 8.3 内建服务器 + 未修改的上游库源码），以及 CVE-2026-160417
（CWE-347：`XMLSecurityKey::verifySignature()` 的 HMAC-SHA1 分支接受空/未设置的共享密钥，未认证攻击者
可用公开的空密钥 `""` 伪造已签名 SAML 断言通过验签）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-160417.md`
- PoC：`poc/cve-2026-160417.py`；证据：`evidence/CVE-2026-160417.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-160417-nvd-candidates.md`

## 镜像

- 交付镜像 tag：`xmlseclibs:3.2.0-w005`；digest：
  `sha256:f9c321051d3a45b61060ae5918f043b39b5f5ae94d7d2aaeaca7355280704108`；体积 107,453,497 字节
- 构建：`docker.m.daocloud.io/library/php:8.3-cli-alpine` + xmlseclibs 3.2.0 上游源码
  （GitHub tag `3.2.0`，commit `72835d7824f9468caf13cc52b7178ee222b630fd`；未修改）
- 瘦身审计（`repro-rebuild`）：before_bytes `500129291`（Debian PHP 8.2 + Apache 的基线镜像）
  → after_bytes `107453497`；methods：`alpine-cli-base`、
  `replace-apache-with-php-builtin-server`、`drop-debian-and-apache-userspace`、
  `drop-package-manager-cache`、`non-root-runtime-user`
- 构建材料（Dockerfile / router.php / 库源码）已归档到兄弟目录 `xmlseclibs_3.2.0_build/`
  （不在交付目录内）。
- 镜像本身不含私有前缀；按原样导入即可。

## 导入镜像（外部 tar）

镜像 tar 不在本交付目录内，交付位置为外部目录 `docker_tar/`（用户约定的交付 tar 目录）：

```bash
# 进入存放 tar 的目录后：
docker load -i xmlseclibs_3.2.0_w005.tar
sha256sum xmlseclibs_3.2.0_w005.tar
# 期望: f5264d79e2389738a575f618e23d456fe63b4a0f5814619eda5b724b7029edc1
docker image inspect xmlseclibs:3.2.0-w005 --format '{{.Id}}'
# 期望: sha256:f9c321051d3a45b61060ae5918f043b39b5f5ae94d7d2aaeaca7355280704108
```

`tar_bytes` = `108679680`；校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准。

## 启动

```bash
docker run -d --name xmlseclibs-w005 -p 127.0.0.1::8080 xmlseclibs:3.2.0-w005
docker port xmlseclibs-w005 8080      # 例如 127.0.0.1:32948（-p 127.0.0.1::8080 每次重新分配宿主端口）
```

- 容器内端口 8080（`php -S 0.0.0.0:8080`，容器内非 root 用户 `samlsp`）。
- 请始终用 `-p 127.0.0.1::8080` 只绑宿主回环；不要用 `-P`（会把端口发布到宿主所有接口）。

### 环境变量

| 变量 | 默认 | 说明 |
|---|---|---|
| `IDP_HMAC_SECRET` | 未设置（等价空串 `""`） | SP 校验 SAML 断言签名用的 IdP 共享 HMAC 密钥；未设置或为空时 SP 调用 `XMLSecurityKey(HMAC_SHA1)->loadKey('')` —— 漏洞触发条件 |
| `IDP_HMAC_UNSET` | 未设置 | 设为 `1` 时 SP 完全不调用 `loadKey()`，`$key` 保持 `null`（公告中的 "unset" 变体） |

### 路由

| 方法/路径 | 作用 |
|---|---|
| `GET /` | 首页（`SAML SP Demo (xmlseclibs 3.2.0)`） |
| `GET /version` | JSON：`xmlseclibs` 版本、库文件 `XMLSecurityKey.php` 的 sha256、密钥配置长度 |
| `POST /saml/acs` | 表单字段 `SAMLResponse`（base64 XML）；验签通过返回 200 JSON + `saml_session` cookie，失败 401 |
| `GET /admin` | 受保护页；需有效 `saml_session` cookie，否则 401 |
| `GET /healthz` | 存活探针，返回 `ok` |

## 一键验证

```bash
PORT=$(docker port xmlseclibs-w005 8080 | head -1 | cut -d: -f2)
curl -s --noproxy '*' "http://127.0.0.1:$PORT/" | grep -o 'SAML SP Demo[^<]*'   # 首页标题
curl -s --noproxy '*' "http://127.0.0.1:$PORT/version"                          # {"xmlseclibs":"3.2.0",...}
curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' "http://127.0.0.1:$PORT/admin"   # 401（未登录）
```

## 漏洞复现

```bash
PORT=$(docker port xmlseclibs-w005 8080 | head -1 | cut -d: -f2)
python3 poc/cve-2026-160417.py --target "http://127.0.0.1:$PORT"
# 末行: REPRO_VERDICT: PASS ...
```

PoC 会在同一轮里依次发：

1. 对照：`GET /admin` 无 cookie → 401
2. 对照：无签名断言 → 401
3. 对照：用非空错误密钥签名的断言 → 401
4. 触发：用空密钥 `""` 计算的 HMAC-SHA1 伪造断言（NameID `admin@example.test`）→ 200 `authenticated=true` + cookie
5. 重放：带 cookie `GET /admin` → 200 管理页

用验证器重新验证并抓包绑定（需 `dumpcap`，见 `REPORT-CVE-2026-160417.md` §4）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-160417.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-160417 \
    --capture-port "$PORT" --update-manifest --project .
```

## 已知现象

- 本镜像的默认配置就是"IdP HMAC 密钥未配置"（空密钥），这是复现 CVE-2026-160417 的前提；
  `/version` 的 `idp_hmac_secret_configured=false`、`idp_hmac_secret_length=0` 可见。
- `IDP_HMAC_UNSET=1`（null 密钥）路径在 PHP 8.3 会向 error log 写 `hash_hmac(): Passing null ... deprecated`
  告警（镜像已设 `display_errors=0`，不影响 HTTP 响应，验签仍通过）。
- PoC 开头有 1.5s 等待，让 `repro-verify.sh` 刚启动的 dumpcap 进入收包循环（否则可能出现 0 帧抓包）。
- 每次 `docker run` 使用 `-p 127.0.0.1::8080` 时宿主端口不同，需用 `docker port` 现查。

## 安全声明

- 镜像内 `/admin` 对通过验签的任意会话开放，本演示**没有真实口令/权限体系**；容器默认只应绑
  `127.0.0.1`，**严禁暴露到公网或不可信网络**。
- 复现环境仅用于授权测试与教学。

## 本环境不展示什么（边界）

- 只演示 xmlseclibs 3.2.0 的 HMAC-SHA1 分支（空密钥与 null 密钥）；不涵盖 RSA/ECDSA 或 AES 加密路径。
- 不是完整的 SAML IdP/SP 产品（如 SimpleSAMLphp / OneLogin）；真实产品的默认配置是否会把空密钥传进
  `loadKey()` 不在本镜像覆盖范围内。
- 未镜像 3.2.1 修复版做对照；修复结论来自上游提交与测试。
- 扩展检索（`docs/CVE-2026-160417-nvd-candidates.md`）命中 6、候选 5、已选 0（全部为
  `other-product` 或 `version-mismatch`），因此没有候选 CVE 的复现交付。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160417 | PASS | 80 | evidence/CVE-2026-160417.pcap | poc/cve-2026-160417.py | REPORT-CVE-2026-160417.md | empty-key HMAC-SHA1 forged SAML assertion (NameID admin@example.test) accepted: POST /saml/acs HTTP 200 authenticated=true + session cookie, GET /admin HTTP 200 'Admin Console' as admin@example.test; controls: /admin no cookie 401, unsigned 401, wrong non-empty key 401; xmlseclibs 3.2.0 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
