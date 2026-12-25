# Perforce Helix Authentication Service 2026.1 —— CVE-2026-149110 复现环境

本目录是 Perforce Helix Authentication Service (HAS) 2026.1 的可复现 Docker 环境与
CVE-2026-149110（SAML 断言伪造，CVSS 9.3，CWE-1188/CWE-1394）的证据链交付物。

## 交付物

| 路径 | 说明 |
|---|---|
| `helix-auth-service-2026.1.tar` | 离线镜像包（`docker load` 后为 `helix-auth-service:2026.1`），sha256/字节数见 `MANIFEST.json` |
| `poc/cve-2026-149110.py` | 独立 PoC：用公开 sample 私钥离线伪造已签名 SAML 断言并 POST 到 HAS `/saml/validate`，含 3 个负对照 |
| `evidence/CVE-2026-149110.pcap` | 本次验证的真实抓包（58 帧，sha256 见 `evidence/SHA256SUMS`） |
| `REPORT-CVE-2026-149110.md` | 复现报告（结论 PASS、pcap 逐事务摘要、边界） |
| `docs/CVE-2026-149110-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索记录（0 个已选候选） |
| `MANIFEST.json` | 交付契约（镜像 digest / tar / CVE 结论 / pcap sha256 / nonce / verified_at） |

## 快速开始

```bash
# 1) 导入镜像
docker load -i helix-auth-service-2026.1.tar
docker images | grep helix-auth-service      # 期望：helix-auth-service:2026.1

# 2) 启动（默认端口 3000；镜像内置 ENV PORT=3000，默认 HTTP 协议、默认 sample 证书/私钥，
#    不需要任何额外环境变量即可触发 CVE-2026-149110）
docker run -d --name has-repro -p 127.0.0.1:3300:3000 helix-auth-service:2026.1

# 3) 等健康检查通过后访问（宿主机端口 3300）
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:3300/        # 200
curl --noproxy '*' -s http://127.0.0.1:3300/saml/idp/metadata | head -20              # 发布公开 sample 证书

# 4) 跑 PoC（需要 python3 + cryptography：pip install cryptography）
python3 poc/cve-2026-149110.py --target http://127.0.0.1:3300
# 末行：REPRO_VERDICT: PASS ...

# 5) 严格校验（可选，重跑抓包，需要 dumpcap/tshark）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-149110.py --target http://127.0.0.1:3300 \
    --cve CVE-2026-149110 --project . --capture-port 3300 --force --update-manifest

# 6) 清理
docker rm -f has-repro
```

（`$KIT` 是 `vul` 插件 kit 目录；拿不到时直接用第 4 步的 PoC 输出判定也足够。）

## 端口 / 协议 / 凭据

- 容器端口：3000（HTTP，`PROTOCOL` / `SVC_BASE_URI` 均未设置时的默认值，也是镜像的 `EXPOSE 3000`）。
- 默认凭据：无（未开启 admin 界面 / SCIM；`/saml/validate` 在 HTTP 模式下按 `isClientAuthorized` 逻辑放行）。
- 验证方式：`verify-image.sh` 实测 `GET /` → HTTP 200，标题 `P4 Authentication Service`；本目录的 PoC 触发
  `POST /saml/validate` → HTTP 200 返回伪造的 `nameID`。

## 漏洞复现要点（一句话）

`defaults.env` 把 `CERT_FILE`/`KEY_FILE` 指向仓库自带的 sample 证书/私钥（`certs/server.crt`、`certs/server.key`，
私钥公开），`SAML_CERT_FILE`/`SAML_KEY_FILE` 未设置时 `saml.js` 回退使用它们作为 SAML IdP 签名/校验密钥。
因此未认证攻击者可用公开的 sample 私钥离线伪造已签名 SAML 断言（任意 NameID，如 `admin@example.com`），
被 HAS `/saml/validate`（以及任何从 `/saml/idp/metadata` 取信的 SP）接受。三个负对照（随机密钥签名、篡改
NameID、空断言）均返回 HTTP 400 `Invalid document signature`。

## 已知现象

- 容器启动后日志会出现 `www: use kill -USR2 1 to reload configuration`，属正常。
- `GET /` 返回内置登录页（HTTP 200，`P4 Authentication Service`）。
- `/saml/idp/metadata` 无需认证即可取得 IdP 签名证书（至今仍是公开 sample 证书）。
- 在 2026.2（修复版）中同样操作返回 HTTP 500 `SAML IdP is not available; check the service logs`，启动日志报
  `CERT_FILE/KEY_FILE is a sample certificate or key ...`——交付镜像为 2026.1（受影响版本）。

## 安全声明

- 本镜像仅用于**授权测试与漏洞复现**，未做任何生产加固：默认 HTTP 无 TLS、默认 `SESSION_SECRET`、
  默认 sample 证书与私钥、`/saml/validate` 无客户端证书校验。
- 启动时 `-p 127.0.0.1:3300:3000` 仅绑定本机回环；若改用 `-P` 或 `-p 3000:3000` 会发布到宿主所有接口，
  **严禁暴露到公网或不可信网络**。
- 容器不使用 `--privileged` / `--cap-add` / `--device` / `--network host`，未改动宿主机网络或 Docker 配置。

## 边界与限制

- 完整上游 IdP 的浏览器登录链（`/saml/login → IdP → /saml/success`）未搭建；PoC 直接伪造断言并打到 HAS 的
  断言校验端点 `/saml/validate`（与 SP 侧相同的 node-saml + xml-crypto 签名校验代码路径）。
- HTTPS + `CLIENT_CERT_CN/FP` 模式下的 `/saml/validate` 未测试（需要 mTLS 客户端证书与 CA 配置）。
- 扩展复现：`expand` 检索 0 个已选候选（详见 `docs/CVE-2026-149110-nvd-candidates.md`）。
- 详见 `REPORT-CVE-2026-149110.md` §7。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-149110 | PASS | 58 | evidence/CVE-2026-149110.pcap | poc/cve-2026-149110.py | REPORT-CVE-2026-149110.md | sample-key forged SAML Response accepted at http://127.0.0.1:3300/saml/validate: HTTP 200 nameID=admin@example.com sessionIndex=REQ-CVE-2026-149110 issuer=urn:auth-service:idp; controls rejected (random key HTTP 400, tampered HTTP 400, empty HTTP 400) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
