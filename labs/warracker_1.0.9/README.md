# Warracker 1.0.9 —— 复现镜像与 4 条 CVE 复现交付

本目录是交付根目录：一个 Warracker **1.0.9** 通用复现镜像（`role=repro`），以及 4 条 Warracker `< 1.1.0`
漏洞的 PoC、抓包证据与复现报告（种子 CVE-2026-163637 + 3 条同产品扩展候选）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 漏洞报告：`REPORT-CVE-2026-163637.md`、`REPORT-CVE-2026-163636.md`、`REPORT-CVE-2026-163635.md`、`REPORT-CVE-2026-163634.md`
- PoC：`poc/cve-2026-163637.py`、`poc/cve-2026-163636.py`、`poc/cve-2026-163635.py`、`poc/cve-2026-163634.py`
- 证据：`evidence/CVE-*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-163637-nvd-candidates.md`（NVD API + CVE.org，命中 5、候选 4、已选 3；1 条版本不匹配被跳过）

| CVE | 类型 | 结论 | 报告 |
|---|---|---|---|
| CVE-2026-163637（种子） | Paperless-ngx 文档认领缺失授权（CWE-862，GHSA-mpp9-pffj-6qp4） | PASS | `REPORT-CVE-2026-163637.md` |
| CVE-2026-163636（扩展） | 团队备注写入缺失授权（CWE-862，GHSA-m6vc-fc4g-cr2h） | PASS | `REPORT-CVE-2026-163636.md` |
| CVE-2026-163635（扩展） | get_claims() 跨用户读取索赔（CWE-862/200，GHSA-ccrw-mvp2-g39g） | PASS | `REPORT-CVE-2026-163635.md` |
| CVE-2026-163634（扩展） | OIDC 回调未校验 email_verified 覆盖邮箱（CWE-863/200，GHSA-vgmm-hpcp-9cw9） | PASS | `REPORT-CVE-2026-163634.md` |

## 镜像

- 交付镜像 tag：`warracker:1.0.9`；digest：`sha256:d98eed0a93091d68a8d213f493a54ca7fd5dbf75b1a30caac2787a493d48b920`
- 外部 tar：由 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 绑定（`850813ef...`，314880000 字节），
  位于外部 tar 目录，不随交付目录保留。
- 构建：多阶段 `python:3.12-slim-bookworm` + 上游 1.0.9 `backend/requirements.txt`（venv）+ 容器内 PostgreSQL 15 +
  nginx。源码取自 `github.com/sassanix/Warracker` tag `1.0.9`。
- 瘦身：before 541610743 → after 305702139 字节（方法见 `MANIFEST.json` 的 `image.slimming`；JIT/LLVM bitcode、
  perl、文档/man/locale、pip、pycache 已剔除）。
- 构建文件与中间材料已归档到兄弟目录 `warracker_1.0.9_build/`（不在交付目录内）。
- 私有命名空间前缀由构建者本机决定；交付文档不写镜像前缀，按下面自发现命令取镜像名。

## 导入镜像

```bash
docker load -i <交付的 tar 文件>
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^warracker:1\.0\.9$' | head -1)
echo "$IMG"     # warracker:1.0.9
```

## 启动（通用环境）

```bash
docker run -d --name warracker-lab -p 127.0.0.1::80 "$IMG"
PORT=$(docker port warracker-lab 80/tcp | head -1 | sed 's/.*://')
# 等就绪（约 10–20 秒：容器内 PostgreSQL 初始化 + 迁移 + nginx/gunicorn）
for i in $(seq 1 60); do
  [ "$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/health")" = 200 ] && break
  sleep 2
done
curl -s --noproxy '*' "http://127.0.0.1:$PORT/api/health"   # {"status":"ok"}
```

容器内组件：

- nginx（容器 `:80`）→ gunicorn 2 workers（Warracker 1.0.9，`127.0.0.1:5000`），前端静态文件在 `/var/www/html`。
- 容器内 PostgreSQL 15（`127.0.0.1:5432`，库 `warranty_db`，用户 `warranty_user`），启动时自动执行上游迁移。
- 本地 mock Paperless-ngx（`127.0.0.1:8000`，仅容器内可达），实现 Warracker 用到的只读端点
  （`/api/documents/`、`<id>/`、`preview/`、`download/`、`thumb/`），token 为 `lab-paperless-token-163637`，
  固定文档 999001–999004（内容标记 `PAPERLESS-DOC-SECRET-CONTENT-99900x`）。
- 每次验证请使用**全新容器**（PoC 依赖全新数据库：首个注册用户成为管理员）。

## 一键验证（各 CVE）

```bash
# 3 个 API 类 CVE（163637 / 163636 / 163635）：通用环境即可
bash <kit>/scripts/repro-verify.sh poc/cve-2026-163637.py --target "http://127.0.0.1:${PORT}" \
    --cve CVE-2026-163637 --project . --capture-port "${PORT}" --update-manifest
# 同理：poc/cve-2026-163636.py（CVE-2026-163636）、poc/cve-2026-163635.py（CVE-2026-163635）

# CVE-2026-163634（OIDC）：需在启动容器时用环境变量启用 OIDC 并把 issuer 指向 PoC 在宿主机监听的
# mock IdP（端口 18443；PoC 默认绑定 0.0.0.0:18443，可用 --idp-port 或 OIDC_IDP_PORT 改）：
HOSTIP=$(hostname -I | awk '{print $1}')
docker run -d --name warracker-oidc \
  -e OIDC_ENABLED=true -e OIDC_PROVIDER_NAME=labidp \
  -e OIDC_CLIENT_ID=warracker-lab-client -e OIDC_CLIENT_SECRET=lab-client-secret-163634 \
  -e OIDC_ISSUER_URL="http://${HOSTIP}:18443" -e OIDC_SCOPE="openid email profile" \
  -p 127.0.0.1::80 "$IMG"
PORT=$(docker port warracker-oidc 80/tcp | head -1 | sed 's/.*://')
bash <kit>/scripts/repro-verify.sh poc/cve-2026-163634.py --target "http://127.0.0.1:${PORT}" \
    --cve CVE-2026-163634 --project . --capture-port "${PORT}" --update-manifest
```

- 末行应为 `REPRO_VERIFY: PASS`；每条 PASS 的 nonce、PCAP sha256、帧数见 `MANIFEST.json` 与
  `evidence/SHA256SUMS`。
- `poc/cve-2026-163634.py` 在宿主机内嵌一个仅用标准库的 mock OIDC IdP（discovery/jwks/authorize/token/userinfo，
  RS256 一次性私钥签名，`email_verified=false`），并模拟浏览器完成 `/api/oidc/login` → `/api/oidc/callback`
  的重定向流程；因此运行期间会临时监听宿主机 `0.0.0.0:18443`。
- 结束后清理实验容器：`docker rm -f warracker-lab warracker-oidc`。

## 环境差异与边界（如实说明）

- Paperless-ngx 用容器内本地 mock 替代（与上游 1.0.9 测试套件 `tests/mock_paperless.py` 思路一致），
  用于 CVE-2026-163637；其余 3 条漏洞不依赖 Paperless。
- 真实部署中 PostgreSQL 与 Paperless-ngx 是独立容器；本镜像把两者放进同一容器以便单镜像交付。
- 基础镜像为 `python:3.12-slim-bookworm`（上游 Dockerfile 为 `3.15-slim-trixie`），Python 依赖按 1.0.9
  `backend/requirements.txt` 安装。
- 未在 1.1.0 修复版上做对照运行；各报告列出了对应的上游修复 commit。
- CVE-2026-163634 用启动环境变量配置 OIDC（上游 Compose 支持的方式）；由于镜像上游默认 `optimized` 模式有 2 个
  预加载 gunicorn worker，通过管理设置热重注册 OIDC 只会落在处理该请求的 worker 上，故未采用热重注册路径。

## 安全提示

- 镜像内的 `warranty_password`、`lab-paperless-token-163637`、`lab-client-secret-163634`、PoC 中的一次性
  RSA 私钥与实验口令均为**实验用弱口令/测试密钥**，仅用于本地复现；严禁把容器暴露到公网或不可信网络。
- 镜像以 root 启动（supervisord 管理 nginx/gunicorn/mock），只应在本机/隔离实验环境运行。


## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163637 | PASS | 121 | evidence/CVE-2026-163637.pcap | poc/cve-2026-163637.py | REPORT-CVE-2026-163637.md | attacker=attacker_908e2f2b0e(id 3) squatted unclaimed Paperless doc 999003 via POST /api/warranties (201), read it via GET /api/paperless-file/999003 (200, body contains PAPERLESS-DOC-SECRET-CONTENT-999003); victim read returned 403 and victim link returned 403 paperless_document_not_owned; controls: owned doc 999001 blocked (403), strict ownership=true blocked unclaimed 999004 claim (403/read 404) and strict=false re-allowed it (201/200) |
| CVE-2026-163636 | PASS | 53 | evidence/CVE-2026-163636.pcap | poc/cve-2026-163636.py | REPORT-CVE-2026-163636.md | non-owner attacker=attackerN_502d8b9e2f(id 3) POSTed note 'NOTE-INJECTED-BY-ATTACKER-502d8b9e2f' to victim warranty id=1 -> 201 and victim GET notes lists it (author=attackerN_502d8b9e2f); controls: attacker PUT/DELETE/POST claims -> 404, anonymous POST notes -> 401, while global view only granted READ of the warranty |
| CVE-2026-163635 | PASS | 53 | evidence/CVE-2026-163635.pcap | poc/cve-2026-163635.py | REPORT-CVE-2026-163635.md | non-owner attacker=attackerC_15c9af3f23(id 3) GET /api/warranties/1/claims -> 200 returning victim claim 'CLM-SECRET-9911-15c9af3f23', description 'SECRET-CLAIM-DESCRIPTION-15c9af3f23' and resolution 'SECRET-RESOLUTION-15c9af3f23' identical to owner's response; controls: anonymous 401, claim documents endpoint 404 for non-owner, global listing carries no claim metadata |
| CVE-2026-163634 | PASS | 200 | evidence/CVE-2026-163634.pcap | poc/cve-2026-163634.py | REPORT-CVE-2026-163634.md | with email_verified=false, OIDC returning user sub=attacker-sub-163634 first asserted victim1@lab.local -> exact-collision UPDATE crashed callback (oidc_error=internal_error, victim email unchanged), then asserted case variant Victim1@lab.local -> login succeeded and account email was overwritten to Victim1@lab.local while local victim keeps victim1@lab.local (two accounts share LOWER(email)); control: new OIDC sub with victim email was blocked (email_conflict_local_account) |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
