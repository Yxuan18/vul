# joserfc 1.7.7 —— 复现镜像 + CVE-2026-156781 复现交付

本目录是交付根目录。包含一个基于 `joserfc` **1.7.7**（PyPI `joserfc==1.7.7`，漏洞版）与
`joserfc==1.8.0`（修复对照，同一镜像内另一套 `--target` 安装）的复现镜像（`role=repro`）与一条
漏洞复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156781`（CVSS 3.1 **7.4 HIGH**，CWE-184）：`OctBinding.import_from_bytes()` 的
  denylist 不完整 —— 1.7.7 只按前缀分派 loader，X.509 证书 PEM、带前缀 banner 的公钥 PEM、以及
  `k` 里放证书字节的 oct JWK 都被接受为 HMAC（oct）密钥。应用把公开的非对称公钥材料传给
  `OctKey.import_key()` 当 HS256 secret 时，知道该公开材料的人即可用同一字节伪造 `sub=admin` 的
  HS256 token。1.8.0 改为对整个输入尝试全部 key/证书 loader 并抛
  `ValueError: Asymmetric public keys must not be used as oct keys`。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156781.md` —— 漏洞复现报告
- `poc/cve-2026-156781.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）；内嵌演示用的公开证书/公钥 PEM
- `evidence/CVE-2026-156781.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156781-nvd-candidates.md` —— NVD/CVE.org 扩展检索候选文档（关键词 `joserfc`，
  通道 `api+cveorg`；命中 10、候选 9，全部 `version-mismatch` 跳过，`selected=0`，未复现额外 CVE）
- `joserfc_1.7.7.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156781 | PASS | 146 | evidence/CVE-2026-156781.pcap | poc/cve-2026-156781.py | REPORT-CVE-2026-156781.md | joserfc 1.7.7 把公开材料当 HS256 密钥：证书 PEM / 前缀包装公钥 PEM / oct JWK(cert in k) 伪造 sub=admin token 在 /api/v1/admin,/api/v1/records,/api/v1/audit 全部 200 并回读 ADMIN-CONSOLE-EXPORT-156781/CUSTOMER-RECORDS-156781/AUDIT-LOG-156781（3/3，含 nonce）；无 token 3/3 与随机密钥伪造 3/3 均 401；1.8.0 同一 token 全部 401 hmac_key_material_rejected（3/3） |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i joserfc_1.7.7.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'joserfc:1.7.7$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `joserfc:1.7.7` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（与上游的差异）

- 基础镜像 `python:3.12-slim`（经本机镜像加速器拉取）；镜像内两份独立 `pip install --target`：
  `/opt/jos177`（`joserfc==1.7.7`）与 `/opt/jos180`（`joserfc==1.8.0`），依赖 `cryptography==51.0.1`、
  `cffi==2.1.1`、`pycparser==3.12`。
- 构建材料归档在兄弟目录 `_build/docker/`（`Dockerfile`、`app.py`、`start.sh`、`rsa_cert.pem`、
  `rsa_pub.pem`；`_build/work/` 另有生成用私钥，不进镜像、不交付）。
- `/app/start.sh` 拉起两个完全相同代码、不同 joserfc 版本的网关进程（`/app/app.py`，纯标准库
  `http.server`）：
  - 容器 `8000` → `joserfc 1.7.7`（漏洞版，label `joserfc-1.7.7-vulnerable`）
  - 容器 `8001` → `joserfc 1.8.0`（修复对照，label `joserfc-1.8.0-fixed`）
- 端点（都要求 `Authorization: Bearer <HS256 JWT>`，`sub=admin` 才返回数据，并回显 `X-Repro-Nonce`）：
  - `GET /healthz` —— 版本与三个路由各自 key 的 `loaded`/`error` 状态
  - `GET /api/v1/admin` —— 应用把 **X.509 证书 PEM 字节**传给 `OctKey.import_key()` 当 HS256 secret；
    返回 `ADMIN-CONSOLE-EXPORT-156781`
  - `GET /api/v1/records` —— 应用把 **带前缀 banner 的公钥 PEM**（`key-id: ...\n-----BEGIN PUBLIC KEY-----`）
    传给 `OctKey.import_key()`；返回 `CUSTOMER-RECORDS-156781`
  - `GET /api/v1/audit` —— 应用把 **oct JWK `{"kty":"oct","k": base64url(证书 PEM)}`** 传给
    `OctKey.import_key()`；返回 `AUDIT-LOG-156781`
- 这份 `rsa_cert.pem` / `rsa_pub.pem` 是演示用的**公开**材料（同字节内嵌在交付 PoC 里）；攻击者不需要
  任何服务端秘密。

## 启动与访问

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'joserfc:1.7.7$' | head -1)
docker run -d --name joserfc156781-target \
    -p 127.0.0.1:18000:8000 -p 127.0.0.1:18001:8001 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18000/healthz   # joserfc 1.7.7, keys loaded=true
curl --noproxy '*' -sS http://127.0.0.1:18001/healthz   # joserfc 1.8.0, keys loaded=false
```

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash <kit>/scripts/repro-verify.sh poc/cve-2026-156781.py \
    --target "http://127.0.0.1:18000" --cve CVE-2026-156781 \
    --capture-filter "tcp port 18000 or tcp port 18001" --iface lo \
    --force --update-manifest --project "$PWD"
```

手工最小复现（PoC 自己用标准库 `hmac` 伪造 token，不需要安装 joserfc）：

```bash
python3 poc/cve-2026-156781.py --target http://127.0.0.1:18000 --fixed-target http://127.0.0.1:18001
```

## 默认凭据

**无凭据体系** —— 镜像里没有真实用户或口令。三个端点的 HS256 校验密钥就是上面那份**公开**的证书/
公钥材料（这正是被复现的误配场景）：用该公开材料签 `sub=admin` 的 HS256 token，在 1.7.7 网关上 200
并回读机密演示数据。对照：不带 token → 401；用未知随机密钥签的 token → 401。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **1.7.7 只在健康检查里出现 `loaded: true`，启动日志里有 `SecurityWarning`**：证书 PEM 被接受时
   joserfc 仅发 warning（`This key should not be used as an oct key`）不抛异常；带前缀公钥连 warning
   都没有 —— 这正是 CVE-2026-156781。
2. **1.8.0 对照网关不崩溃而是 401**：为了在 HTTP 层做对照，`app.py` 把 `OctKey.import_key()` 的
   `ValueError` 记为 `hmac_key_material_rejected` 并返回 401；真实应用在 1.8.0 下通常会在启动/取 key
   阶段就失败。
3. **`/healthz` 的 `joserfc` 字段**是各进程实际导入的 joserfc 版本（`1.7.7` / `1.8.0`），可直接验证
   两个端口确实跑的是不同版本。
4. **抓包可能 0 帧**：若自写 PoC 没有预热/收尾延迟，请参考交付 PoC 的 `sleep(0.8)` 与 `sleep(1.5)`；
   两个端口都要抓时用 `--capture-filter "tcp port 18000 or tcp port 18001"`。
5. **容器以 root 运行**：`http.server` 未设非 root 用户（不影响漏洞判定）。
6. **PyPI 的 joserfc 需要 `cryptography`**：宿主机若为更新 Python 无法直接 `pip install`，请在镜像内
   （Python 3.12）运行。

## 安全声明（必读）

该镜像演示「公钥材料误配为 HS256 密钥」的脆弱网关：知道公开证书/公钥字节的任何人都能读到受保护
演示数据；`-P` 会把端口发布到宿主机所有接口。**仅在隔离的本地实验网络使用，严禁暴露公网、办公网
或任何不可信网络。** 本 README 的启动命令已把端口绑定在 `127.0.0.1`。用完及时
`docker rm -f joserfc156781-target`。

## 这个交付不展示什么（边界）

- 不展示「应用使用正常随机对称密钥」的场景（此漏洞不成立），不把本漏洞包装成默认配置可利用。
- 不展示 DER 证书 / SSH 公钥 / `-----BEGIN RSA PUBLIC KEY-----` 等其它形态；只实测证书 PEM、
  带前缀公钥 PEM、oct JWK(cert in k) 三种。
- 不展示 JWE / RS256 / ES256 路径与 `KeySet` / 远端 JWKS 集成。
- 1.8.0 修复对照与 1.7.7 漏洞版在**同一交付镜像**内（两套 `--target` 安装分别监听 8000/8001），
  PoC 一次运行同时请求两侧，PCAP 覆盖两边流量。
- 不展示容器逃逸或宿主影响。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-156781.md` —— 漏洞复现报告
- `poc/cve-2026-156781.py` —— 可独立运行的 PoC
- `evidence/CVE-2026-156781.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-156781-nvd-candidates.md` —— 扩展检索候选文档
- `joserfc_1.7.7.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
