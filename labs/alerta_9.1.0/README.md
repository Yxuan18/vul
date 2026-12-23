# Alerta 9.1.0 —— 复现镜像 + CVE-2026-156577 复现交付

本目录是交付根目录：一个 Alerta **9.1.0** 通用复现镜像（`role=repro`），以及 CVE-2026-156577
（`@permission` 装饰器缺失授权检查 → 未认证访问管理/写 API，最终重置管理员口令接管实例）的
PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156577.md`
- PoC：`poc/cve-2026-156577.py`；证据：`evidence/CVE-2026-156577.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-156577-nvd-candidates.md`（命中 22、候选 21、已选 0，未扩张）

## 镜像

- 交付镜像 tag：`alerta:9.1.0`；digest：`sha256:ba64efc179263e8141d0f3a91cfc73f601c6bfa021b08768aa94cf7fd9108be9`
- 交付 tar：项目根 `alerta_9.1.0.tar`（`tar_sha256=7f7e1c55ef404e74ff482419d8731034a3ba1f55b91bf9845ae94129dcd51584`，`tar_bytes=649452544`）
- 构建：`docker.1ms.run/library/python:3.12-slim` + apt 安装 PostgreSQL 17 + 两个独立 venv：
  - `/opt/alerta-910` = `alerta-server==9.1.0`（受影响）+ `psycopg2-binary==2.9.13`
  - `/opt/alerta-911` = `alerta-server==9.1.1`（上游修复版，对照）+ `psycopg2-binary==2.9.13`
- 构建文件与源码分析材料已归档到兄弟目录 `alerta_9.1.0_build/`（不在交付目录内）。
- 镜像本身不含私有前缀；私有命名空间前缀由构建者本机决定（见下面自发现命令）。

## 导入镜像

```bash
docker load -i alerta_9.1.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^alerta:9\.1\.0$' | head -1)
echo "$IMG"          # alerta:9.1.0
sha256sum alerta_9.1.0.tar   # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动

```bash
docker run -d --name alerta_156577 \
  -p 127.0.0.1:28080:8080 \
  -p 127.0.0.1:28081:8081 \
  alerta:9.1.0
# 等就绪（约 10–25 秒：PostgreSQL initdb + 两个 alerta 实例 + seed）
for i in $(seq 1 60); do docker logs alerta_156577 2>&1 | grep -q 'lab ready' && break; sleep 2; done
docker logs alerta_156577 | tail -3
docker port alerta_156577    # 8080/tcp -> 127.0.0.1:28080, 8081/tcp -> 127.0.0.1:28081
```

- 容器内 :8080 = **alerta-server 9.1.0**（受影响）；:8081 = **alerta-server 9.1.1**（修复版对照）。
- 两个实例的配置相同（`/etc/alertad-910.conf` / `/etc/alertad-911.conf`，由 `ALERTA_SVR_CONF_FILE` 指定）：
  `AUTH_REQUIRED=True`、`ALLOW_READONLY=True`、`READONLY_SCOPES=['read']`、`AUTH_PROVIDER='basic'`、
  `ADMIN_USERS=['admin@alerta.io']`、`ALLOWED_EMAIL_DOMAINS=['alerta.io']`、`SIGNUP_ENABLED=False`。
- 数据库：容器内 PostgreSQL 17（`127.0.0.1:5432`），两个库 `alerta910` / `alerta911`，不映射到宿主。
- 启动时自动 seed 的实验数据（两个实例相同）：
  - 管理员 `admin@alerta.io` / 口令 `AdminPassw0rd156577`
  - 管理员 API key `alerta-admin-key-156577`（scopes `admin, write, read`）
  - 权限 `perm-viewer-156577`（`match=viewer`，scopes `[read]`）
  - 受害者只读 API key `alerta-victim-key-156577`（user `admin@alerta.io`，scopes `[read]`）
- **安全提示**：这些口令/密钥是实验用的弱口令，镜像只用于本地复现；不要发布到公网或不可信网络。

## 一键验证

```bash
curl -s --noproxy '*' -o /dev/null -w '9.1.0 anon GET /alerts -> %{http_code}\n' http://127.0.0.1:28080/alerts  # 200
curl -s --noproxy '*' -o /dev/null -w '9.1.1 anon GET /alerts -> %{http_code}\n' http://127.0.0.1:28081/alerts  # 200
curl -s --noproxy '*' -o /dev/null -w '9.1.0 anon GET /users  -> %{http_code}\n' http://127.0.0.1:28080/users   # 200（漏洞）
curl -s --noproxy '*' -o /dev/null -w '9.1.1 anon GET /users  -> %{http_code}\n' http://127.0.0.1:28081/users   # 401（已修复）
```

复现 CVE-2026-156577（PoC 自带基线重置，可重复运行；会改 9.1.0 实例的口令/权限/删 key）：

```bash
REPRO_NONCE=manual-nonce-156577 python3 poc/cve-2026-156577.py --target http://127.0.0.1:28080
# 末行应为：REPRO_VERDICT: PASS ...
```

一体化抓包 + nonce 绑定 + 校验（需要 dumpcap/tshark，见插件 preflight）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156577.py \
  --project "$PWD" --target http://127.0.0.1:28080 --cve CVE-2026-156577 \
  --capture-filter "tcp port 28080 or tcp port 28081" --iface lo \
  --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

说明：PoC 开头有 1.0s、结尾有 1.5s 的延时，用来等 `dumpcap` 附着并让 pcapng 缓冲落盘；抓包过滤同时覆盖
9.1.0（28080）与 9.1.1（28081），同一份 PCAP 中既有触发流量也有修复版对照流量。

## 已知现象

- 首次启动约 10–25 秒（PostgreSQL `initdb` + 建库 + 两个实例初始化 schema + seed）；日志出现
  `[entrypoint] lab ready: ...` 后即可用。
- 容器重启会重新使用容器内已建好的数据库与已 seed 数据（`seed.py` 幂等：perm / victim key 已存在则跳过）；
  想回到干净状态请 `docker rm -f` 后重新 `docker run`。
- Alerta 上游 `AUTH_REQUIRED` / `ALLOW_READONLY` 默认都是 `False`，本漏洞需要两者都启用（镜像即此配置）。
- 9.1.0 被 PoC 打过之后：perm scopes 变成 `[admin]`、victim key 被删、管理员口令变成
  `AttackerTakeover-A-156577`；PoC 下次运行会用管理员 key 把这些基线重置回去。
- 扩展检索（`docs/CVE-2026-156577-nvd-candidates.md`）没有可选候选（21 条候选全部 skipped），未扩张复现。

## 交付文件清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1）：镜像 digest、tar 校验和、CVE 条目、nonce、PCAP 绑定 |
| `REPORT-CVE-2026-156577.md` | 复现报告（结论 PASS、前置条件、环境、步骤、PCAP 逐请求摘要、边界） |
| `poc/cve-2026-156577.py` | PoC（自包含，可重复运行，末行 `REPRO_VERDICT`） |
| `evidence/CVE-2026-156577.pcap` | 296 帧真实抓包（lo，filter `tcp port 28080 or tcp port 28081`） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | PCAP 校验和与抓包溯源 |
| `docs/CVE-2026-156577-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索结果 |
| `alerta_9.1.0.tar` | 镜像交付 tar（可通过 `docker load -i` 导入） |

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156577 | PASS | 296 | evidence/CVE-2026-156577.pcap | poc/cve-2026-156577.py | REPORT-CVE-2026-156577.md | alerta 9.1.0 (AUTH_REQUIRED=True, ALLOW_READONLY=True) allowed anonymous GET /users (leaked admin@alerta.io), PUT /perm/perm-viewer-156577 [read]->[admin], DELETE /key/alerta-victim-key-156577 (200 then 404), PUT /user/<admin_id> password reset (attacker password Basic-auth GET /users 200, bootstrap password 401); same requests on alerta 9.1.1 returned 401 and left perm/key/password unchanged |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
