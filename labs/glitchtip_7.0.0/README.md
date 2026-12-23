# GlitchTip 7.0.0 —— 复现镜像 + CVE-2026-156783 复现交付

本目录是交付根目录：一个 GlitchTip **7.0.0** 通用复现镜像（`role=repro`），以及两条漏洞的
PoC、抓包证据与复现报告：

- **CVE-2026-156783**（种子，用户指定）：已接受的邀请链接在 15 天内仍有效 → 已认证攻击者重放邀请链接
  把 owner 角色成员身份改派到自己账号、踢出合法成员
- **CVE-2026-155825**（NVD / CVE.org 关键词扩展发现，`discovered_from: CVE-2026-156783`）：遗留的
  issue 评论路由缺少作者/角色校验 → 任意组织成员可改写或删除他人评论（编辑后仍显示原作者）

交付文件：

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156783.md`、`REPORT-CVE-2026-155825.md`
- PoC：`poc/cve-2026-156783.py`、`poc/cve-2026-155825.py`；证据：`evidence/*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2026-156783-nvd-candidates.md`（命中 3、候选 2、已选 1 → 已复现 CVE-2026-155825）

## 镜像

- 交付镜像 tag：`glitchtip:7.0.0`；digest：`sha256:c6e82b957aa097ef9fe6db5e759c3e2e21b7a1358fe1188da8c663ab0088c537`
- 交付 tar：项目根 `glitchtip_7.0.0.tar`（sha256 与字节数见 `MANIFEST.json` 的 `image.tar_sha256` /
  `image.tar_bytes`；`docker load -i glitchtip_7.0.0.tar` 导入后镜像 ID 与 digest 一致）
- 单容器、两个实例 + 内置 PostgreSQL 17：
  - 容器 `:8000` = GlitchTip **7.0.0**（受影响）—— 官方 `glitchtip/glitchtip:7.0.0` 镜像树
  - 容器 `:8001` = GlitchTip **7.0.1**（上游修复版对照，commit
    `95aabc985d4f660565673fede493ef5d42ca7ce6`，`validate_token()` 拒绝已接受的邀请）—— 从官方
    `glitchtip/glitchtip:7.0.1` 镜像取出的应用树与它自带的 Python 3.15 运行时
  - 两个实例各自一个数据库（`glitchtip700` / `glitchtip701`），迁移在构建期完成、datadir 烘焙进镜像
  - 不用 Redis/Valkey（`VALKEY_URL=""` → DB cache/session/任务队列）；邮件关闭（`EMAIL_ENABLED=false`）
- 镜像内实验配置：`ENABLE_ORGANIZATION_CREATION=true`、`ENABLE_USER_REGISTRATION=true`、`DEBUG=false`、
  `SECRET_KEY=glitchtip-lab-secret-key-156783`、`GLITCHTIP_DOMAIN=http://127.0.0.1:28080`（7.0.0）/
  `http://127.0.0.1:28081`（7.0.1）
- 构建脚本与源码分析材料已归档到兄弟目录 `glitchtip_7.0.0_build/`（不在交付目录内）

## 导入镜像

```bash
docker load -i glitchtip_7.0.0.tar
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep '^glitchtip:7\.0\.0'
# 或自发现：
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E '^glitchtip:7\.0\.0$' | head -1)
echo "$IMG"          # glitchtip:7.0.0
```

## 启动

```bash
docker rm -f glitchtip_156783 2>/dev/null
docker run -d --name glitchtip_156783 \
  -p 127.0.0.1:28080:8000 \
  -p 127.0.0.1:28081:8001 \
  glitchtip:7.0.0
# 约 2–5 秒就绪（数据库已迁移）
for i in $(seq 1 60); do
  curl -s --noproxy '*' -o /dev/null http://127.0.0.1:28080/_health/ && \
  curl -s --noproxy '*' -o /dev/null http://127.0.0.1:28081/_health/ && break; sleep 1
done
docker port glitchtip_156783   # 8000/tcp -> 127.0.0.1:28080, 8001/tcp -> 127.0.0.1:28081
```

- **安全提示**：镜像内是实验用的固定 `SECRET_KEY`、开放注册与建组织，只用于本地复现；端口请只绑
  127.0.0.1，不要发布到公网或不可信网络。

## 一键验证

```bash
curl -s --noproxy '*' -o /dev/null -w '7.0.0 health -> %{http_code}\n' http://127.0.0.1:28080/_health/  # 200
curl -s --noproxy '*' -o /dev/null -w '7.0.1 health -> %{http_code}\n' http://127.0.0.1:28081/_health/  # 200
curl -s --noproxy '*' -o /dev/null -w '7.0.0 settings -> %{http_code}\n' http://127.0.0.1:28080/api/settings/  # 200
curl -s --noproxy '*' http://127.0.0.1:28080/api/settings/ | python3 -c "import json,sys; d=json.load(sys.stdin); print('7.0.0 version:', d.get('version'))"
curl -s --noproxy '*' http://127.0.0.1:28081/api/settings/ | python3 -c "import json,sys; d=json.load(sys.stdin); print('7.0.1 version:', d.get('version'))"
```

## 复现 CVE-2026-156783

```bash
# 直接跑 PoC（PoC 自己建用户/组织/邀请/接受/重放，两个实例都跑；可重复运行，邮箱带时间戳）
REPRO_NONCE=manual-nonce-156783 python3 poc/cve-2026-156783.py --target http://127.0.0.1:28080
# 末行应为：REPRO_VERDICT: PASS ...

# 一体化抓包 + nonce 绑定 + 校验 + 回写 MANIFEST
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156783.py \
  --project "$PWD" --target http://127.0.0.1:28080 --cve CVE-2026-156783 \
  --capture-filter "tcp port 28080 or tcp port 28081" --iface lo \
  --update-manifest --force
# 末行：REPRO_VERIFY: PASS
```

说明：PoC 开头有 1.0s、结尾有 1.5s 的延时，用来等 `dumpcap` 附着并让 pcapng 缓冲落盘；抓包过滤同时覆盖
7.0.0（28080，受影响）与 7.0.1（28081，对照），同一份 PCAP 里既有触发流量也有修复版对照流量。

## 扩展候选 CVE-2026-155825

```bash
# 直接跑 PoC（自建 owner/两名 member/非成员 + team/project + 投递事件生成 issue + 评论操作）
REPRO_NONCE=manual-nonce-155825 python3 poc/cve-2026-155825.py --target http://127.0.0.1:28080
# 末行应为：REPRO_VERDICT: PASS ...

# 一体化抓包 + nonce 绑定 + 校验 + 回写 MANIFEST
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-155825.py \
  --project "$PWD" --target http://127.0.0.1:28080 --cve CVE-2026-155825 \
  --capture-filter "tcp port 28080 or tcp port 28081" --iface lo \
  --update-manifest
# 末行：REPRO_VERIFY: PASS
```

该 CVE 影响 GlitchTip `through 7.0.3`，因此镜像里的 7.0.0 与 7.0.1 两个实例都复现成功（7.0.1 不是它的
修复版本）；对照是同一实例上的组织作用域评论路由（正确执行作者/manager/owner 检查 → 403）与非成员拒绝
（400）。

## 已知现象

- 首次启动约 2–5 秒（PostgreSQL 启动 + 两个 granian 进程；schema 已在构建期迁移）。
- 容器重启会沿用容器内已有数据库；要回到干净状态请 `docker rm -f` 后重新 `docker run`（镜像里的 datadir
  仍是空的出厂状态）。
- 邀请需要邀请方是组织 owner（邀请 `orgRole=owner` 需要 actor 角色 ≥ owner）；PoC 以 owner 身份邀请
  victim 为 owner。
- 7.0.0 邀请响应会返回 `inviteLink`（本实验邮件关闭，链接只能从这里拿）；真实部署同一链接会发到邀请邮件。
- 7.0.0 被 PoC 打过之后：新增组织（slug 形如 `gtlab-gt700-<ts>` / `cmt-cm700-<ts>`）与若干用户；
  不影响重复运行（邮箱带时间戳）。
- 扩展检索结果见 `docs/CVE-2026-156783-nvd-candidates.md`（已选 1 条并复现 PASS；另一条
  `CVE-2026-156924` 以 `other-product` 跳过，未复现）。

## 交付文件清单

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（schema=1）：镜像 digest、tar 校验和、CVE 条目、nonce、PCAP 绑定 |
| `REPORT-CVE-2026-156783.md` | 种子复现报告（结论 PASS、前置条件、环境、步骤、PCAP 逐请求摘要、边界） |
| `REPORT-CVE-2026-155825.md` | 扩展候选复现报告（结论 PASS） |
| `poc/cve-2026-156783.py` / `poc/cve-2026-155825.py` | 两条漏洞的 PoC（自包含，可重复运行，末行 `REPRO_VERDICT`） |
| `evidence/CVE-2026-156783.pcap` | 512 帧真实抓包（lo，filter `tcp port 28080 or tcp port 28081`） |
| `evidence/CVE-2026-155825.pcap` | 812 帧真实抓包（同 filter） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | PCAP 校验和与抓包溯源 |
| `docs/CVE-2026-156783-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索结果 + 复现结果 |
| `glitchtip_7.0.0.tar` | 镜像交付 tar（可通过 `docker load -i` 导入） |

## STATUS

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156783 | PASS | 512 | evidence/CVE-2026-156783.pcap | poc/cve-2026-156783.py | REPORT-CVE-2026-156783.md | GlitchTip 7.0.0: owner invite (orgRole=owner) -> victim accepted -> attacker replayed the same /api/0/accept/<id>/<token>/ link and got HTTP 200, membership row reassigned to the attacker with role=owner, attacker listed as org owner and invited a member (201), victim's GET /api/0/organizations/<slug>/ -> 404; GlitchTip 7.0.1 rejected the same replay with HTTP 403 'This invite has already been accepted' and the victim stayed owner |
| CVE-2026-155825 | PASS | 812 | evidence/CVE-2026-155825.pcap | poc/cve-2026-155825.py | REPORT-CVE-2026-155825.md | GlitchTip 7.0.0 (and 7.0.1): plain organization member B PUT /api/0/issues/<id>/comments/<cid>/ (legacy route) -> 200, a comment written by member A was rewritten and still shows author A; member B DELETE the legacy route -> 204 and A's comment disappeared; the same member B on the organization-scoped route got 403 ('Changing another member's comment requires the manager role or above'), a non-member outsider got 400 and the author's own edit succeeded (200) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
