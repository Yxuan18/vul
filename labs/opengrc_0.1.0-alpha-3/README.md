# OpenGRC 0.1.0-alpha-3 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162531 | PASS | 110 | evidence/CVE-2026-162531.pcap | poc/cve-2026-162531.py | REPORT-CVE-2026-162531.md | 低权限 Internal Auditor 调 GET /api/audits/1?with=manager.breezySessions -> HTTP 200 返回 lab.victim@opengrc.local 的 two_factor_secret 与恢复码（8 条），对照默认 show/直读用户(403)无泄露；同接口 ?with=truncate 触发 TRUNCATE TABLE audits，被 MySQL 外键约束拒绝(1701)，表未清空 1->1 |
| CVE-2026-161941 | PASS | 154 | evidence/CVE-2026-161941.pcap | poc/cve-2026-161941.py | REPORT-CVE-2026-161941.md | 无任何角色的已登录用户 lab.norole（/app/audits 403、/app/policies 403）GET /app/priv-storage/exports/lab-audit-evidence-export.txt -> HTTP 200 返回私有审计证据导出（marker LAB-PRIVATE-EXPORT-7f3a1）；GET /media/exports/lab-audit-evidence-export.txt -> HTTP 200 同文件；GET /survey-attachment/1/download -> HTTP 200 返回问卷附件（marker LAB-SURVEY-ATTACHMENT-9c2e）；对照：未认证三条路由均 302 -> /app/login |
| CVE-2026-161572 | PASS | 299 | evidence/CVE-2026-161572.pcap | poc/cve-2026-161572.py | REPORT-CVE-2026-161572.md | 只读用户 lab.regular（Regular User；/app/policies/1/edit 403、/app/standards/1/edit 403）经 Livewire 在 /app/policies 调用 BulkAction updateOwner（loadTable HTTP 200, mountAction HTTP 200, callMountedAction HTTP 200）把策略 1 的 owner admin@opengrc.local -> Lab Auditor；在 /app/standards 调用 Action set_in_scope（loadTable HTTP 200, mountAction HTTP 200, callMountedAction HTTP 200）把标准 1 状态 Draft -> In Scope；对照：未认证访问两列表页 302 -> /app/login |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 交付物

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、tar sha256/bytes、瘦身审计、3 条 PASS 条目） |
| `REPORT-CVE-2026-162531.md` | 种子 CVE 复现报告（API `?with=` 不安全反射：2FA 泄露 / truncate 尝试） |
| `REPORT-CVE-2026-161941.md` | 扩展候选 1 复现报告（私有文件下载路由缺失授权） |
| `REPORT-CVE-2026-161572.md` | 扩展候选 2 复现报告（Filament 后台动作缺失权限校验） |
| `poc/cve-*.py` | 三条 CVE 的单文件 PoC（可独立运行，末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-*.pcap` | 三条 CVE 的真实抓包（`evidence/SHA256SUMS` 校验） |
| `evidence/MAP.tsv` | 抓包元数据（nonce / 接口 / 帧数 / sha256） |
| `docs/CVE-2026-162531-nvd-candidates.md` | NVD / CVE.org 关键词扩展检索记录与复现结果 |

镜像 tar **不在交付目录内**：`opengrc_0.1.0-alpha-3.tar`（952945664 字节，sha256
`cf370144321b266d5a14e97c676db8bad5a7b527ac7027ff22ec96e00273c9c2`，与 `MANIFEST.json` 的
`image.tar_sha256` / `image.tar_bytes` 一致）。交付方把它放在外部 tar 目录（本次为
`/home/wsl/chat/docker_tar/`）；拿到 tar 后：

```bash
sha256sum opengrc_0.1.0-alpha-3.tar   # 应等于上面的 sha256
docker load -i opengrc_0.1.0-alpha-3.tar
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep opengrc
# 期望：opengrc:0.1.0-alpha-3  34cba04bd571（digest sha256:34cba04bd57166f17c38ada526ea70273a8d779792aa008815f1e0c7b4409084）
```

## 2. 镜像与瘦身审计

- 镜像：`opengrc:0.1.0-alpha-3`，role `repro`，digest
  `sha256:34cba04bd57166f17c38ada526ea70273a8d779792aa008815f1e0c7b4409084`（922058665 字节）
- 内容：单容器 = Apache 2.4 + PHP 8.4（mod_php）+ 本地 MariaDB 10.11 + OpenGRC `v0.1.0-alpha-3`
  源码 + 已编译前端资源（`public/build`）+ Composer 生产依赖；入口脚本内嵌实验夹具
- 瘦身审计（`MANIFEST.json` `image.slimming`）：profile `repro-rebuild`，
  `before_bytes=1413067335`（单阶段基线镜像，未交付）→ `after_bytes=922058665`（约 −34.7%），
  `verified_digest` = 当前 digest
- 方法：`multi-stage-build`、`split-assets-vendor-build-stages`、`slim-php-apache-bookworm-base`、
  `apt-no-install-recommends-same-layer-clean`、`purge-build-toolchain-after-ext-build`、
  `drop-node-modules-and-build-stage`、`copy-chown-avoid-duplicate-layer`

## 3. 启动

```bash
docker run -d --name w047-opengrc-repro -p 127.0.0.1:18147:80 opengrc:0.1.0-alpha-3
# 等首次初始化（约 30–40 秒）：
for i in $(seq 1 40); do
  code=$(curl -sS --noproxy '*' -m 3 -o /dev/null -w '%{http_code}' http://127.0.0.1:18147/health || true)
  [ "$code" = "200" ] && break; sleep 4
done
curl -sS --noproxy '*' http://127.0.0.1:18147/health   # {"status":"ok"}
```

- 端口只绑定宿主回环 `127.0.0.1`（不要暴露到公网）。查看端口：`docker port w047-opengrc-repro`。
  注意 `-P` 每次会重新随机分配宿主端口，需要固定端口请显式 `-p 127.0.0.1:<端口>:80`。
- 容器入口脚本（`/usr/local/bin/docker-entrypoint-lab.sh`）在启动时依次：初始化并启动 MariaDB →
  建库 `opengrc` / 用户 `opengrc_user` → `php artisan migrate --force` → 首次种子（设置、管理员、
  角色权限）→ 实验夹具 `/opt/lab/lab-seed.php` → 启动 Apache。就绪前 `/health` 会连接失败或 500。
- 存储目录在容器内（数据卷非持久）；每次 `docker rm -f` 后重新 `docker run` 即回到干净的初始夹具。

## 4. 默认凭据与实验夹具

可用环境变量覆盖：`ADMIN_EMAIL`、`ADMIN_PASSWORD`、`DB_DATABASE`、`DB_USERNAME`、`DB_PASSWORD`、
`APP_DEBUG`、`APP_URL`、`APP_KEY`（默认每次启动随机生成，见 §7）。

| 账号 | 口令 | 角色 / 说明 |
|---|---|---|
| `admin@opengrc.local` | `admin123` | 管理员（`opengrc:create-user` 创建） |
| `lab.auditor@opengrc.local` | `LabAuditor#2026` | `Internal Auditor`（低权限，有 Read Audits，无用户管理）；固定 Sanctum token `opengrc-lab-auditor-token-2026` |
| `lab.victim@opengrc.local` | `LabVictim#2026` | `Security Admin`；已启用 2FA：固定 `two_factor_secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP`，8 条恢复码 `LABA-AAAAAA-000001` … `LABA-HHHHHH-000008` |
| `lab.norole@opengrc.local` | `LabNoRole#2026` | **无任何角色**（可登录面板，/app/audits 与 /app/policies 均 403） |
| `lab.regular@opengrc.local` | `LabRegular#2026` | `Regular User`（只读：可看策略/标准列表与视图页，编辑页 403） |

数据库（仅容器内 127.0.0.1:3306）：库 `opengrc`，用户 `opengrc_user` / 口令 `opengrc_password`。

夹具记录（`lab-seed.php`，幂等）：

- `audits` id=1「Lab Q4 Security Audit」，`manager_id` = lab.victim（id=3）；`auditor` token 属主 id=2
- `policies` id=1（`LAB-POL-001`，`Lab Access Control Policy`，`owner_id`=管理员 admin@opengrc.local）
- `standards` id=1（`LAB-STD-001`，`Lab ISO 27001 Baseline`，`status=Draft`）
- 私有磁盘文件（`storage/app/private`）：
  - `exports/lab-audit-evidence-export.txt`（111 字节，`Marker: LAB-PRIVATE-EXPORT-7f3a1`）
  - `survey-attachments/lab-attachment-evidence.txt`（87 字节，`Marker: LAB-SURVEY-ATTACHMENT-9c2e`）
- `survey_attachments` id=1 → 上表第二个文件（`file_name=lab-attachment-evidence.txt`）

## 5. 一键验证

```bash
# 1) 健康检查
curl -sS --noproxy '*' http://127.0.0.1:18147/health          # {"status":"ok"}
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18147/app/login   # 200

# 2) 跑种子 CVE 的 PoC（只读，不改数据）
python3 poc/cve-2026-162531.py --target http://127.0.0.1:18147
# 期望末行：REPRO_VERDICT: PASS 低权限 Internal Auditor 调 GET /api/audits/1?with=manager.breezySessions ...

# 3) 启动日志里的夹具摘要（首次启动）
docker logs w047-opengrc-repro 2>&1 | grep '\[lab-seed\]'
# [lab-seed] auditor id=2 victim id=3 audit id=1 norole id=4 regular id=5 policy id=1 standard id=1
```

## 6. 三条 CVE 的复现

每条 PoC 建议在**新启动的容器**上跑（CVE-2026-161572 的 PoC 会修改数据，必须重启容器后才能重跑）。

```bash
# 种子 CVE（只读）
python3 poc/cve-2026-162531.py --target http://127.0.0.1:18147
# 或：(建议加 --iface lo，见 §7)
bash <vul kit>/scripts/repro-verify.sh poc/cve-2026-162531.py \
  --target http://127.0.0.1:18147 --cve CVE-2026-162531 \
  --capture-port 18147 --iface lo --update-manifest --project .

# 扩展候选 1（只读）
python3 poc/cve-2026-161941.py --target http://127.0.0.1:18147

# 扩展候选 2（会修改数据：策略 owner、标准状态；请在新容器上跑）
python3 poc/cve-2026-161572.py --target http://127.0.0.1:18147
```

每条 CVE 的详细对照、PCAP 帧表与边界见对应的 `REPORT-CVE-<id>.md`。

## 7. 已知现象与坑

- **首次启动 30–40 秒**：MariaDB 数据目录初始化 + 90 多个 migration + 种子；`/health` 返回 200 后再跑 PoC。
- **APP_KEY 每次容器启动随机生成**：入口脚本未收到 `APP_KEY` 时会 `openssl rand -base64 32` 新生成。
  后果：对**同一个已停止容器 `docker start`** 后，数据库里上一轮加密保存的 2FA 夹具
  （`breezy_sessions.two_factor_secret`，Laravel `encrypted` cast）用新的 key 解不开，种子 PoC 的
  2FA 明文断言会失败（种子脚本只在记录缺失时才写入）。解决办法：每次复现都 `docker rm -f` 后全新
  `docker run`；或在 `docker run -e APP_KEY=base64:<固定 32 字节 base64 key>` 预先固定 key。
- **`?with=truncate` 在本部署被 MySQL 外键约束拒绝**：确实进入 Eloquent `truncate()` 并发出
  `truncate table audits`，但 `audits` 被 `audit_items` 等 4 张表外键引用，MySQL/MariaDB 拒绝
  TRUNCATE（HTTP 500，SQLSTATE 42000 / 1701），表未清空（1→1）。详见 `REPORT-CVE-2026-162531.md` §7。
- **`GET /api/file-attachments/{id}` 返回 500**：上游 `FileAttachmentPolicy::view(User, FileAttachment)`
  需要模型实参，而 `BaseApiController::show()` 传类名字符串 → `ArgumentCountError`（上游既有缺陷，
  不在本次三条 CVE 的触发路径内）。
- **抓包接口**：本机宿主负载高时默认 `--iface any` 抓包在停止瞬间会丢尾部报文；本轮验证统一加
  `--iface lo`（容器端口在 127.0.0.1，回环可见全部 HTTP 报文）。若手工抓包看到响应缺失，优先换 `lo`。
- **Filament v4 表格延迟加载**：列表页 HTML 初始不含表格内容（`isTableLoaded:false`），Livewire 需要先
  `loadTable` 再 `mountAction` / `callMountedAction`（PoC 已实现）。
- 容器内 `APP_DEBUG=true`（HTTP 500 时可见 SQL/异常细节，便于观察 truncate 尝试），`SESSION_DRIVER=file`，
  接口限流 60 req/min（响应头 `X-RateLimit-Limit: 60`）。
- `/app/priv-storage/...`、`/media/...` 等下载响应为 `text/plain` 或代理流式响应，正常。

## 8. 安全声明

- 默认口令弱（`admin123`、固定的实验用户口令与 token），只用于本地离线实验；端口只绑定 `127.0.0.1`，
  **严禁暴露到公网或不可信网络**。
- 复现完成后请删除容器：`docker rm -f w047-opengrc-repro`。

## 9. 边界（本环境不展示什么）

- 只在受影响版本 `v0.1.0-alpha-3` 上验证；**未做 `v1.1.0` 修复版本的回归**（修复情况以上游提交/公告为准）。
- 数据库只验证了 MariaDB 10.11（MySQL 兼容）；SQLite 下 `?with=truncate` 是否真的能清空表**未验证**。
- 每条 CVE 只验证了报告里列出的触发路径；CVE-2026-161572 只实测了 `updateOwner` 与 `set_in_scope`
  两个动作（`bulk_delete`、审计状态迁移等未测）。
- 未启用 HTTPS、未启用 `APP_ENV=production`、未测对象存储（s3）部署与外部队列。
- 夹具（用户、2FA、token、私有文件）都是种子脚本写入的固定实验值，不是真实用户数据。
