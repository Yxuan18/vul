# Easy!Appointments 1.6.1 —— CVE-2026-156759 复现交付

本目录是交付根目录。包含一个基于官方 Easy!Appointments `1.6.1` PHP/CodeIgniter 应用的单容器复现
镜像（`role=repro`，同一容器内含 **漏洞版 1.6.1** 与 **修复版对照（1.6.1 + 修复 commit 854e85f）**
两个 Apache 站点、各自独立数据库）和**两条漏洞**的复现三件套（PoC / PCAP / 报告）：

- **`CVE-2026-156759`（种子；CWE-639，CVSS 3.1 7.1 HIGH）**：已认证的 **provider** 或
  **secretary** 调用 `appointments/store`（或 `unavailabilities/store`）时，只要在请求里带上**其他
  provider 的记录 `id`**，controller 只校验「请求里的 `id_users_provider` 是否归自己管理」
  （`authorize_event_write(null, provider_id)`，记录 id 传的是 `null`），
  `Appointments_model::save()` / `Unavailabilities_model::save()` 看到 `id` 就执行 UPDATE——于是
  **未管理 provider 的预约/不可用记录被覆盖并重新指派给攻击者**。上游修复 commit
  `854e85fb68d1ee07424dc2ac380bc4fc5b4c3006`（1.6.2 发布）在三个 store 端点
  `unset($record['id'])`，并在 `Providers_model::save_working_plan_exception` 校验异常归属。
- **`CVE-2026-150235`（扩展候选，来自 NVD/CVE.org 关键词检索；CVSS 3.1 5.3）**：未认证的
  `POST /index.php/booking/register` 只要用某个既有 customer 的 email 提交公开预约，就会把
  该 customer 记录（`Customers_model::save()` 走 UPDATE）的姓名/电话/地址等字段覆盖为攻击者提供
  的值，并返回绑定该 customer 的 `appointment_hash`（可打开 `booking/reschedule/<hash>`）。
  `discovered_from=CVE-2026-156759`；该 CVE 的修复不在本镜像（对照树只修 854e85f），所以它用
  「攻击前状态 + 新邮箱预约不影响既有 customer」做对照。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、2 条 CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156759.md`、`REPORT-CVE-2026-150235.md`
- PoC：`poc/cve-2026-156759.py`、`poc/cve-2026-150235.py`
- 证据：`evidence/CVE-2026-156759.pcap`、`evidence/CVE-2026-150235.pcap`、
  `evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156759-nvd-candidates.md`（见下文「扩展复现」）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156759 | PASS | 225 | evidence/CVE-2026-156759.pcap | poc/cve-2026-156759.py | REPORT-CVE-2026-156759.md | Easy!Appointments 1.6.1 CWE-639: provider A (id=4, not managing provider B id=5) POSTed appointments/store with appointment.id=1 -> response id=1 (existing record updated) and appointments/find?appointment_id=1 now returns id_users_provider=4 with notes containing the run nonce; provider B then gets 403 on its own appointment. Same via unavailabilities/store (unavailability id=2) and via secretary S (manages provider A only) with appointment id=3. Controls: A got 403 before the attack, normal create without id returns a new id, and the patched control (1.6.1 + commit 854e85f) returns a NEW id for the same request and keeps provider B's records unchanged. |
| CVE-2026-150235 | PASS | 96 | evidence/CVE-2026-150235.pcap | poc/cve-2026-150235.py | REPORT-CVE-2026-150235.md | Easy!Appointments 1.6.1 unauthenticated customer-profile overwrite (CVE-2026-150235): anonymous POST booking/register with post_data[customer][email]=james@example.org returned 200 with appointment_id=5 and appointment_hash=3tEM4VX1kxZi; the existing customer id=3 (James Doe) was overwritten with first_name='PWNED-RV-bdf8cbb8aa5f28f9786b3a7a' last_name='Attacker' phone='+1 (555) 666-0666' address='666 Attacker Lane' city='Hackville' zip='99999', and that hash opens the victim's booking/reschedule page. Controls: before the attack the record had its original profile, and an anonymous booking with a fresh e-mail created a new customer without touching customer 3. |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum easyappointments_1.6.1.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i easyappointments_1.6.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | command grep 'easyappointments:1.6.1' | command grep -v debug | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

`MANIFEST.json` 的 `image.tag` 是 `easyappointments:1.6.1`，`docker load` 后即为该名字
（若本机同时存在带私有前缀、同 ID 的镜像，按上面的 `grep` 取即可）。

## 启动与访问

```bash
docker rm -f ea_repro >/dev/null 2>&1 || true
docker run -d --name ea_repro \
    -p 127.0.0.1:18161:80 -p 127.0.0.1:18162:8082 \
    "$IMG"
# 等 MariaDB + Apache 就绪（约 5-10 秒）
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18161/index.php/login
curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18162/index.php/login
```

容器内两个 Apache 站点（同一个 mod_php worker，运行用户 `www-data`，同一个 MariaDB 实例，各自独立 database）：

| 宿主端口（固定映射） | 容器端口 | 站点 | 数据库 | 角色 |
|---|---|---|---|---|
| 127.0.0.1:18161 | 80 | Easy!Appointments **1.6.1**（`/var/www/html`） | `ea161` | **受害目标** |
| 127.0.0.1:18162 | 8082 | **1.6.1 + commit 854e85f**（`/var/www/html-fixed`） | `ea161_fixed` | **修复版对照** |

（`run-app.sh` 用 `-P` 随机端口；此时 PoC 需用 `--control` 显式指定对照地址，因为随机端口不一定相邻。）

- 预置账号（实验口令，两个站点/数据库一致）：
  - 管理员：`admin` / `EaLabAdmin#2026`（id=1）
  - **provider A（攻击者）**：`prov_a` / `ProvA-Pass-2026`（id=4，不管理 provider B）
  - **provider B（受害者）**：`prov_b` / `ProvB-Pass-2026`（id=5）
  - **secretary S**：`sec_s` / `SecS-Pass-2026`（id=6，只绑定 provider A，不管理 provider B）
  - 安装器自带：provider `Jane Doe`（id=2，用户名 `janedoe`，随机口令）、customer `James Doe`（id=3）、
    service id=1
- 预置受害者记录（都属于 provider B id=5）：
  - appointment **id=1**（2026-12-28 10:00–10:30，notes 原文 `Victim appointment of provider B - original notes`）
  - unavailability **id=2**（2026-12-29 09:00–17:00，notes 原文 `Victim unavailability of provider B - original notes`）
  - appointment **id=3**（2026-12-28 14:00–14:30，供 secretary 变体使用）
  - working plan exception id=1（2026-12-30，通过 admin 的 `providers/update` 创建，见报告 §7）
- 数据在**镜像构建时**由 `setup-ea.sh` 通过应用自己的安装器与常规 HTTP 接口写入并烘焙进 MariaDB
  datadir；容器每次启动都是同一份初始状态。但**攻击会改写 `ea161` 的 victim 记录**，所以重跑验证前请
  重建容器（`docker rm -f ea_repro && docker run ...`）。

## 一键验证

```bash
# 种子 PoC（不经 repro-verify；REPRO_NONCE 未设置时用占位串 STANDALONE-NONCE）
python3 poc/cve-2026-156759.py --target http://127.0.0.1:18161 --control http://127.0.0.1:18162

# 扩展候选 PoC（CVE-2026-150235，未认证公开预约覆盖既有客户资料；需在干净容器上跑）
python3 poc/cve-2026-150235.py --target http://127.0.0.1:18161
# 末行应为：REPRO_VERDICT: PASS Easy!Appointments 1.6.1 CWE-639: provider A ...

# 正式证据（生成 nonce + 抓包 + 校验 + 回写 MANIFEST）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156759.py \
    --target http://127.0.0.1:18161 --cve CVE-2026-156759 \
    --capture-port 18161 --iface lo --update-manifest
# 末行应为：REPRO_VERIFY: PASS
```

PoC 会做：登录 provider A → 攻击前对照（A 读 provider B 的记录 → 403）→ 正常新建（无 id → 新 id）
→ 触发（`appointments/store` 带 `id=1` → 返回 id=1；再读回 provider=4、notes 含 nonce；provider B
读回 403）→ 同样触发 `unavailabilities/store` id=2 → secretary S 触发 `appointments/store` id=3
→ 修复版对照（同一请求只新建记录、victim 记录原文不变、A 仍 403）。

注意：**两条 PoC 都会改写 `ea161` 的 victim 数据，重跑前必须重建容器**。
- 种子 CVE 的正式证据：`repro-verify.sh poc/cve-2026-156759.py --target http://127.0.0.1:18161
  --cve CVE-2026-156759 --capture-port 18161 --iface lo --update-manifest`（见 `REPORT-CVE-2026-156759.md`）
- 候选 CVE 的正式证据：`repro-verify.sh poc/cve-2026-150235.py --target http://127.0.0.1:18161
  --cve CVE-2026-150235 --capture-port 18161 --iface lo --update-manifest`（见 `REPORT-CVE-2026-150235.md`）

直接跑 PoC（不经 repro-verify）时 PCAP 不做 nonce 校验；正式证据以 `repro-verify.sh` 的
`--capture-port 18161 --iface lo` 运行为准。

## 已知现象（不是镜像坏了）

- **PoC 开头等 0.8s、结尾等 1.5s**（`POC_WARMUP` / `POC_TAIL` 可覆盖）：给宿主机 `dumpcap` 抓包留出
  排空缓冲的时间；抓包在 PoC 退出后立刻被 stop，最后几毫秒的包可能来不及读走。
- **重建容器后第一次请求可能慢一两秒**（MariaDB 冷启动）；健康检查每 10s 请求一次
  `http://127.0.0.1/index.php/login`（容器内），在访问日志里是 `127.0.0.1` 的 GET。
- **1.6.1 自带若干与本漏洞无关的缺陷**，在排查时容易误判：
  - `unavailabilities/search` 与 `appointments/search`（带 keyword 时）会 `SELECT *` 并 JOIN `users`，
    返回行的 `id` 等字段被 provider 的列覆盖，且默认 `ORDER BY update_datetime` 有歧义 → HTTP 500
    （本交付用 `find` 端点验证，不用 `search`）；
  - `working_plan_exceptions/store` 无论谁调用都 500（`optional_working_plan_exception_fields`
    写成了列表，`optional()` 把 `0/1/2` 当作列名塞进 INSERT → SQL 语法错），且 provider/secretary
    在 `cannot('add', PRIV_USERS)` 处就是 403（角色权限 `users=0`）；
  - `providers/update` 的 `settings[working_plan_exceptions]` 是 1.6.1 里 WPE 唯一能写进去的 HTTP 路径
    （admin 才行）。
- `docker logs ea_repro` 里的 `AH00558: Could not reliably determine the server's fully qualified
  domain name` 是无害告警（已在镜像里设了 `ServerName localhost`，一般不会出现）。

## 安全声明

- 该镜像是**故意包含授权绕过漏洞的靶场**：任意已登录 provider/secretary 可改写别的 provider 的记录。
  实验口令是弱口令且写在本文档里。
- 默认映射只绑 `127.0.0.1`；**严禁**改成 `0.0.0.0` 或 `-P` 发布到公网/不可信网络。
- 容器内 MariaDB 仅监听容器内 `127.0.0.1`/socket（未发布 3306 端口）；应用以 `www-data` 运行。
- 做完实验请 `docker rm -f ea_repro`。

## 扩展复现（NVD / CVE.org 关键词扩展）

- 检索：`nvd-search.sh --seed CVE-2026-156759 --project . --write-doc docs/CVE-2026-156759-nvd-candidates.md`
  关键词 `easyappointments`（来源 cpe；种子 NVD 记录无 CPE 时由 CVE.org 种子详情补全），通道
  `api+cveorg`（NVD 网页搜索未解析出结果，降级 NVD API keywordSearch + CVE.org；非筛选降级，
  `degraded` 未置位），命中 49、候选 48、已选 2：
  - `CVE-2026-150235`（同名自托管产品，版本 match）→ **已复现 PASS**，三件套见
    `poc/cve-2026-150235.py`、`evidence/CVE-2026-150235.pcap`、`REPORT-CVE-2026-150235.md`
  - `CVE-2024-2844`（WordPress 插件 "Easy Appointments"，属另一个产品/代码库，环境没有 WordPress）
    → **未复现**，仅在候选文档正文说明（不建文件、不登记 MANIFEST）
- 详情见 `docs/CVE-2026-156759-nvd-candidates.md`。

## 这个环境不展示什么（边界）

- `working_plan_exceptions/store` / `providers/update` 的 WPE 越权路径在默认 1.6.1 下不可达：
  前者被 `PRIV_USERS` 闸门挡住（403）且对任何角色都 SQL 报错（500），后者仅 admin 可达；
  修复 commit 对它们的改动属于同类加固。详见报告 §7。
- 未测 `limit_customer_access=1`、`api/v1/*` 路由、WAF/反向代理、HTTPS、1.6.0 及更早版本。
- 修复版对照的流量不在 pcap 内（抓包 filter 只覆盖 18161）；其结论来自 PoC 输出与固定数据库状态。
- `CVE-2026-150235` 没有修复版对照（镜像的 8082 对照只修 854e85f，与本 CVE 无关）；未测开启
  「隐私/删除个人资料」后的删除路径与 `require_captcha=1` 等配置。
- `CVE-2024-2844`（WordPress 插件）未复现：不同产品、环境无 WordPress。
- 完整边界与对照表见 `REPORT-CVE-2026-156759.md` 与 `REPORT-CVE-2026-150235.md` 的 §2、§6、§7。
