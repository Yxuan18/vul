# Sonatype Nexus Repository 3 3.98.6 —— 复现镜像 + CVE-2026-154392 / CVE-2026-136960 复现交付

本目录是交付根目录：一个 Sonatype Nexus Repository 3 **3.98.6**（CE，受影响版本）通用复现镜像
（`role=repro`），以及两条漏洞（种子 + 扩展候选）的 PoC、抓包证据与复现报告。

| CVE | 类型 | 一句话 | 结论 |
|---|---|---|---|
| CVE-2026-154392 | CWE-1464（会话失效不当） | 删除本地用户不吊销 format-specific bearer token（npm `NpmToken.<uuid>`）；用**相同 user ID** 重建账号后，旧 token 认证为新账号并取得其角色权限（实测：旧 token 以新建 `nx-admin` 身份发布 npm 包成功） | PASS |
| CVE-2026-136960（扩展候选） | CWE-650（Terraform hosted 越权上传） | 只读用户（`tf-reader`：仅 read/browse `tf-lab`）用 **`OPTIONS`** 方法 + zip 负载打模块上传路径 `/repository/tf-lab/v1/modules/<ns>/<name>/aws/1.0.0/module.zip` → 201 上传成功（同用户 `PUT` 403）；3.99.0 上 OPTIONS → 405 | PASS |

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 报告 / PoC / 证据：
  - `REPORT-CVE-2026-154392.md`、`poc/cve-2026-154392.py`、`evidence/CVE-2026-154392.pcap`
  - `REPORT-CVE-2026-136960.md`、`poc/cve-2026-136960.py`、`evidence/CVE-2026-136960.pcap`
  - 修复版对照抓包：`evidence/CVE-2026-154392-fixed-control.pcap`、`evidence/CVE-2026-136960-fixed-control.pcap`
  - 校验和与抓包溯源：`evidence/SHA256SUMS`、`evidence/MAP.tsv`
  - 扩展检索：`docs/CVE-2026-154392-nvd-candidates.md`（关键词 `Nexus Repository 3`，命中 94、已选 5，
    已复现 1 条 CVE-2026-136960，其余 4 条未尝试）

## 镜像

- 交付镜像 tag：`nexus3:3.98.6`（= 上游 `docker.1ms.run/sonatype/nexus3:3.98.6`）
- digest：`sha256:54432f7cdb8a484b5f4bce8a364429d0b0bb24f4d02dddd78d74ced2acc93071`
- 交付 tar：项目根 `nexus3_3.98.6.tar`（**723,452,416** 字节；`tar_sha256` =
  `58cd235914f351160a6de816a5d0cd562a903c45860ccd8b0774118f6d7346a2`，见 `MANIFEST.json`）
- 镜像为官方镜像原样（未改动上游内容）；拉取来源见写报告时的镜像加速器配置。

## 导入镜像

```bash
docker load -i nexus3_3.98.6.tar
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep '^nexus3:3.98.6'
sha256sum nexus3_3.98.6.tar        # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

修复版对照用的 `nexus3:3.99.0` 镜像**不在本 tar 内**（仅本地对照用），获取方式：
`docker pull <registry_mirror>/sonatype/nexus3:3.99.0` 或 `docker pull sonatype/nexus3:3.99.0`。

## 启动

```bash
docker run -d --name nexus3_repro \
  -p 127.0.0.1:18091:8081 \
  -v nexus3_repro_data:/nexus-data \
  -e INSTALL4J_ADD_VM_PARAMS="-Xms512m -Xmx1400m -XX:MaxDirectMemorySize=1400m -Djava.util.prefs.userRoot=/nexus-data/javaprefs" \
  nexus3:3.98.6

# 等就绪（新实例约 45 秒；轮询而非固定 sleep）
for i in $(seq 1 40); do
  curl -s --noproxy '*' -o /dev/null -w '%{http_code}' http://127.0.0.1:18091/ | grep -q 200 && break; sleep 4
done

# admin 初始随机密码（首次启动生成）
docker exec nexus3_repro cat /nexus-data/admin.password
```

- 默认 `-Xmx2703m` 在内存小的机器上过大，上面用 `INSTALL4J_ADD_VM_PARAMS` 调到 1400m；
  内存充足时不传该变量也可。
- 数据目录 `/nexus-data` 必须可写（镜像默认 uid 200 `nexus`）；用命名卷 `nexus3_repro_data` 即可。
- 清理：`docker rm -f nexus3_repro && docker volume rm nexus3_repro_data`

## 复现 CVE-2026-154392

```bash
export NEXUS_ADMIN_PASSWORD="$(docker exec nexus3_repro cat /nexus-data/admin.password)"
# 直接跑 PoC（会在服务端启用 npm Bearer Token Realm、接受 CE EULA、建 npm-lab 仓库并走完整条链）
python3 poc/cve-2026-154392.py --target http://127.0.0.1:18091

# 带抓包的严格验证（本目录 evidence/CVE-2026-154392.pcap 由该命令产生）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-154392.py \
    --target http://127.0.0.1:18091 --cve CVE-2026-154392 \
    --capture-port 18091 --iface lo --timeout 120 --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

PoC 做的事情（全部通过 HTTP 完成，服务端每次运行都会重置相关状态）：

1. admin 就绪检查；接受 CE EULA（`POST /service/rest/v1/system/eula`）；
   启用 npm Bearer Token Realm（`PUT /service/rest/v1/security/realms/active`，realm id `NpmToken`）；
   确保 npm hosted 仓库 `npm-lab` 存在；
2. 对照组 `ctrl-deploy`（`nx-anonymous`）：npm login 拿 token → `whoami` 200 → 删除用户（不重建）
   → 旧 token `whoami` **401**；
3. 主体 `svc-deploy`（仅 `nx-anonymous`）：npm login 拿 token T → `whoami` 200 →
   用 T 发布 npm 包 → **403**（低权对照）；
4. admin 删除 `svc-deploy`（此后**不**用 T 发任何请求）；
5. admin 用**相同 user ID** 重建 `svc-deploy`，密码换新、角色改为 `nx-admin`；
6. 用旧 token T：`whoami` → **200** `{"username":"svc-deploy"}`；发布 `proof-<nonce>` → **200**
   `{"success":true}`；读回 packument（含 nonce）；admin 侧确认组件入库；
7. 对照：旧密码 basic 认证 → **401**（原凭据已失效，只有旧 token 仍有效）。

## 复现 CVE-2026-136960（扩展候选）

```bash
export NEXUS_ADMIN_PASSWORD="$(docker exec nexus3_repro cat /nexus-data/admin.password)"
python3 poc/cve-2026-136960.py --target http://127.0.0.1:18091
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-136960.py \
    --target http://127.0.0.1:18091 --cve CVE-2026-136960 \
    --capture-port 18091 --iface lo --timeout 120 --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

PoC 会（幂等地）建 terraform hosted 仓储 `tf-lab`（内嵌一次性 lab PGP 签名密钥）、只读角色 `tf-reader`
与用户 `tf-user`/`tf-nobody`；然后只用只读用户 `tf-user` 的 **`OPTIONS`** + zip 负载上传模块并复核入库。
细节见 `REPORT-CVE-2026-136960.md`。

## 修复版对照（3.99.0，非交付镜像）

同一批 PoC 在官方修复版 `nexus3:3.99.0`（image ID `sha256:3ed9dd8d6bff381c6f51b492203b1dc79c18332ebc8211a141efc92ee18a8203`，
需自行 `docker pull sonatype/nexus3:3.99.0`，**不在本 tar 内**）上重跑（监听 `127.0.0.1:18092`）：

- **CVE-2026-154392**：删除 → 同名 user ID 重建为 `nx-admin` → 旧 token `whoami`/发布/读回全部 **401**
  （3.98.6 上是 200/200/200），PoC 末行 `REPRO_VERDICT: FAIL`（修复生效）。对照抓包
  `evidence/CVE-2026-154392-fixed-control.pcap`（310 帧）。
- **CVE-2026-136960**：只读用户 `OPTIONS` 上传路径 → **405 Method Not Allowed**（3.98.6 上是 201），
  versions/download 404、组件未入库，PoC 末行 `REPRO_VERDICT: FAIL`（修复生效）。对照抓包
  `evidence/CVE-2026-136960-fixed-control.pcap`（206 帧）。

详见两份报告 §6.2。

## 这个环境里需要知道的几件事（不是 bug）

- **新装 3.98.6 的 active realms 默认只有 `NexusAuthenticatingRealm`**：npm bearer token 认证需要先在
  `Administration > Security > Realms` 启用 **npm Bearer Token Realm**（realm id `NpmToken`）。
  PoC 用 REST 自动启用。
- **CE EULA**：3.98.x CE 首次发布组件前必须先接受 EULA，否则 `PUT` 发布返回 403 并提示
  “You must accept the End User License Agreement (EULA)...”。PoC 以 admin 身份自动接受。
- **npm bearer token 只在仓库路由（`/repository/...`）被认证**：同一个 token 调
  `/service/rest/v1/repositories`（任何登录用户都可访问的 REST 端点）得到 401。因此漏洞的可见影响是
  仓库内容读写/发布权限（公告原文也是 “unauthorized access to, and modification of, repository content”）。
- **3.98.6 的“懒清理”**：如果用户已删除、且在重建同名账号**之前**就拿旧 token 发请求，该请求返回 401
  并且服务端会把该 token 的 api key 删掉（`BearerTokenRealm`：“Realm did not find user” → `deleteApiKeys`），
  之后再重建同名账号旧 token 就不再有效。这是对照组 `ctrl-deploy` 观察到的行为；利用条件与公告 FAQ
  一致（删号后先创建相同 user ID 的账号）。
- **认证失败限速**：Nexus 3.98 默认 `nexus.auth.ratelimit.max-attempts=3`、`base-delay-seconds=30`，
  连续失败会返回 429 “Too many authentication attempts”（按 `user::<name>` / `token::<hash>` 计数）。
  反复手工测试触发 429 时，等冷却时间或重启容器（计数在内存里）即可恢复。
- **admin 密码是一次性的**：每次新建 `/nexus-data` 卷都会生成新的 `/nexus-data/admin.password`。
- 首次启动日志里的迁移/升级任务输出属正常；约 45 秒后 8081 才可用。

## 安全声明

- 本目录中的口令（`OldPass#2026`、`NewPass#2026` 等）与 PoC 行为**只用于本地实验环境**。
- 容器端口只发布到 `127.0.0.1`；**不要**把该 Nexus 实例暴露到公网或不可信网络（实验口令很弱，
  且 PoC 会创建 `nx-admin` 测试账号与 `npm-lab` 仓库）。
- 复现结束后请删除容器与数据卷（见上）。

## 边界

- 只对 npm bearer token 做了实际抓包验证；其它格式（Docker/Conan/NuGet/Terraform/…）未逐一验证。
- 未覆盖 Pro 版、LDAP/外部用户源、集群/HA、非默认 realm 顺序。
- 修复版 3.99.0 只做了行为对照（见 `REPORT-CVE-2026-154392.md` §6.2），未做逐类反汇编差异对比。
- 扩展候选只复现了时间/环境允许的部分，其余在 `docs/CVE-2026-154392-nvd-candidates.md` 正文列出，
  未创建文件、不计入交付结论。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-154392 | PASS | 310 | evidence/CVE-2026-154392.pcap | poc/cve-2026-154392.py | REPORT-CVE-2026-154392.md | Nexus 3.98.6 删除本地用户 svc-deploy 未吊销其 npm bearer token：删除前签发的旧 token 在删除+同名 user ID 重建为 nx-admin 后仍有效——whoami HTTP 200 返回 svc-deploy，旧 token 以 nx-admin 发布 npm 包 proof-rv-6a73071de135fb0f88b71089 HTTP 200 success:true 并读回含 nonce；删除前同 token 发布被拒 403、未重建的 ctrl-deploy 旧 token 401、旧密码 basic 401 |
| CVE-2026-136960 | PASS | 170 | evidence/CVE-2026-136960.pcap | poc/cve-2026-136960.py | REPORT-CVE-2026-136960.md | Nexus 3.98.6 Terraform hosted 仓储越权上传：只读用户 tf-user（仅 read/browse tf-lab）用 OPTIONS + zip 负载打 /repository/tf-lab/v1/modules/ns-rv-73c6c7a2d45a3115027c4af5/webs/aws/1.0.0/module.zip 返回 HTTP 201（组件 ns-rv-73c6c7a2d45a3115027c4af5/webs/aws/1.0.0 入库；versions 列表与 X-Terraform-Get 下载内容含 nonce）；同用户 PUT 被拒 403、无权限用户 OPTIONS 被拒 403 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
