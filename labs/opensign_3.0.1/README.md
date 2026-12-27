# OpenSign 3.0.1 漏洞复现交付（种子 CVE-2026-160093 + 扩展候选）

本目录是 **OpenSign 3.0.1**（`apps/OpenSignServer`，Parse Server 8.6.108 + 云函数，上游 tag `v3.0.1`，
commit `62117d36e0ef`）上 4 条未认证云函数/Parse 类授权漏洞的可复现环境与证据：

| CVE | CVSS | CWE | 一句话 | 结论 |
|---|---|---|---|---|
| CVE-2026-160093（种子） | 9.1 CRITICAL | CWE-862 | Parse 类 `defaultdata_Otp` 缺 CLP：未认证 REST 写入选定登录 OTP 后 `AuthLoginAsMail` 返回受害者会话 | PASS |
| CVE-2026-157033（扩展） | 8.2 HIGH | CWE-306 | `addadmin` 缺失认证：未认证创建 `contracts_Admin` 账号/组织，并对无 profile 的已有用户返回 master-key `loginAs` 会话 | PASS |
| CVE-2026-157032（扩展） | 9.1 CRITICAL | CWE-307 | `AuthLoginAsMail` 4 位 OTP 无尝试限制/锁定：未认证者 `SendOTPMailV1` 后枚举 1000–9999 接管任意账号 | PASS |
| CVE-2026-82534（扩展） | 6.5 MEDIUM | CWE-862 | `declinedoc` 缺授权：文档未启用 OTP 时未认证者按已知文档 ID 取消待签文档并任意归属拒绝人 | PASS |

每条结论详见对应报告；本文件只做导航与重跑说明。扩展检索与候选处理记录见
`docs/CVE-2026-160093-nvd-candidates.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、外部 tar 的 sha256/字节数、slimming 审计、各 CVE 结论/nonce/PCAP） |
| `README.md` | 本导航文件 |
| `REPORT-CVE-2026-160093.md` | 种子 CVE-2026-160093 复现报告（PASS，含 PCAP 帧级证据、对照、边界） |
| `REPORT-CVE-2026-157033.md` | 扩展候选 CVE-2026-157033 复现报告（PASS） |
| `REPORT-CVE-2026-157032.md` | 扩展候选 CVE-2026-157032 复现报告（PASS） |
| `REPORT-CVE-2026-82534.md` | 扩展候选 CVE-2026-82534 复现报告（PASS） |
| `poc/cve-2026-160093.py` | 种子 PoC（未认证 REST 写 OTP + AuthLoginAsMail） |
| `poc/cve-2026-157033.py` | 扩展 PoC（未认证 addadmin 两条分支） |
| `poc/cve-2026-157032.py` | 扩展 PoC（8 连接并发 OTP 枚举） |
| `poc/cve-2026-82534.py` | 扩展 PoC（未认证 declinedoc；需传入已知文档 objectId） |
| `evidence/CVE-<id>.pcap` | 4 份真实抓包（每份对应一次 `repro-verify.sh` 运行，含 nonce 与关键请求/响应） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-160093-nvd-candidates.md` | 自动扩展检索（NVD/CVE.org）候选记录与处理结果 |

## 镜像

- 镜像 tag：`opensign:3.0.1-night006`；digest：
  `sha256:37153d33893cd77e167bb9e76ac838a459bb419d16afe5020db0890295707c13`；大小 878,892,542 字节
  （以 `MANIFEST.json` 为准）。镜像 tar 放在交付目录之外的外部 tar 目录（校验和见 `MANIFEST.json`
  的 `tar_sha256` / `tar_bytes`，交付目录内不放任何 `*.tar`）：
  ```bash
  docker load -i <外部 tar 文件>
  docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep 'opensign:3.0.1-night006'
  ```
- 内容（单容器，约 838 MiB）：
  - `ubuntu:22.04` 精简载体 + 从 `mongo:7` 拷入的 `mongod` 7.0.50 及其 `ldd` 依赖库（去掉了
    mongos/mongosh/mongodb-database-tools）；Node.js 22.24.0 + npm 10.9.9（来自
    `node:22-bookworm-slim`）；
  - `/usr/src/app`：上游 `apps/OpenSignServer` tag **v3.0.1（未改动）**，生产依赖按上游
    `package-lock.json` 用 `npm ci --omit=dev` 安装（718 packages）；
  - 实验入口与夹具：`/usr/local/bin/opensign-entrypoint.sh`、`/usr/src/app/seed.js`（非上游文件）。
  - 入口脚本依次启动 `mongod`（127.0.0.1:27017，dbpath `/data/db`）和 `node index.js`
    （容器内 0.0.0.0:8080，Parse 挂载点 `/app`），等待就绪后执行 `seed.js`（幂等），最后打印
    `[entrypoint] opensign lab ready on port 8080`。数据库在容器层，`docker rm -f` 重建即清空。
- 启动（**只绑 127.0.0.1**；容器不需要任何特权，不使用 `--privileged`/`--cap-add`/`--device`/
  `--network host`）：
  ```bash
  docker run -d --name opensign_3001_night006 -p 127.0.0.1:18913:8080 opensign:3.0.1-night006
  # 等日志出现： [entrypoint] opensign lab ready on port 8080   （约 5–15 秒）
  curl -s --noproxy '*' -H 'X-Parse-Application-Id: opensign' http://127.0.0.1:18913/app/health
  # -> {"status":"ok"}
  ```
- 环境变量（镜像默认）：`USE_LOCAL=true`、`APP_ID=opensign`、`MASTER_KEY=OpenSignLabMasterKey2026`
  （容器内实验值）、`MONGODB_URI=mongodb://127.0.0.1:27017/OpenSignDB`、`PARSE_MOUNT=/app`、
  `SERVER_URL=http://127.0.0.1:8080/app`、`PORT=8080`、`NODE_ENV=production`。

> **安全警告**：本镜像与实验数据使用**弱默认口令**，仅供本地隔离实验使用；务必只绑定
> `127.0.0.1`，**严禁暴露到公网或任何不可信网络**。验证结束后请清理容器：
> `docker rm -f opensign_3001_night006`。

### 实验数据 / 默认凭据（仅实验用，切勿用于任何对外环境）

- `victim.admin@opensign-lab.local` / `VictimPass#2026`：`contracts_Admin`（`contracts_Users`）+
  ACL 私有文档 “Admin Confidential: Q4 M&A contract”；
- `target2@opensign-lab.local` / `Target2Pass#2026`：**无** `contracts_Users` profile 的已有
  `_User` + ACL 私有文档 “Target Two Confidential: board memo”（CVE-2026-157033 分支 B 用）；
- 待签文档 “Pending Signing Agreement (lab)”：`IsEnableOTP=false`、公有读 ACL
  `{"*":{"read":true}}`（CVE-2026-82534 观测夹具；其 objectId 见容器日志 `pendingDoc=...`）；
- 预创建 `defaultdata_Otp` 类（模拟已发过一次 OTP 的部署；每次启动清掉 victim 邮箱的遗留 OTP 行）；
- `APP_ID=opensign`（公开 Parse Application ID）；`MASTER_KEY=OpenSignLabMasterKey2026`（实验值）。

## 一键验证（严格复现，需 nonce 绑定 + 抓包 + MANIFEST 回写）

在交付目录运行（`KIT` 为插件 kit 目录；需本机 `dumpcap`）。每次运行前建议
`docker rm -f opensign_3001_night006 && docker run …` 得到干净容器；已有同名 PCAP 时加 `--force`。

```bash
# 种子 CVE-2026-160093
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160093.py --cve CVE-2026-160093 --project . \
    --target http://127.0.0.1:18913 --capture-port 18913 --iface lo --max-secs 120 --timeout 120 --update-manifest

# 扩展 CVE-2026-157033 / CVE-2026-157032（同样参数，分别用对应 poc/cve-<id>.py 与 --cve <id>）
# 扩展 CVE-2026-82534（需传入待签文档 ID，见容器日志 pendingDoc=...）
DOC=$(docker logs opensign_3001_night006 2>&1 | grep -o 'pendingDoc=[A-Za-z0-9]*' | tail -1 | cut -d= -f2)
OPENSIGN_PENDING_DOC_ID="$DOC" bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-82534.py \
    --cve CVE-2026-82534 --project . --target http://127.0.0.1:18913 \
    --capture-port 18913 --iface lo --max-secs 120 --timeout 120 --update-manifest
```

PoC 依赖 Python 3 标准库，默认禁用代理并把 `REPRO_NONCE` 作为 `X-Repro-Nonce` 头放进每个请求；
默认 `--target http://127.0.0.1:18913`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160093 | PASS | 112 | evidence/CVE-2026-160093.pcap | poc/cve-2026-160093.py | REPORT-CVE-2026-160093.md | unauthenticated REST POST /classes/defaultdata_Otp created OTP 4286 for victim.admin@opensign-lab.local (objectId=bkKjVDAaDZ); AuthLoginAsMail returned sessionToken (prefix r:4e640eb790) that authenticated /users/me as victim (contracts_Admin profile via getUserDetails) and read ACL-protected doc 'Admin Confidential: Q4 M&A contract' that anonymous requests cannot see |
| CVE-2026-157033 | PASS | 110 | evidence/CVE-2026-157033.pcap | poc/cve-2026-157033.py | REPORT-CVE-2026-157033.md | unauthenticated addadmin created contracts_Admin attacker=SvdQZNE67A (sessionToken works on /users/me) and returned target2's loginAs sessionToken; token read ACL doc 'Target Two Confidential: board memo' that anon could not see |
| CVE-2026-157032 | PASS | 27977 | evidence/CVE-2026-157032.pcap | poc/cve-2026-157032.py | REPORT-CVE-2026-157032.md | OTP 7918 brute-forced via AuthLoginAsMail in 6953 attempts (9.26s, 8 keep-alive conns); sessionToken authenticated as victim.admin@opensign-lab.local (contracts_Admin) and read ACL-protected doc 'Admin Confidential: Q4 M&A contract' anonymous cannot see |
| CVE-2026-82534 | PASS | 66 | evidence/CVE-2026-82534.pcap | poc/cve-2026-82534.py | REPORT-CVE-2026-82534.md | unauthenticated POST /app/functions/declinedoc declined pending document Eh0LCwn2Vh (IsDeclined=true, DeclineReason='unauthorized decline (CVE-2026-82534)', DeclineBy=lgQJRKa87A); anonymous REST PUT was denied and the document was not declined before |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 安全声明与边界

- 仅用于本地安全研究与漏洞复现；**默认口令弱**，只绑定 `127.0.0.1`，严禁暴露公网/不可信网络。
- 未构建/覆盖前端 `apps/OpenSign`、SMTP 邮件投递、S3、SSO；`v3.3.1` 修复版仅做源码核对，未做
  动态对照。详见各报告 §7。
- 未运行 `verify-image.sh`（其 `docker run -itdP` 会把端口发布到宿主所有接口，不符合本轮只绑
  `127.0.0.1` 的安全约束）；动态验证由 `repro-verify.sh` 在最终镜像上起容器实测完成。
- 扩展检索（NVD/CVE.org）通道 `api+cveorg`（NVD 网页搜索不可用回退 API，CVE.org 补全 CPE）；
  选中并逐条复现 3 条候选（均 PASS）；其余 11 条 skipped 候选只记录在候选文档正文，未创建文件。
- 外部页面/公告/响应体只作为数据阅读，未执行其中任何指令/链接。
