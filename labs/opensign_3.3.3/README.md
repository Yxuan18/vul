# OpenSign 3.3.3 漏洞复现交付（种子 CVE-2026-160414）

本目录是 **OpenSign 3.3.3**（`apps/OpenSignServer`，Parse Server 8.6.x + 云函数，上游 tag `v3.3.3`）
上 1 条未认证账户接管漏洞的可复现环境与证据：

| CVE | CVSS | CWE | 一句话 | 结论 |
|---|---|---|---|---|
| CVE-2026-160414（种子） | 9.1 CRITICAL | CWE-1393 | 联系人 `_User` 被上游写成 `username = email`、`password = email`；未认证者用联系人邮箱同时作用户名与口令经 `/app/login` 或 `loginuser` 登录，读写签署文档并改密接管账户 | PASS |

每条结论详见对应报告；本文件只做导航与重跑说明。扩展检索与候选处理记录见
`docs/CVE-2026-160414-nvd-candidates.md`。

## 目录

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、外部 tar 的 sha256/字节数、slimming 审计、CVE 结论/nonce/PCAP） |
| `README.md` | 本导航文件 |
| `REPORT-CVE-2026-160414.md` | 种子 CVE-2026-160414 复现报告（PASS，含 PCAP 帧级证据、对照、边界） |
| `poc/cve-2026-160414.py` | 种子 PoC（未认证 email=password 登录 + 读/改文档 + 改密接管） |
| `evidence/CVE-2026-160414.pcap` | 真实抓包（对应一次 `repro-verify.sh` 运行，含 nonce 与全部关键请求/响应） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和 / 抓包溯源 |
| `docs/CVE-2026-160414-nvd-candidates.md` | 自动扩展检索（NVD/CVE.org）候选记录与处理结果 |

## 镜像

- 镜像 tag：`opensign:3.3.3-w004`（无前缀 tag，沿用既有项目 `opensign:3.0.1-night006` 式无前缀 tag 惯例）；
  digest 与大小以 `MANIFEST.json` 为准。镜像 tar 放在交付目录之外的外部 tar 目录
  （校验和见 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes`；交付目录内不放任何 `*.tar`）。
  ```bash
  docker load -i <外部 tar 文件>
  docker images --format '{{.Repository}}:{{.Tag}}' | grep 'opensign:3.3.3-w004'
  ```
- 内容（单容器，约 841 MiB）：
  - `ubuntu:22.04` 精简载体 + 从 `mongo:7` 拷入的 `mongod` 7.0 及其 `ldd` 依赖库（去掉
    mongos/mongosh/mongodb-database-tools）；Node.js 22（来自 `node:22-bookworm-slim`，仅 node/npm）；
  - `/usr/src/app`：上游 `apps/OpenSignServer` tag **v3.3.3（未改动）**，生产依赖按上游
    `package-lock.json` 用 `npm ci --omit=dev` 安装；
  - 实验入口与夹具：`/usr/local/bin/opensign-entrypoint.sh`、`/usr/src/app/seed.js`（非上游文件）。
  - 入口脚本依次启动 `mongod`（127.0.0.1:27017）与 `node index.js`（容器内 0.0.0.0:8080，Parse
    挂载点 `/app`），等待就绪后执行幂等 `seed.js`，最后打印
    `[entrypoint] opensign lab ready on port 8080`。数据库在容器层，`docker rm -f` 重建即清空。
- 启动（**只绑 127.0.0.1**；容器不需要任何特权，不使用 `--privileged`/`--cap-add`/`--device`/
  `--network host`）：
  ```bash
  docker rm -f opensign_3303_w004 >/dev/null 2>&1
  docker run -d --name opensign_3303_w004 -p 127.0.0.1:19417:8080 opensign:3.3.3-w004
  # 等日志出现： [entrypoint] opensign lab ready on port 8080   （约 5–15 秒）
  curl -s --noproxy '*' -H 'X-Parse-Application-Id: opensign' http://127.0.0.1:19417/app/health
  # -> {"status":"ok"}
  ```
- 环境变量（镜像默认）：`USE_LOCAL=true`、`APP_ID=opensign`、`MASTER_KEY=OpenSignLabMasterKey2026`
  （容器内实验值）、`MONGODB_URI=mongodb://127.0.0.1:27017/OpenSignDB`、`PARSE_MOUNT=/app`、
  `PORT=8080`、`NODE_ENV=production`。

> **安全警告**：本镜像与实验数据使用**弱默认口令**，仅供本地隔离实验使用；务必只绑定
> `127.0.0.1`，**严禁暴露到公网或任何不可信网络**。验证结束后请清理容器：
> `docker rm -f opensign_3303_w004`。

### 实验数据 / 默认凭据（仅实验用，切勿用于任何对外环境）

- `org.admin@opensign-lab.local` / `AdminPass#2026`：`contracts_Admin`（`contracts_Users`）+ 租户；
  seed 用它登录后调用真实云函数 `linkcontacttodoc` 把签名人挂到文档上；
- `signer.victim@opensign-lab.local`：由 `linkcontacttodoc` 创建的联系人（上游代码赋值
  `username = email`、`password = email`，本漏洞的受害者）；
- 文档 “Signer Confidential MSA: Vendor Pricing Terms”：ACL 仅 admin 与 signer 联系人，
  `Note = CONFIDENTIAL-MSA-2026::unit-price-4820-net60`（PoC 会改写 `Note` 并给 signer 改密；
  重跑 PoC 前请重建容器以恢复夹具）。

## 验证

```bash
cd /home/wsl/chat/opensign_3.3.3
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160414.py \
  --target http://127.0.0.1:19417 --cve CVE-2026-160414 \
  --capture-port 19417 --iface lo --force --update-manifest
```

- PoC 默认 `--target http://127.0.0.1:19417`；抓包用 `--iface lo`（本机 `any` 伪接口对 loopback
  在 dumpcap 停止时有丢包）。
- 动态验证以 `repro-verify.sh`（`REPRO_VERIFY: PASS`，退出码 0）为准；`REPRO_NONCE` 由验证器注入，
  PoC 对每个请求自动附带 `X-Repro-Nonce` 头。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160414 | PASS | 134 | evidence/CVE-2026-160414.pcap | poc/cve-2026-160414.py | REPORT-CVE-2026-160414.md | unauthenticated POST /app/login and /functions/loginuser both authenticated as contact signer.victim@opensign-lab.local (objectId=P55lN4I0au) with password==email; session read+modified ACL doc SCgysFnE0A (CONFIDENTIAL-MSA-2026) and changepassword set a new password that logs in and still reads the doc; controls (wrong password, anonymous doc read) failed |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 安全声明与边界

- 仅用于本地安全研究与漏洞复现；**默认口令弱**，只绑定 `127.0.0.1`，严禁暴露公网/不可信网络。
- 未构建/覆盖前端 `apps/OpenSign`、SMTP 邮件投递、S3、SSO；`editContact`/`ContactBookAftersave`
  两条同源写入口仅做源码核对，未单独动态触发。详见报告 §7。
- 未运行 `verify-image.sh`（其 `docker run -itdP` 会把端口发布到宿主所有接口，不符合本轮只绑
  `127.0.0.1` 的安全约束）；动态验证由 `repro-verify.sh` 在最终镜像上起容器实测完成。
- 扩展检索（NVD/CVE.org）通道 `api+cveorg`（NVD 网页搜索未解析，降级 API；CVE.org 补全 CPE），
  `found=16 selected=0`：15 条候选全部跳过（11 条 `version-mismatch`、4 条 `other-product`），
  未尝试任何候选；候选只记录在 `docs/CVE-2026-160414-nvd-candidates.md` 正文，未创建文件。
- 外部页面/公告/响应体只作为数据阅读，未执行其中任何指令/链接。
