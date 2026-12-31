# Meteor 3.5.3 —— CVE-2026-162163 / CVE-2026-162162 漏洞复现环境

本目录是 Meteor 3.5.3 的最小复现交付，含两条 PASS：

- **CVE-2026-162163**（种子）：EJSON `$escape` 原型污染绕过受限集合单 ID 选择器校验，未认证 DDP 布尔 oracle 恢复密码重置 token / TOTP 密钥并接管账号 → `REPORT-CVE-2026-162163.md`
- **CVE-2026-162162**（NVD/CVE.org 扩展候选）：实时观察器（change streams）用 Minimongo 重匹配事件，选择器求值分歧泄露被 MongoDB 排除文档的投影字段 → `REPORT-CVE-2026-162162.md`

本 README 面向拿到镜像 tar 的使用者。

## 镜像与外部 tar

- 镜像 tag：`meteor:3.5.3-w003`（role=`repro`，最小复现镜像；digest 见 `MANIFEST.json` 的 `image.digest`）
- tar **不在交付目录内**，交付人放在外部 tar 目录（默认 sibling `<本目录名>_artifacts`，本轮放在编排器指定的外部 tar 目录）。
  获取/校验以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：

```bash
# 在外部 tar 目录里自发现并校验（不要依赖 .tar.sha256 伴生文件）
sha256sum *.tar | grep a3500bf066ef5ba874c772b1d27d8f4c8fe3b775e67e8bf040e3d9b8abe99560
# a3500bf066ef5ba874c772b1d27d8f4c8fe3b775e67e8bf040e3d9b8abe99560  <tar 文件名>.tar   （434963456 字节）

docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.5.3-w003$'
```

## 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.5.3-w003$' | head -1)
docker run -d --name meteor-repro -p 127.0.0.1:18300:3000 "$IMG"
# 容器内 /usr/local/bin/start-meteor-lab.sh 依次：
#   mongod --replSet rs0 --bind_ip 127.0.0.1 --port 27017  → init-replset.js 等 primary
#   → node main.js (PORT=3000, MONGO_URL=mongodb://127.0.0.1:27017/meteor?replicaSet=rs0)
docker port meteor-repro 3000/tcp      # 若改用 -P，每次都会重新分配宿主端口，必须现查
```

- 用 `-P` 会发布到宿主所有接口；本复现只映射 `127.0.0.1`。
- 可用环境变量覆盖：`PORT`（默认 3000）、`ROOT_URL`（默认 `http://127.0.0.1:$PORT`）、`MONGO_URL`（默认带 `?replicaSet=rs0`）。
- 容器内用户 `1000:1000`，无需任何特权/额外能力；MongoDB 数据与日志在容器内 `/data/`（容器停止即丢弃，每次 `docker run` 都是全新库 + 全新随机 token/密钥）。
- 副本集（单节点 `rs0`）用于让 Meteor 3.5.3 选择 change-streams 实时观察器（CVE-2026-162162 复现需要；对 CVE-2026-162163 无影响）。

## 默认凭据与实验数据

- 受害者账号（应用启动时自动创建，仅用于复现）：
  - username `victim`；email `victim@meteor-lab.test`；初始密码 `victim-original-password-2026`（CVE-2026-162163 的 PoC 不需要它）
  - 每次启动随机生成：`services.password.reset.token`（16 位 hex，有效期按 accounts-password 默认）与
    `services.twoFactorAuthentication.secret`（16 位 base32，TOTP 密钥字段，与 `accounts-2fa` 登录校验读取的字段同名）
- 低权限账号（CVE-2026-162162 的 PoC 用它登录，PR:L）：username `subscriber`；email `subscriber@meteor-lab.test`；口令 `subscriber-password-2026`
- 数据库 `meteor`（MongoDB 127.0.0.1:27017，`rs0`，无鉴权，仅在容器内监听）
- 应用没有 `insecure` / `autopublish`；`Meteor.users` 仅有 accounts-base 默认的 `allow({update})` 规则；另有 `labdocs` 集合与发布 `lab.divergent`（选择器 `{ foo: /\Aabc/ }`、投影 `{ secret: 1 }`，要求登录）以及写入/查询 fixture 方法 `lab.insertDoc` / `lab.updateDoc` / `lab.mongoIds`

## 一键验证

```bash
# 1) 服务健康检查（HTTP 200，body: meteor-lab ok）
curl --noproxy '*' -s http://127.0.0.1:18300/health

# 2) 种子 CVE-2026-162163（全新容器；同一容器只能成功跑一次）
REPRO_NONCE=RV-test-nonce python3 poc/cve-2026-162163.py --target 127.0.0.1:18300
# 末行应为：REPRO_VERDICT: PASS ...

# 3) 扩展候选 CVE-2026-162162（另起一个全新容器，否则 labdocs 里已有固定 _id 会冲突）
# docker rm -f meteor-repro && docker run -d --name meteor-repro -p 127.0.0.1:18300:3000 "$IMG"
REPRO_NONCE=RV-test-nonce python3 poc/cve-2026-162162.py --target 127.0.0.1:18300
# 末行应为：REPRO_VERDICT: PASS ...

# 4) 带抓包的严格验证（kit 的 repro-verify.sh；起包前先起全新容器）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-162163.py \
    --target 127.0.0.1:18300 --cve CVE-2026-162163 \
    --capture-port 18300 --project . --update-manifest --force      # 末行 REPRO_VERIFY: PASS
```

预期输出（PoC 全部 `[PASS]`）：
- `cve-2026-162163.py`：普通选择器被 403 `Not permitted...` 拒绝；污染选择器不匹配返回 `result 0`、匹配返回 403 `Access denied`；oracle 恢复出重置 token 与 TOTP 密钥；`resetPassword` 成功；`lab.whoami` 返回 victim 身份（`marker=VICTIM-ACCOUNT-ACCESS`）。
- `cve-2026-162162.py`：未登录订阅被拒；以 `subscriber` 登录并订阅 `lab.divergent`；写入 `foo:'Aabcxyz'` 与更新 `foo:'Aabc-updated'` 的文档（`lab.mongoIds` 证明被 MongoDB 排除）却收到带 `secret` 投影字段的 `added` 事件；正常文档 `foo:'abcAabc'` 正常收到。

## 镜像瘦身审计摘要

- `slimming.profile` = `repro-rebuild`
- `before_bytes` = 1,148,644,762（朴素单运行时阶段构建：`mongo:6.0` 全镜像为底 + node + 未裁剪 bundle）
- `after_bytes` = 420,624,967（`docker image inspect` 实测，配合 `MANIFEST.json` 的 digest）
- methods：`multi-stage-build`、`ubuntu2204-base-instead-of-mongo-image`、`mongod-binary-and-ldd-libs-only`、
  `node-binary-only`、`prune-bundle-drop-uWebSockets.js`、`prune-bundle-drop-npm-sourcemaps`、
  `prune-bundle-drop-openpgp-browser-dist`、`prune-bundle-drop-docs-tests-type-defs`
- 瘦身细节：运行时底座 `ubuntu:22.04` 只放 `node` 二进制、`mongod` 6.0.28 及其 ldd 共享库（`/opt/mongo`）、
  裁剪后的 Meteor bundle（去掉未使用的 `uWebSockets.js` 121MB、npm 源映射、openpgp 浏览器 dist、文档/测试/类型声明）
  与启动脚本。

## 已知现象（不是坏了）

- 启动后约 3–6 秒 `/health` 才返回 200（等待 mongod 就绪 + 副本集选主 + Meteor 启动）；`start-meteor-lab.sh` 有 60 秒有界轮询。
- 容器日志出现 `[init-replset] initiate ok 1` / `[init-replset] primary ready` 属正常（单节点副本集选主）。
- **两个 PoC 都需要全新容器才能重跑**：`cve-2026-162163.py` 会 `resetPassword` 改掉受害者密码并清掉重置 token；
  `cve-2026-162162.py` 使用固定 `_id`（`excluded-leak` 等），二次插入会报冲突。重跑请 `docker rm -f` 后重新 `docker run`。
- `cve-2026-162163.py` 约发 190 次 DDP 方法调用（181 次 oracle 探测），抓包约 1100 帧；`cve-2026-162162.py` 抓包约 66 帧。
- `evidence/MAP.tsv` 的 nonce 列是 `capture-pcap.sh` 内部标签的 nonce；`MANIFEST.json` 的 `nonce` 才是本次验证绑定的 nonce（PCAP 中可检索到）。
- 镜像 `node` 为 v24.24.0，bundle `.node_version.txt` 为 v24.15.0（同 ABI；Meteor boot.js 只要求 >= v18.16.0）。
- 未安装 `accounts-2fa`；TOTP 只是同名字段的预置密钥，不跑 2FA 登录码校验。

## 安全声明

- 这是**故意存在漏洞**的实验室镜像：未认证攻击者可绕过选择器校验接管账号，低权限用户可读到被排除文档的投影字段。默认口令弱、无 TLS。
- **严禁**暴露到公网或不可信网络；只在本地 `127.0.0.1` / 隔离实验网使用，用完 `docker rm -f`。

## 本环境不展示什么（边界）

- 只构建了 **Meteor 3.5.3**（两条公告的受影响区间都包含 3.5.3；3.3/3.4/3.6 未单独验证）。
- 重置 token / TOTP 密钥是启动时写入的随机 fixture，不走真实发信/OTP 流程；MongoDB 与 Node 同容器、单节点副本集（非独立数据库主机/多副本/分片集群）。
- CVE-2026-162162 只测了 `changeStreams` 驱动 + PCRE `\A` 分歧选择器；未测 `oplog` 驱动（`MONGO_OPLOG_URL`）、`$type`、被否定的 `$elemMatch`、collation 分歧。
- 实验室 fixture 方法（`lab.whoami`、`lab.insertDoc`、`lab.updateDoc`、`lab.mongoIds`、`lab.divergent` 发布）仅为复现设置，不代表真实应用的业务代码。
- 详细边界与实测证据见 `REPORT-CVE-2026-162163.md` §7、`REPORT-CVE-2026-162162.md` §7、`docs/CVE-2026-162163-nvd-candidates.md`。

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162163 | PASS | 1100 | evidence/CVE-2026-162163.pcap | poc/cve-2026-162163.py | REPORT-CVE-2026-162163.md | unauth DDP /users/updateAsync plain selector -> 403 Not permitted; $escape {__proto__:{_id}} selector bypasses ID check: non-match result 0 vs match 403 Access denied; oracle recovered 16-char reset token + 16-char TOTP secret (181 probes), resetPassword with recovered token succeeded, lab.whoami marker=VICTIM-ACCOUNT-ACCESS email=victim@meteor-lab.test |
| CVE-2026-162162 | PASS | 66 | evidence/CVE-2026-162162.pcap | poc/cve-2026-162162.py | REPORT-CVE-2026-162162.md | subscriber (PR:L) subscribed lab.divergent (selector {foo:/\Aabc/}) on MongoDB 6 replica set; MongoDB reference query lab.mongoIds=["allowed-control"] excludes excluded-leak/excluded-both, yet change-stream observer delivered added:excluded-leak.secret=SECRET-EXCLUDED-RV-323ebf824cdf514dd0e4e542 (insert) and added:excluded-both.secret=SECRET-UPDATE-RV-323ebf824cdf514dd0e4e542 (after update); legit allowed-control delivered |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
