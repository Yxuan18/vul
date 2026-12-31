# Meteor 3.5.4 —— CVE-2026-162164 漏洞复现环境

本目录是 Meteor 3.5.4 的最小复现交付，含一条 PASS：

- **CVE-2026-162164**（种子）：`accounts-passwordless` 的 `requestLoginTokenForUser` DDP 方法选择器未校验导致 NoSQL 注入，未认证攻击者用 `selector.id = {"$expr": ...}` 与 500/403 响应差异作布尔 oracle，恢复密码重置 token / TOTP 密钥并接管账号 → `REPORT-CVE-2026-162164.md`

本 README 面向拿到镜像 tar 的使用者。

## 镜像与外部 tar

- 镜像 tag：`meteor:3.5.4-w007`（role=`repro`，最小复现镜像；digest 见 `MANIFEST.json` 的 `image.digest`）
- tar **不在交付目录内**，交付人放在外部 tar 目录（默认 sibling `<本目录名>_artifacts`，本轮放在编排器指定的外部 tar 目录）。
  获取/校验以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准：

```bash
# 在外部 tar 目录里自发现并校验（不要依赖 .tar.sha256 伴生文件）
sha256sum *.tar | grep <MANIFEST.json 的 image.tar_sha256>
# <sha256>  <tar 文件名>.tar   （字节数见 MANIFEST.json 的 image.tar_bytes）

docker load -i *.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.5.4-w007$'
```

## 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.5.4-w007$' | head -1)
docker run -d --name meteor-repro -p 127.0.0.1:18301:3000 "$IMG"
# 容器内 /usr/local/bin/start-meteor-lab.sh 依次：
#   mongod --replSet rs0 --bind_ip 127.0.0.1 --port 27017  → init-replset.js 等 primary
#   → node main.js (PORT=3000, NODE_ENV=production, MONGO_URL=mongodb://127.0.0.1:27017/meteor?replicaSet=rs0)
docker port meteor-repro 3000/tcp      # 若改用 -P，每次都会重新分配宿主端口，必须现查
```

- 用 `-P` 会发布到宿主所有接口；本复现只映射 `127.0.0.1`。
- 可用环境变量覆盖：`PORT`（默认 3000）、`ROOT_URL`（默认 `http://127.0.0.1:$PORT`）、`MONGO_URL`、`NODE_ENV`（默认 `production`）。
- 容器内用户 `1000:1000`，无需任何特权/额外能力；MongoDB 数据与日志在容器内 `/data/`（容器停止即丢弃，每次 `docker run` 都是全新库 + 全新随机 token/密钥）。
- 副本集（单节点 `rs0`）沿用同系列 3.5.3 实验镜像的启动方式（对本条 CVE 无影响）。
- **`NODE_ENV=production` 且不设置 `MAIL_URL` 是复现关键**：命中用户时 `requestLoginTokenForUser` 会走进发登录 token 邮件分支，`Email.sendAsync` 在 production 无 `MAIL_URL` 时抛错 → DDP 500；未命中时（带 `options.userCreationDisabled: true`）返回 DDP 403，二者差异就是布尔 oracle。

## 默认凭据与实验数据

- 受害者账号（应用启动时自动创建，仅用于复现）：
  - username `victim`；email `victim@meteor-lab.test`；初始密码 `victim-original-password-2026`（PoC 不需要它）
  - 每次启动随机生成：`services.password.reset.token`（16 位 hex）与
    `services.twoFactorAuthentication.secret`（16 位 base32 TOTP 密钥字段，与 `accounts-2fa` 登录校验读取的字段同名）
- 数据库 `meteor`（MongoDB 127.0.0.1:27017，`rs0`，无鉴权，仅在容器内监听）
- 应用没有 `insecure` / `autopublish`；应用包：`meteor-base`、`mongo`、`ecmascript`、`accounts-base`、`accounts-password`、`accounts-passwordless`；方法 `lab.whoami` 未登录抛 `not-authorized`，登录后返回 `{userId, username, email, marker:'VICTIM-ACCOUNT-ACCESS'}`

## 一键验证

```bash
# 1) 服务健康检查（HTTP 200，body: meteor-lab ok）
curl --noproxy '*' -s http://127.0.0.1:18301/health

# 2) 种子 CVE-2026-162164（全新容器；同一容器只能成功跑一次）
REPRO_NONCE=RV-test-nonce python3 poc/cve-2026-162164.py --target 127.0.0.1:18301
# 末行应为：REPRO_VERDICT: PASS ...

# 3) 带抓包的严格验证（kit 的 repro-verify.sh；起包前先起全新容器）
bash <kit>/scripts/repro-verify.sh poc/cve-2026-162164.py \
    --target 127.0.0.1:18301 --cve CVE-2026-162164 \
    --capture-port 18301 --project . --update-manifest --force      # 末行 REPRO_VERIFY: PASS
```

预期输出（PoC 全部 `[PASS]`）：
- `cve-2026-162164.py`：未登录 `lab.whoami` 被拒；普通 email/字符串 id/恒假 `$expr` 选择器均返回 403；`selector.id = {"$expr": 匹配}` 返回 500；oracle 恢复出 16 位 hex 重置 token 与 16 位 base32 TOTP 密钥；`resetPassword` 用恢复的 token 成功；`lab.whoami` 返回 victim 身份（`marker=VICTIM-ACCOUNT-ACCESS`）。

## 镜像瘦身审计摘要

- `slimming.profile` = `repro-rebuild`
- `before_bytes` = 1,149,088,150（朴素单运行时阶段构建：`mongo:6.0` 全镜像为底 + node + 未裁剪 bundle）
- `after_bytes` = 420,699,497（`docker image inspect` 实测，配合 `MANIFEST.json` 的 digest）
- methods：`multi-stage-build`、`ubuntu2204-base-instead-of-mongo-image`、`mongod-binary-and-ldd-libs-only`、
  `node-binary-only`、`prune-bundle-drop-uWebSockets.js`、`prune-bundle-drop-npm-sourcemaps`、
  `prune-bundle-drop-openpgp-browser-dist`、`prune-bundle-drop-docs-tests-type-defs`
- 瘦身细节：运行时底座 `ubuntu:22.04` 只放 `node` 二进制、`mongod` 6.0.28 及其 ldd 共享库（`/opt/mongo`）、
  裁剪后的 Meteor 3.5.4 bundle（去掉未使用的 `uWebSockets.js` 121MB、npm 源映射、openpgp 浏览器 dist、文档/测试/类型声明）
  与启动脚本；bundle 的 `programs/server/node_modules` 复用同依赖版本的 npm 安装结果。

## 已知现象（不是坏了）

- 启动后约 3–6 秒 `/health` 才返回 200（等待 mongod 就绪 + 副本集选主 + Meteor 启动）；`start-meteor-lab.sh` 有 60 秒有界轮询。
- 容器日志出现 `[init-replset] initiate ok 1` / `[init-replset] primary ready` 属正常（单节点副本集选主）。
- **PoC 需要全新容器才能重跑**：`cve-2026-162164.py` 会 `resetPassword` 改掉受害者密码并清掉重置 token；重跑请 `docker rm -f` 后重新 `docker run`。
- `cve-2026-162164.py` 约发 180 次 DDP 方法调用（178 次 oracle 探测），抓包约 973 帧。
- `evidence/MAP.tsv` 的 nonce 列是 `capture-pcap.sh` 内部标签的 nonce；`MANIFEST.json` 的 `nonce` 才是本次验证绑定的 nonce（PCAP 中可检索到）。
- 镜像 `node` 为 v24.24.0，bundle `.node_version.txt` 为 v24.22.1（同 ABI；Meteor boot.js 只要求 >= v18.16.0）。
- 未安装 `accounts-2fa`；TOTP 只是同名字段的预置密钥，不跑 2FA 登录码校验。
- 默认 `Accounts._options.ambiguousErrorMessages` 为 true，所以「用户不存在」的 403 消息是
  `Something went wrong. Please check your credentials.`（不是 `User not found`），判定以错误码 403 为准。

## 安全声明

- 这是**故意存在漏洞**的实验室镜像：未认证攻击者可注入 NoSQL 选择器、用布尔 oracle 恢复重置 token/TOTP 密钥并接管账号。默认口令弱（受害者初始密码固定）、无 TLS。
- **严禁**暴露到公网或不可信网络；只在本地 `127.0.0.1` / 隔离实验网使用，用完 `docker rm -f`。

## 本环境不展示什么（边界）

- 只构建了 **Meteor 3.5.4**（公告受影响区间 `< 3.4.4` 与 `3.5 < 3.5.5`；3.3/3.4 未单独验证）。
- 500/403 oracle 依赖 `NODE_ENV=production` 且未配置 `MAIL_URL`（发信抛错）；未测配置真实 SMTP 的场景。
- 重置 token / TOTP 密钥是启动时写入的随机 fixture，不走真实发信/OTP 流程；MongoDB 与 Node 同容器、单节点副本集。
- 未安装 `accounts-2fa`；未测 DDP 限速影响（3.5.4 默认限速不含 `requestLoginTokenForUser`）。
- 详细边界与实测证据见 `REPORT-CVE-2026-162164.md` §2、§7；扩展候选（如有）见 `docs/CVE-2026-162164-nvd-candidates.md`。
- 同轮另有 Meteor 3.5.3 镜像复现 CVE-2026-162163 / CVE-2026-162162（不同 canonical 目录 `meteor_3.5.3`）；该镜像不含 `accounts-passwordless`，与本条无关。

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162164 | PASS | 973 | evidence/CVE-2026-162164.pcap | poc/cve-2026-162164.py | REPORT-CVE-2026-162164.md | unauth DDP requestLoginTokenForUser selector.id={$expr} injection: non-match -> 403, match -> 500 (Boolean oracle); oracle recovered 16-char reset token + 16-char TOTP secret (178 calls), resetPassword with recovered token succeeded, lab.whoami marker=VICTIM-ACCOUNT-ACCESS email=victim@meteor-lab.test |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
