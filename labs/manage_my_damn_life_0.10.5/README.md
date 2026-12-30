# Manage My Damn Life 0.10.5 复现环境（CVE-2026-161571）

自托管任务/日历应用 **Manage My Damn Life**（Next.js，上游 `intri-in/manage-my-damn-life-nextjs`）`v0.10.5` 的漏洞复现镜像交付说明。
本环境用于复现 **CVE-2026-161571**：`otpIsValid()` 用存储的“提交尝试”记录而非邮件验证码校验，未认证攻击者知道用户名即可重置任意账号（含管理员）密码。

## 镜像

- 镜像名（本地 tag）：`manage-my-damn-life:0.10.5-w019`
- 镜像 digest：`sha256:a99b938dfc846a7cccc71e0ea7240bf4652d1cb0396341438d275ddae0bbc740`
- 角色：`repro`（最小复现镜像，sqlite 单容器）
- 镜像内包含：v0.10.5 源码编译产物（Next.js standalone）、已迁移的 sqlite 数据库、两个预置账号

## 外部 tar 交付物

- 位置：与交付目录同级的 `docker_tar` 目录（外部交付目录，不在本目录内）：
  `/home/wsl/chat/docker_tar/manage-my-damn-life_0.10.5_w019.tar`
- 大小：356645376 字节
- sha256：`1b3d1346936065011381fd039ac4b0cf98cd7f891b201ccff1bcdb4200d4fe3e`
  （以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准）
- 导入与校验：

```bash
sha256sum manage-my-damn-life_0.10.5_w019.tar   # 应等于上面的 sha256
docker load -i manage-my-damn-life_0.10.5_w019.tar
docker images | grep manage-my-damn-life        # 确认镜像 tag 0.10.5-w019
```

## 瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes：2063051923（naive 单阶段镜像：完整源码 + 全部 node_modules（含 dev 依赖）+ 构建工具链）
- after_bytes：346445070（多阶段 slim 镜像：仅 Next.js standalone 运行树 + 静态/公有资源 + config/models/migrations + 预置 sqlite）
- methods：`multi-stage-rebuild-on-slim-base`、`drop-build-toolchain-and-full-source-tree`、`drop-dev-dependencies-and-npm-cache`、`single-runtime-copy-standalone-only`
- 复核用 digest：`sha256:a99b938dfc846a7cccc71e0ea7240bf4652d1cb0396341438d275ddae0bbc740`（与镜像 digest 一致）

## 启动

```bash
# 随机宿主端口（每次重新分配，必须现查）
docker run -d --name mmdl-repro -P manage-my-damn-life:0.10.5-w019
docker port mmdl-repro 3000        # 例：0.0.0.0:3xxxx，取冒号后端口

# 或固定只绑定本机回环端口（推荐，避免暴露到其它网卡）
docker run -d --name mmdl-repro -p 127.0.0.1:3000:3000 manage-my-damn-life:0.10.5-w019
```

- 容器内进程：非 root 用户 `node` 运行 `node server.js`（Next.js standalone），监听 `3000`。
- 环境变量（镜像内已设置，可用 `-e` 覆盖）：`NODE_ENV=production`、`PORT=3000`、`HOSTNAME=0.0.0.0`、`DB_DIALECT=sqlite`、`DB_NAME=/app/data/mmdl.sqlite`、`USE_NEXT_AUTH=false`、`DISABLE_USER_REGISTRATION=false`、`AES_PASSWORD=mmdl-repro-aes-key`。
- 数据：sqlite 文件 `/app/data/mmdl.sqlite`（镜像内已执行 `sequelize-cli db:migrate --env sqlite` 并写入预置账号）。删除/重建容器即回到初始状态。

## 默认凭据（预置账号）

| 用户名 | 密码 | 级别 | 说明 |
|---|---|---|---|
| `admin` | `AdminPassw0rd!` | level=1（管理员） | 被重置的目标账号（PoC 会重置它） |
| `victim` | `VictimPassw0rd!` | level=0（普通用户） | 第二个账号，用于展示 `/api/admin/getusers` 返回多条用户 |

- 账号由构建阶段 `seed.js` 写入，格式与上游 `forceInsertUserIntoDB()` 一致（bcrypt 10 轮口令哈希；`userhash = sha512(username)`）。要重置镜像状态，重新 `docker rm -f mmdl-repro` 并从镜像新建容器即可。

## 一键验证

```bash
PORT=$(docker port mmdl-repro 3000 | head -1 | awk -F: '{print $NF}')
curl -s http://127.0.0.1:${PORT}/login | grep -o '<title[^>]*>[^<]*</title>'
# 期望：<title data-next-head="">MMDL - Login</title>，HTTP 200
```

镜像级校验命令（容器内端口 3000，期望 `/login` 页面含 `MMDL`）：

```bash
verify-image.sh manage-my-damn-life:0.10.5-w019 --port 3000 --path /login --expect-title "MMDL"
```

漏洞复现（详见 `REPORT-CVE-2026-161571.md`）：

```bash
python3 poc/cve-2026-161571.py --target http://127.0.0.1:${PORT}
# 末行应为：REPRO_VERDICT: PASS ...
```

## 已知现象（不是故障）

- 首次访问页面/接口有 1 秒左右的 Next.js 冷启动时间（standalone server 启动约 0.3 秒，首个请求触发编译产物加载）。
- `docker logs` 会打印 Sequelize 的 SQL 调试日志（`Executing (default): SELECT ...`）以及每 15 分钟一次的安装状态检查查询，属正常输出。
- `/api/admin/getusers` 在该版本返回序列化后的 Sequelize 实例（被脱敏的 `dataValues` 等内部字段），不是干净的账号列表；这是上游实现如此，不影响“管理员权限”判定，账号身份以 `/api/users/info` 的 `username=admin, level=1` 为准。
- 未接 SMTP：`/api/users/requestotp` 的真实发信路径在本环境不可用（漏洞链不需要它）。
- 数据库用 sqlite（上游支持的方言之一），非上游默认的 MySQL/PostgreSQL；漏洞代码路径与方言无关。

## 安全声明

- **默认口令弱**（`AdminPassw0rd!` / `VictimPassw0rd!`），仅用于隔离的复现环境。
- 容器未启用 HTTPS/访问控制；`docker run -P` 会把 3000 端口发布到宿主机所有接口。**严禁**将本环境暴露到公网或不可信网络；本机使用时请用 `-p 127.0.0.1:3000:3000` 绑定回环地址。
- 本镜像仅用于授权的漏洞复现与验证。

## 本环境不展示什么（边界）

- 只包含**受影响版本 0.10.5**；不包含修复版本 0.11.1，不能在同一镜像内做“修复前后对比”。
- 未启用 NextAuth 第三方登录（`USE_NEXT_AUTH=false`）；该模式下 `/api/users/modifypassword` 的行为与内置账号模式不同（直接 401）。
- 未测试 MySQL/PostgreSQL 后端，也未测试真实 SMTP 重置邮件流程。
- `admin` 账号被 PoC 重置后密码变为 `Pwned-via-161571!`；如需重新复现请重建容器。

## 交付物索引

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、tar 校验和、瘦身审计、CVE 条目与证据绑定） |
| `REPORT-CVE-2026-161571.md` | 漏洞复现报告（结论 PASS、复现步骤、PCAP 逐流摘要、对照表、边界） |
| `poc/cve-2026-161571.py` | 可独立运行的 PoC（未认证两步重置 admin 密码并接管管理员） |
| `evidence/CVE-2026-161571.pcap` | 本次验证运行的真实抓包（208 帧） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与抓包溯源 |
| `docs/CVE-2026-161571-nvd-candidates.md` | 扩展候选检索结果（自动生成） |

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161571 | PASS | 208 | evidence/CVE-2026-161571.pcap | poc/cve-2026-161571.py | REPORT-CVE-2026-161571.md | 未认证两步请求（先提交 sha256_base64(1337) 再提交 1337，reqid 自选，userhash=sha512(admin)）使 /api/users/modifypassword 返回 200 PASSWORD_RESET_OK；随后用新密码登录 admin 得 ssid，以 admin 身份 GET /api/admin/getusers 200 返回全部用户；对照单次错码 401 且攻击者密码登录 401，原密码现已 401 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
