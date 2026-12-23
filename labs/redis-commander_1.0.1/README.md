# Redis Commander 1.0.1 —— CVE-2026-157031 复现交付

本目录是交付根目录。包含一个基于 npm 官方 `redis-commander@1.0.1` / `@1.0.2` 的复现镜像
（`role=repro`，单容器内含 redis-server、受害实例与两个对照实例）和一条漏洞的复现三件套
（PoC / PCAP / 报告）：

- `CVE-2026-157031`：Redis Commander 1.0.1 `createApp()` 在「仅配置 SSO JWT 登录、未配置静态
  HTTP Basic 凭据」时把认证判定为禁用（`httpAuthDisabled=true`）；未认证攻击者可直接调用 API v3 与
  legacy 路由，或经 `/api/v3/auth/sso`、空凭据 `signin` 获取会话 token，进而读取/修改/删除 Redis key
  并执行 Redis 命令（CVSS 3.1 9.8 CRITICAL，CWE-306；GHSA-ffqj-cp2f-gx9w；1.0.2 修复）

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-157031.md`
- PoC：`poc/cve-2026-157031.py`
- 证据：`evidence/CVE-2026-157031.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-157031-nvd-candidates.md`（本轮扩展检索无新增候选，见报告 §7）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157031 | PASS | 249 | evidence/CVE-2026-157031.pcap | poc/cve-2026-157031.py | REPORT-CVE-2026-157031.md | redis-commander 1.0.1 with SSO-only config (SSO_ENABLED=true+SSO_JWT_SECRET, no HTTP_USER/HTTP_PASSWORD): /api/v3/auth/status shows ssoEnabled=true and signInRequired=false, so unauthenticated GET /api/v3/strings returns prod:secret-token and legacy /apiv2/key returns the same value; empty-credential /api/v3/auth/signin and invalid-token /api/v3/auth/sso both return usable session tokens; unauthenticated create/modify/delete of keys and /api/v3/exec SET/DEL succeed. Controls: 1.0.2 with identical SSO-only config answers 401 everywhere (valid SSO JWT still 200), 1.0.1 with SSO+HTTP-Basic answers 401 everywhere |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum redis-commander_1.0.1.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i redis-commander_1.0.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'redis-commander:1.0.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`redis-commander:1.0.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f rc-cve157031 >/dev/null 2>&1 || true
docker run -d --name rc-cve157031 \
    -p 127.0.0.1:18081:8081 -p 127.0.0.1:18082:8082 -p 127.0.0.1:18083:8083 \
    "$IMG"
docker logs -f rc-cve157031        # 等到出现 ready: port 8081 / 8082 / 8083（Ctrl-C 退出日志）
```

容器内一个 redis-server（127.0.0.1:6379，连接 id `R:127.0.0.1:6379:0`）与三个 redis-commander 实例：

| 宿主端口（固定映射） | 容器端口 | 实例 | 配置 | 角色 |
|---|---|---|---|---|
| 18081 | 8081 | redis-commander **1.0.1** | SSO-only：`SSO_ENABLED=true` + `SSO_JWT_SECRET=lab-sso-shared-secret-7d1f2c9b`，**无** `HTTP_USER`/`HTTP_PASSWORD` | **受害 target** |
| 18082 | 8082 | redis-commander **1.0.2** | 同 SSO-only 配置 | 修复版对照 |
| 18083 | 8083 | redis-commander **1.0.1** | SSO + HTTP Basic（`HTTP_USER=admin`、`HTTP_PASSWORD=LabControl-Passw0rd!`） | 认证启用对照 |

启动时写入的「生产数据」：`prod:secret-token = REDIS-PROD-SECRET-9f2c41d7b8e6`、
`prod:db-password = dbs3cr3t-P@ssw0rd`、hash `prod:session:alice`。

一键动态验证（自动抓包 + nonce 绑定 + 回写 MANIFEST；PoC 默认把 target 端口 +1 / +2 当作两个对照端口）：

```bash
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-157031.py \
    --target http://127.0.0.1:18081 --cve CVE-2026-157031 \
    --capture-port 18081 --iface lo --timeout 120 --update-manifest
# 期望末行：REPRO_VERIFY: PASS
# 已有 evidence/CVE-2026-157031.pcap 时需要 --force 才会覆盖重抓
```

单独运行 PoC（不抓包）：`python3 poc/cve-2026-157031.py --target http://127.0.0.1:18081`
（37 项断言；末行 `REPRO_VERDICT: PASS ...`；指向 1.0.2 时判 FAIL，见报告 §6）。

## 环境配置（与默认部署的差异）

- 镜像：debian bookworm-slim + 官方 Node.js 22.24.0 二进制包；npm 官方 registry 安装
  `redis-commander@1.0.1`（`/opt/rc101`）与 `redis-commander@1.0.2`（`/opt/rc102`，`--omit=optional`，
  使用随包 bcryptjs）；`redis-server` 7.0.15（Debian 包）绑定 127.0.0.1。
- 三个 redis-commander 均以 `--redis-host 127.0.0.1 --redis-port 6379` 启动、`NOSAVE=true`。
- 漏洞所需配置（仅 8081 实例）：`SSO_ENABLED=true`、`SSO_JWT_SECRET=...`、`SSO_ISSUER=https://idp.lab.test`、
  `SSO_AUDIENCE=redis-commander`，且不设 `HTTP_USER` / `HTTP_PASSWORD` / `HTTP_PASSWORD_HASH`。
  这是上游文档允许的「单点登录」部署方式；1.0.1 的 `app.ts` 只看 static basic 凭据，于是把认证关闭。
- 对照实例：8082 换成 1.0.2（同一 SSO-only 配置，修复后 `signInRequired=true`）；8083 在 1.0.1 上补上
  静态 HTTP Basic 凭据（`signInRequired=true`）。
- 无反向代理/TLS；Redis 无鉴权（仅容器内 127.0.0.1）。

## 默认凭据（实验用）

- 8081 受害实例：**无需任何凭据**（这正是漏洞）；SSO shared secret `lab-sso-shared-secret-7d1f2c9b`，
  issuer `https://idp.lab.test`，audience `redis-commander`（PoC 用它们生成合法 HS256 JWT 做正向对照）。
- 8083 对照实例：`admin` / `LabControl-Passw0rd!`（唯一静态凭据，仅用于对照登录成功）。
- 无其它账号；容器不持久化数据，`docker rm` 后重建即回到初始状态。

## 安全声明

- 本镜像按漏洞条件配置了「SSO-only」的 8081 实例，**存在可被未认证利用的 CVE-2026-157031**
  （任何能访问 8081 的人都能读写 Redis、执行 Redis 命令）。
- `docker run -P` 会把端口发布到宿主**所有接口**；**严禁**把该容器暴露到公网或不可信网络，
  只在受控/隔离实验环境（建议如上 `-p 127.0.0.1:<port>:<port>` 仅绑回环）中使用。
- 容器内运行 redis-server 与三个 Node 进程（非 root 需求），没有挂载宿主目录/凭据，没有 docker.sock，
  不需要 `--privileged` / `--cap-add` / `--device` / `--network host`。

## 已知现象 / 边界

- 这是最小复现镜像（`role=repro`），不是固件或整机仿真：debian 容器 + 官方 npm 包。
- 漏洞只在「启用 SSO（`SSO_ENABLED=true` 且配置签名 key）但未配置 `HTTP_USER`/`HTTP_PASSWORD`」
  时成立；1.0.1 若配置了静态 HTTP Basic 凭据则认证正常生效（见 8083 对照）。
- 1.0.1 在认证关闭时 `jwtSecret` 每次启动随机生成且不做 token 校验，所以「拿到 token」只是症状，
  根因是全部路由未认证放行（详见报告 §7）。
- 只实测了 1.0.1（受害）与 1.0.2（修复对照）；0.7.0–1.0.0 未构建；RS256/JWKS 的 SSO 形态未测。
- 本机 WSL2 loopback 在突发大量新 TCP 连接时 `dumpcap` 会丢包，故 PoC 在每个请求后按 `REPRO_PACE`
  （默认 0.06s）节流；未改抓包工具与校验规则（详见报告 §7）。
- 本轮 NVD/CVE.org 关键词扩展仅命中种子自身，无新增候选（`docs/CVE-2026-157031-nvd-candidates.md`）。
- 更完整的边界与未测项见 `REPORT-CVE-2026-157031.md` §7。
