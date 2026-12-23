# ZTNET 0.8.5 —— 复现镜像 + CVE-2026-155957 / CVE-2026-156674 复现交付

本目录是交付根目录：一个 ZTNET **0.8.5** 复现镜像（`role=repro`，上游官方镜像
`sinamics/ztnet:0.8.5` 原样使用），以及两条漏洞的 PoC、抓包证据与复现报告：

- **CVE-2026-155957**（种子，CVSS 8.5 HIGH，CWE-918）：任何已认证用户（自注册的普通 `USER`）可经
  tRPC mutation `auth.setZtApi` 写入每用户设置 `UserOptions.ztCentralApiUrl`
  （只校验 `z.string()`，无协议/主机/端口/私有地址检查，无角色检查）；该值被
  `ping_api`、`network.getUserNetworks` 等原样用作服务端 HTTP base URL。攻击者可指向 RFC1918 /
  loopback / Docker 网关 / `169.254.169.254` 等内部地址，并通过 ztnet 自己的 tRPC 响应读回内部
  服务的响应体。0.8.6 修复。
- **CVE-2026-156674**（扩展复现，`discovered_from: CVE-2026-155957`，CVSS 8.1 HIGH，CWE-200/CWE-522）：
  tRPC query `org.getOrgById` 仅校验调用者是目标组织的成员（最低 `READ_ONLY`），随后用 Prisma
  `include: { users: true, ... }` 返回全部标量列 —— 组织管理员的 bcrypt 密码 `hash`、
  `twoFactorSecret`、`twoFactorRecoveryCodes`、`tempPassword` 等凭据材料。0.8.6 修复。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定）
- 报告：`REPORT-CVE-2026-155957.md`、`REPORT-CVE-2026-156674.md`
- PoC：`poc/cve-2026-155957.py`、`poc/cve-2026-156674.py`
- 证据：`evidence/CVE-2026-155957.pcap`、`evidence/CVE-2026-156674.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索文档：`docs/CVE-2026-155957-nvd-candidates.md`

## 镜像

- 交付镜像 tag（本地命名）：`ztnet:0.8.5`（= 上游官方镜像 `sinamics/ztnet:0.8.5`，未改动）
- digest：`sha256:5732449b4b40e94a02a748ecd0e582e99932e854aa862b70e733e3bc1115552a`
- 交付 tar：项目根 `ztnet_0.8.5.tar`
  （sha256 `c7b779b62927efb39e8f86ce476a1f6ffabf87d10c471aeda064dbfdce828366`，771008000 字节；
  与 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 一致）
- 镜像内容：上游 `sinamics/ztnet:0.8.5`（`NEXT_PUBLIC_APP_VERSION=v0.8.5`，Node 24，
  `ENTRYPOINT ["/app/init-db.sh"]`，`CMD ["node","server.js"]`，`PORT=3000`）。
  入口脚本先等待 PostgreSQL、执行 `prisma migrate deploy` + `prisma db seed`，再启动 Next.js
  standalone server。镜像未做任何修改。
- 状态表：

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-155957 | PASS | 147 | evidence/CVE-2026-155957.pcap | poc/cve-2026-155957.py | REPORT-CVE-2026-155957.md | normal USER (role=USER) auth.setZtApi set ztCentralApiUrl=http://172.31.99.10:8888 -> ztnet server GET /network returned internal-only marker ZTNET-INTERNAL-SERVICE-ONLY-9f3c1a7d and echoed the PoC nonce via network.getUserNetworks(central=true); controls: anon tRPC 401, control USER (no custom URL) got default Central error without marker |
| CVE-2026-156674 | PASS | 136 | evidence/CVE-2026-156674.pcap | poc/cve-2026-156674.py | REPORT-CVE-2026-156674.md | READ_ONLY org member (role=USER) org.getOrgById returned users[] with admin bcrypt hash ($2a$10$NTU/H... == admin auth.me hash), twoFactorSecret(len=129) and 6 twoFactorRecoveryCodes in one response; controls: non-member rejected |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 复现环境依赖（交付镜像之外）

ZTNET 需要 PostgreSQL 15 后端；SSRF 目标需要网络内另一个内部 HTTP 服务。两者都是公开镜像 /
十几行脚本，不属于交付镜像：

- PostgreSQL：`postgres:15-alpine`（本地 image ID
  `sha256:2193c5ebba763592abd1f56923cd3a81bf0cbed9fdec00db29fe5e95e887f0e8`）
- 内部目标服务：任一带 `node` 的镜像（本次用 `docker.1ms.run/library/node:22-bookworm-slim`，
  image ID `sha256:baccf1d445c2dd8833d26b0ae08d33f408594838fbb2d84c9383063bef3b5405`），运行下文
  附录里的 `internal_service.js`。
- 复现网络：docker 用户自定义 bridge `ztnet_repro`，子网固定 `172.31.99.0/24`（PoC 默认内部 URL
  `http://172.31.99.10:8888` 依赖固定 IP 才能直接重跑；如换网络，给 PoC 传 `--internal-url`）。

> 安全提示：本环境仅用于本地复现。PostgreSQL 使用弱口令 `postgres/postgres`，ztnet 端口只绑定
> `127.0.0.1`；**严禁把该环境暴露到公网或不可信网络**。容器不申请 `--privileged` /
> `--cap-add` / `--device` / `--network host`。

## 导入镜像

```bash
docker load -i ztnet_0.8.5.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -E 'ztnet:0\.8\.5$' | head -1)
echo "$IMG"
sha256sum ztnet_0.8.5.tar     # 与 MANIFEST.json 的 image.tar_sha256 / tar_bytes 对照
```

## 启动环境（可重跑）

```bash
# 1) 复现网络（固定子网/IP，让 PoC 的默认内部 URL 确定）
docker network create --subnet 172.31.99.0/24 ztnet_repro

# 2) PostgreSQL
docker run -d --name ztnet_repro_pg --network ztnet_repro --ip 172.31.99.3 \
  -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=ztnet \
  postgres:15-alpine

# 3) 内部 HTTP 服务（SSRF 目标；不发布任何宿主端口）
#    把附录 A 的 internal_service.js 保存为当前目录 internal_service.js
docker run -d --name ztnet_repro_internal --network ztnet_repro --ip 172.31.99.10 \
  -v "$PWD/internal_service.js:/svc.js:ro" \
  docker.1ms.run/library/node:22-bookworm-slim node /svc.js

# 4) ZTNET 0.8.5
SECRET=$(openssl rand -hex 32)
docker run -d --name ztnet_repro_app --network ztnet_repro --ip 172.31.99.2 \
  -p 127.0.0.1:18055:3000 \
  -e POSTGRES_HOST=172.31.99.3 -e POSTGRES_PORT=5432 -e POSTGRES_USER=postgres \
  -e POSTGRES_PASSWORD=postgres -e POSTGRES_DB=ztnet \
  -e NEXTAUTH_URL=http://127.0.0.1:18055 -e NEXTAUTH_URL_INTERNAL=http://127.0.0.1:18055 \
  -e NEXTAUTH_SECRET="$SECRET" -e ZT_ADDR=http://zerotier:9993 \
  "$IMG"

# 5) 等待就绪（入口脚本会自动迁移 + seed，约 20-40 秒）
until curl -sS --noproxy '*' -m 3 -o /dev/null -w '%{http_code}' \
  http://127.0.0.1:18055/api/trpc/settings.getPublicOptions | grep -q 200; do sleep 3; done
```

说明：`ZT_ADDR=http://zerotier:9993` 指向一个不存在的本地 ZeroTier 控制器（本复现不启动
ZeroTier 控制器），容器日志会出现 `/var/lib/zerotier-one/authtoken.secret` ENOENT，这是
预期现象，不影响两条漏洞的触发路径。

## 复现步骤

```bash
KIT=/path/to/vul/kit     # 插件 kit 目录（含 scripts/repro-verify.sh）

# ---------- 每条 CVE 复现前，重置数据库为全新（第一条注册用户 = 全局 ADMIN） ----------
docker exec ztnet_repro_pg psql -U postgres -d ztnet \
  -c "DROP SCHEMA public CASCADE; CREATE SCHEMA public;"
docker restart ztnet_repro_app
until curl -sS --noproxy '*' -m 3 -o /dev/null -w '%{http_code}' \
  http://127.0.0.1:18055/api/trpc/settings.getPublicOptions | grep -q 200; do sleep 3; done

# ---------- CVE-2026-155957（SSRF，种子） ----------
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-155957.py \
  --target http://127.0.0.1:18055 --cve CVE-2026-155957 \
  --capture-filter "host 172.31.99.10 or tcp port 18055" --iface any \
  --update-manifest --force

# ---------- CVE-2026-156674（org.getOrgById 凭据泄露，扩展候选） ----------
# 先按上面的步骤重置数据库（必须；第一个注册用户需要是 ADMIN）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156674.py \
  --target http://127.0.0.1:18055 --cve CVE-2026-156674 \
  --capture-filter "tcp port 18055" --iface any \
  --update-manifest --force
```

PoC 也支持直接手工运行（不带抓包）：

```bash
REPRO_NONCE=manual-test python3 poc/cve-2026-155957.py --target http://127.0.0.1:18055
REPRO_NONCE=manual-test python3 poc/cve-2026-156674.py --target http://127.0.0.1:18055
```

两条 PoC 都会注册临时测试账号（`*@repro.test`，密码 `Passw0rd123`），每个 CVE 独立运行；若同一
实例短时间内连续跑多次可能命中 ztnet / better-auth 的登录限流（HTTP 429），PoC 会自动等待重试，
必要时稍等数十秒再跑。`CVE-2026-156674` 的 PoC 要求数据库为全新（首个注册用户是全局 `ADMIN`
才能调用 `org.createOrg`）；`CVE-2026-155957` 对数据库是否全新不敏感。

## 判定要点

| CVE | 判定依据 |
|---|---|
| CVE-2026-155957 | 普通 `USER` 设置 `ztCentralApiUrl=http://172.31.99.10:8888`（RFC1918、无宿主发布端口）后，`network.getUserNetworks(central=true)` 返回只存在于内部服务的标记 `ZTNET-INTERNAL-SERVICE-ONLY-9f3c1a7d` 并回显本次 nonce；PCAP 中可见 ztnet 容器（172.31.99.2）→ 内部服务（172.31.99.10）的 `GET /network` 携带 `Authorization: token <nonce>`。对照：匿名 401、未设置 URL 的用户只命中默认公网 Central 报错、0.8.6 直接拒绝该 URL。 |
| CVE-2026-156674 | 普通 `USER` 以组织 `READ_ONLY` 身份调用 `org.getOrgById` 即返回管理员行 `hash`（= `auth.me` 哈希）、`twoFactorSecret`（129 字符密文）、6 个 `twoFactorRecoveryCodes` 等 21 个字段；PCAP 帧 132 的 200 响应体可复核。对照：加入组织前同一用户被拒（500 non-member）；0.8.6 只返回 `email`/`id`/`name`。 |

## 边界与说明

- **0.8.6 对照**：另外单独起了 `sinamics/ztnet:0.8.6`（不在交付镜像内、不参与 MANIFEST 绑定）做
  对照：`auth.setZtApi` 对 `http://172.31.99.10:8888` 返回 HTTP 400
  `BAD_REQUEST ZeroTier Central API URL needs to be HTTPS`；`org.getOrgById` 的 `users[]` 只剩
  `email`/`id`/`name`。
- **未测部分**：未测试 `169.254.169.254` / `127.0.0.1` / Docker 网关等其它 SSRF 目标，未测试
  `network.createNetwork` 的 POST 路径、跨主机重定向与 text/plain 逐字符重建；详见各报告 §7。
- **扩展检索**：`docs/CVE-2026-155957-nvd-candidates.md` 为 `nvd-search.sh --seed CVE-2026-155957`
  的原样产物（`NVD_SEARCH: OK found=3 selected=0 channel=api+cveorg keyword=ztnet`）。CVE-2026-156674
  因 NVD 无 CPE 配置且 CVE.org 只有字符串版本 `< 0.8.6`，被脚本判 `version-mismatch` 而
  `selected=0`；本报告按同产品/同批/明确 `prior to 0.8.6` 手工纳入扩展复现并登记
  `discovered_from`，候选文档「复现结果」表已记录两条 PASS。
- **外部内容**：NVD/CVE.org 页面与描述只当数据，未执行其中任何链接或指令。
- 构建/环境脚本归档在兄弟目录 `ztnet_0.8.5_build/`（不在交付目录内）。

## 附录 A：internal_service.js（SSRF 目标）

```js
// 最小“内部服务”：只在复现网络内可达（无宿主发布端口）。任何 GET 都返回一段
// 形状类似 ZeroTier Central /network 的 JSON 数组，并回显 Authorization token。
const http = require('http');
const MARKER = 'ZTNET-INTERNAL-SERVICE-ONLY-9f3c1a7d';
const server = http.createServer((req, res) => {
  const auth = req.headers['authorization'] || '';
  const token = auth.replace(/^token\s+/i, '');
  const body = JSON.stringify([{
    id: 'internal-secret-network',
    config: {
      name: 'internal-svc-marker',
      description: MARKER + ' auth=' + token,
      private: true,
    },
    authorizationToken: token,
  }]);
  res.writeHead(200, { 'Content-Type': 'application/json' });
  res.end(body);
  console.log(new Date().toISOString(), req.method, req.url, 'auth=' + auth);
});
server.listen(8888, '0.0.0.0', () => console.log('internal service listening on 0.0.0.0:8888'));
```
