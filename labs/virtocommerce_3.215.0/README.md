# Virto Commerce Platform 3.215.0 —— CVE-2022-51038 复现镜像 + 复现交付

本目录是交付根目录：一个 Virto Commerce Platform **3.215.0**（受影响）通用复现镜像
（`role=repro`），以及 **CVE-2022-51038**（随产品发布的硬编码 X.509 密钥 `virtocommerce.pfx`
被用来签发 JWT → 未认证伪造管理员令牌 → 列出账号 / 创建管理员）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2022-51038.md`
- PoC：`poc/cve-2022-51038.py`；证据：`evidence/CVE-2022-51038.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索：`docs/CVE-2022-51038-nvd-candidates.md`（命中 2、候选 1 条、已选 0，无候选可复现）

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2022-51038 | PASS | 104 | evidence/CVE-2022-51038.pcap | poc/cve-2022-51038.py | REPORT-CVE-2022-51038.md | forged RS256 JWT signed with shipped virtocommerce.pfx key (password 'virto'; cert serial 482e53df1e594c89d5905c6a64719424566055f9) with role=__administrator,aud=resource_server accepted: users/search 200 listed seeded admin id=1eb2fa8ac6574541afdb525833dadb46; users/create succeeded=true created administrator w010-repro-admin (users/search isAdministrator=true createdBy=cve-2022-51038-forged-admin); controls: anon 401, tampered sig 401, wrong aud 401, role=__customer 403 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 交付镜像 tag：`virtocommerce-platform:3.215.0`
- 镜像 digest（ID）：`sha256:e3a98b16e60854d37fa10b0c6ad938228e152c85129af445daaf87ee33bddc9e`
- 交付 tar：由本交付人放在外部目录 `docker_tar/`（交付目录**内不含** tar）。文件名按 `virtocommerce-platform_*.tar`
  自发现；sha256 / 字节数见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`。
- 构建内容：
  - 平台：`ghcr.io/virtocommerce/platform:3.215.0-master-cafae536`（vc-platform tag `3.215.0`，
    commit `cafae53672b225f2c4f34f5860eb346050a6c743` 的官方发布镜像；内含
    `certificates/virtocommerce.pfx`、`virtocommerce.crt` 与原厂 `appsettings.json`）
  - 数据库：`mcr.microsoft.com/mssql/server:2022-latest` 底座 + 本地 SQL Server 2022（库 `VirtoCommerce3`）
  - 运行时：.NET 6（从上面平台镜像拷入 `/usr/share/dotnet`）
- 瘦身审计（`slimming`）：`profile=repro-rebuild`，before=1827487867 → after=1758299861 字节
  （减少 69188006 字节），手段：`multi-stage-build, flatten-single-layer, drop-docs-man-locale, drop-apt-cache, drop-pdb`
  （详值见 `MANIFEST.json`）。
- 构建材料在兄弟目录 `virtocommerce_3.215.0_build/`（不在交付目录内）。

## 导入镜像

```bash
# 在 tar 所在外部目录（例如 docker_tar/）执行，文件名自发现：
ls *.tar
docker load -i virtocommerce-platform_*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^virtocommerce-platform:3\.215\.0$' | head -1)
echo "$IMG"                                  # virtocommerce-platform:3.215.0
sha256sum virtocommerce-platform_*.tar       # 与 MANIFEST.json 的 image.tar_sha256 对照
docker image inspect "$IMG" --format '{{.Id}}'   # 应为 sha256:e3a98b16...bddc9e
```

## 启动

```bash
docker run -d --name vc-51038 -p 127.0.0.1:18080:8080 virtocommerce-platform:3.215.0
# 就绪轮询（首次启动约 15–40 秒：SQL Server 起来 → EF 建库迁移 → 平台监听 8080）
for i in $(seq 1 60); do [ "$(curl -s --noproxy '*' http://127.0.0.1:18080/health)" = "Healthy" ] && break; sleep 3; done
curl -s --noproxy '*' http://127.0.0.1:18080/health    # Healthy
docker port vc-51038                                    # 8080/tcp -> 127.0.0.1:18080
```

- 端口：容器内 `8080` = Virto Commerce Platform（HTTP）。用 `-P` 时宿主端口每次重新分配，
  必须 `docker port <容器名>` 现查；上面示例固定绑到 `127.0.0.1:18080`。
- 容器入口 `/usr/local/bin/start.sh`：以 `mssql` 用户启动 SQL Server（`127.0.0.1:1433`，
  `ACCEPT_EULA=Y`、`MSSQL_PID=Developer`、`MSSQL_MEMORY_LIMIT_MB=2048`），等 1433 可连后执行
  `dotnet VirtoCommerce.Platform.Web.dll`（`ASPNETCORE_URLS=http://0.0.0.0:8080`）。
- 配置在 `/opt/virtocommerce/platform/appsettings.json`：
  - `Auth` 段为**原厂默认值**（漏洞成立的关键）：`Authority=""`、`Audience="resource_server"`、
    `PublicCertPath=./certificates/virtocommerce.crt`、`PrivateKeyPath=./certificates/virtocommerce.pfx`、
    `PrivateKeyPassword=virto`
  - 为复现改造的只有：`ConnectionStrings:VirtoCommerce` 指向容器内 SQL Server（sa 口令见下）、
    `VirtoCommerce:AllowInsecureHttp=true`（便于 HTTP 起服务）、`ExternalModules:AutoInstallModuleBundles=[]`（离线）

## 默认凭据（实验用弱口令）

- 平台内置管理员：`admin`（id `1eb2fa8ac6574541afdb525833dadb46`，`isAdministrator=true`，
  `passwordExpired=true`，由平台启动时 `UseDefaultUsersAsync` 自动 seed；本次复现**未使用其口令**，
  漏洞无需登录）。
- 数据库：SQL Server `sa` / `Virto_Repro_Passw0rd!51038`（库 `VirtoCommerce3`，只监听容器内 127.0.0.1:1433，
  未映射到宿主）。
- **安全声明**：上述口令/密钥是实验用弱口令，镜像仅用于本地复现；严禁暴露到公网或不可信网络。
  启动时未加任何访问控制，请只绑定 `127.0.0.1`。

## 一键验证

```bash
# 1) 匿名访问管理 API 应被拒
curl -s --noproxy '*' -o /dev/null -w 'anon currentuser -> %{http_code}\n' \
  http://127.0.0.1:18080/api/platform/security/currentuser     # 401
curl -s --noproxy '*' -o /dev/null -w 'anon users/search -> %{http_code}\n' \
  -X POST -H 'Content-Type: application/json' -d '{"take":5}' \
  http://127.0.0.1:18080/api/platform/security/users/search    # 401

# 2) 复现 PoC（自带 5 个对照 + 3 个触发行；用随产品发布的 virtocommerce.pfx 私钥签 JWT）
REPRO_NONCE=manual-nonce-51038 python3 poc/cve-2022-51038.py --target http://127.0.0.1:18080
#   末行应为：REPRO_VERDICT: PASS ...

# 3) 一体化抓包 + nonce 绑定 + 校验（需 dumpcap；见插件 preflight）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2022-51038.py --project . \
  --target http://127.0.0.1:18080 --cve CVE-2022-51038 \
  --capture-port 18080 --iface any --update-manifest --force
#   末行应为：REPRO_VERIFY: PASS

# 4) 结构门禁
bash "$KIT/scripts/clean-delivery.sh" . --tar-dir <外部 tar 目录>
#   末行应为：CLEAN_DELIVERY: PASS
```

## 已知现象（不是故障）

- 首次启动较慢（约 15–40 秒）：SQL Server 起库 + EF 迁移建库 + seed admin；用 `/health` 轮询就绪。
- 日志里会有 `HttpsRedirectionMiddleware ... Failed to determine the https port` 警告，属正常
  （本环境用 HTTP 验证）。
- 容器内存占用：SQL Server 进程上限设 2GB，建议给容器 ≥ 3GB 可用内存。
- 容器重启（`docker restart`）会复用同一容器文件系统的 SQL Server 数据；`docker rm` 重跑则是全新库。
- PoC 是幂等的：每次先删除测试账号 `w010-repro-admin` 再新建（`DELETE .../users?names=w010-repro-admin`）。
- 宿主访问映射端口务必加 `--noproxy '*'`，否则会被全局代理劫持导致超时。

## 边界（这个环境不展示什么）

- 只搭了受影响版本 **3.215.0**，没有 3.216.0 修复版对照（修复是去掉预置证书、改为运行时生成 X.509）。
- 未安装任何 commerce 模块，只覆盖平台管理 API（`/api/platform/security/*`）。
- 未验证用新建管理员走 `/connect/token` 口令流程或登录 UI（PoC 直接伪造令牌即得管理员权限）。
- 未验证伪造令牌对其它模块 API 的权限范围。
