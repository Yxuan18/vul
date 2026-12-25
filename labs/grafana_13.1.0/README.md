# Grafana 13.1.0 —— 复现镜像 + CVE-2026-142621 复现交付

本目录是交付根目录。包含一个基于官方 Grafana OSS 13.1.0 发布包的最小可复现环境
（`role=repro`，真实 `/usr/share/grafana/bin/grafana` 服务，默认监听 3000）与一条漏洞复现三件套
（PoC / PCAP / 报告）：

- `CVE-2026-142621`（CWE-362，CVSS 4.0 **9.2 CRITICAL**，Grafana 安全公告
  <https://grafana.com/security/security-advisories/cve-2026-142621/>，标题
  "RCE in SQL Expressions via Memory Corruption"）：
  Grafana 的 **SQL expressions** 引擎（`pkg/expr/sql`，go-mysql-server）在执行 `GROUP BY` 时，
  一个 goroutine 读 child 行、另一个 goroutine 更新聚合缓冲，两个部分并发运行；而**递归 CTE** 的
  工作行保存在 plan 节点上（无锁），会话 warnings 也在无锁 append。Viewer 角色（本镜像为匿名 Viewer）
  向 `POST /api/ds/query` 提交 `datasource={"type":"__expr__","uid":"__expr__"}`、`type="sql"`、
  `expression="WITH RECURSIVE ... GROUP BY ..."` 即可触发数据竞争 → 同一条确定性 SQL 的答案被破坏。
  13.1.0 起 `sqlExpressions` 默认启用；修复版本 13.1.13 / 13.2.9 / 13.3.4 / 13.4.1 / 13.0.16 / 12.4.18
  （2026-12-22），修复为新增 `pkg/expr/sql/groupby_exec.go`（单 goroutine 顺序聚合）。
  - 实测（13.1.0）：同一条 SQL（正确 `a=8.5, c=8`）顺序 120 次 16 次错、16 并发 960 次 228 次错
    （HTTP 200 但 `a` 变成 7.875 / 6.25 / 9 / 8.75 …）；13.1.13 同负载 120/120 + 960/960 全对。
  - **未复现**公告所称的进程崩溃/RCE（约 3000+ 请求无 panic/fatal），详见报告 §7 的边界说明。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-142621.md`
- PoC：`poc/cve-2026-142621.py`
- 证据：`evidence/CVE-2026-142621.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-142621-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 94 / 候选 93 / 已选 5；
  5 条候选均为同批 Grafana 修复且本次未复现，原因见文档与报告 §7）
- 镜像 tar：`grafana_13.1.0.tar`（1,567,998,464 字节；校验以 `MANIFEST.json` 的
  `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-142621 | PASS | 25664 | evidence/CVE-2026-142621.pcap | poc/cve-2026-142621.py | REPORT-CVE-2026-142621.md | Grafana 13.1.0 同一确定性 SQL expression (WITH RECURSIVE + GROUP BY) 返回被竞争条件破坏的错误结果: 顺序 16/120 错误、16 并发 228/960 错误 (正确应为 a=8.5,c=8; 样本 ['[[7.875], [8]]', '[[6.25], [8]]']); fixed(version=13.1.13): seq 120/120 correct, par(16w) 960/960 correct, corrupted=0 errors=0 elapsed=3.2s; 未观察到进程崩溃/RCE |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum grafana_13.1.0.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入并取实际镜像名
docker load -i grafana_13.1.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':13.1.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构造的镜像标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），
MANIFEST 的 `image.tag` 只记录 `grafana:13.1.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `debian:bookworm-slim`（本机已有）。
- 解包官方 Grafana OSS 13.1.0 linux-amd64 发布包
  （GitHub release `v13.1.0` 的 `grafana_13.1.0_28013217238_linux_amd64.deb`，299,919,588 字节，sha256 `75412533c4f8c57c3d14a7f11cc048249012e24e2046f19453bacc7d70462215`；
  用 `dpkg -x` 装入 `/usr/share/grafana`、`/usr/sbin/grafana*`、`/etc/grafana`）。
  镜像内是**真实 Grafana 13.1.0 二进制**（`/usr/share/grafana/bin/grafana`，526,690,936 字节）与完整
  `public/` 前端资源；删掉了 `docs/`；镜像以系统用户 `grafana` 运行，共 1.55 GB。
  - 构建时 `docker.1ms.run` 拉取 `grafana/grafana:13.1.0` 被限速到 ~10 KB/s（30 s 仅 160 KB），
    因此改用官方 GitHub release 的同一 .deb 包，非模拟实现。
- 配置（`/etc/grafana/grafana.ini` + `/etc/grafana/provisioning/datasources/datasources.yaml`）：
  - `[auth.anonymous] enabled = true, org_name = Main Org., org_role = Viewer`（公告要求 Viewer 角色；
    匿名 Viewer 访问是公告明确提到的场景之一）；同时以 `GF_AUTH_ANONYMOUS_*` 环境变量兜底。
  - `[feature_toggles] sqlExpressions = true`（13.1.0 已默认开启，这里显式写出；环境变量
    `GF_FEATURE_TOGGLES_SQLEXPRESSIONS=true` 同样生效）。
  - 关闭遥测/更新检查（离线实验）；日志 `mode=console`（`docker logs` 可看真实栈/错误）。
  - provision 了内置 TestData 数据源（可选，**触发不需要任何外部 SQL 数据源**：
    触发 SQL 只引用自身的递归 CTE，SQL expressions 引擎在空输入 frames 上执行）。
- 容器启动：
  `docker run -d --name grafana142621-vuln -p 127.0.0.1:<port>:3000 <image>`
  （Grafana 默认管理凭据 `admin` / `admin`；本 PoC 不需要它，匿名 Viewer 即可）。
- 构建材料（`Dockerfile`、`grafana.ini`、`provisioning/`、`build.sh`、deb 包）不在交付目录，已归档到
  兄弟目录 `grafana_13.1.0_build/`（`docker/` 与 `work/src/`；可重跑
  `bash docker/build.sh 13.1.0 <prefix>/grafana:13.1.0`）。

## 启动与访问

```bash
docker run -d --name grafana142621-vuln -p 127.0.0.1:13001:3000 "$IMG"
for i in $(seq 1 30); do curl -s --noproxy '*' http://127.0.0.1:13001/api/health && break; sleep 1; done
# {"database":"ok","version":"13.1.0",...}
```

（`-p 127.0.0.1:<宿主端口>:3000` 只绑本机回环，比 `-P` 更收敛；端口可自选空闲端口。
访问宿主机映射端口务必带 `--noproxy '*'`，PoC 内已显式禁用代理。）

### 修复版对照（可选，不在交付镜像内）

用归档的 `build.sh` 从官方 v13.1.13 deb 构建同样配置的对照镜像，并 `-p 127.0.0.1:13002:3000` 启动：

```bash
cd ../grafana_13.1.0_build
bash docker/build.sh 13.1.13 <prefix>/grafana:13.1.13-fixed
docker run -d --name grafana142621-fixed -p 127.0.0.1:13002:3000 <prefix>/grafana:13.1.13-fixed
```

（构建脚本会从 GitHub release `v13.1.13` 下载 `grafana_13.1.13_50372696959_linux_amd64.deb`，
若 `work/src/` 里已有该 deb 则直接用。）

## 一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）

```bash
cd <交付目录>
GRAFANA_FIXED_TARGET=http://127.0.0.1:13002 bash <kit>/scripts/repro-verify.sh \
    poc/cve-2026-142621.py --target http://127.0.0.1:13001 --cve CVE-2026-142621 \
    --capture-filter "tcp port 13001 or tcp port 13002" --iface lo \
    --project "$PWD" --update-manifest --force
# 末行应为 REPRO_VERIFY: PASS，并打印 nonce / PCAP 帧数 / sha256
```

手工最小复现（不抓包；`GRAFANA_FIXED_TARGET` 不设时跳过修复版对照）：

```bash
REPRO_NONCE=manual-nonce-01 GRAFANA_FIXED_TARGET=http://127.0.0.1:13002 \
    python3 poc/cve-2026-142621.py --target http://127.0.0.1:13001
# 末行应为 REPRO_VERDICT: PASS ...
```

PoC 行为：`/api/health` → 对照组 benign grouped SQL expression（`[[1,2],[1,2]]`）→ 触发组 crafted
`WITH RECURSIVE ... GROUP BY ...` 顺序 120 次 + 16 并发 ×60 次 → 统计「HTTP 200 但结果被破坏」的次数；
若给了 `GRAFANA_FIXED_TARGET` 再在 13.1.13 上做同样的负载并断言 100% 正确。所有请求都带
`X-Repro-Nonce: $REPRO_NONCE` 头（PCAP 可检索）。

## 默认凭据

- 匿名访问：`[auth.anonymous] enabled = true`，角色 **Viewer**（公告的触发前提）。**严禁暴露公网/不可信
  网络**——这是刻意配置成可被匿名 Viewer 触发的漏洞靶机。
- Grafana 自带管理员：`admin` / `admin`（未改；复现不需要）。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **`/api/ds/query` 的结果 `a` 在 13.1.0 上每次都可能不同**：正确值是 `a=8.5, c=8`；在 13.1.0 上
   同一 SQL 重复发送时常返回 `7.875 / 6.25 / 9 / 8.75 / 8.0 …` 等错误值（HTTP 200、无报错），
   这就是 CVE-2026-142621 的竞争条件后果；返回 `8.5` 是正常值、不代表没漏洞。
2. **单条 crafted 请求可能「看起来正常」**：竞争是概率性的（顺序约 20%、16 并发约 24% 的请求被破坏），
   所以 PoC 要重复/并发发送才能稳定判定。
3. **公告称可崩溃/RCE，实测未出现进程崩溃或 RCE**：约 3000+ 请求（含深递归、派生表、标量子查询、
   除零 warnings 变体）全部 HTTP 200、容器持续 Up、日志无 panic/fatal。Go 数据竞争在生产构建下不保证
   崩溃；本交付把「竞争条件 + 结果/状态破坏」判 PASS，「崩溃/RCE」记为未复现的公告潜在影响（见报告 §7）。
4. **不需要外部 SQL 数据源**：触发 SQL 只引用自身递归 CTE；Grafana 日志会有
   `logger=expr.sql warn msg="no tables found in SQL query"`，这是正常路径（`TablesList` 过滤掉 CTE 名
   后为空），不是错误。
5. **首次启动有插件后台安装报错**（`plugin.backgroundinstaller` 连接 grafana.com 证书失败）：离线环境
   正常现象，不影响 `/api/ds/query`。
6. **`evidence/MAP.tsv` 的 `nonce` 列**记录的是 capture-pcap 的 tag nonce，与 MANIFEST 的 `nonce`
   （本次运行 nonce，已在 PCAP 原始字节中命中 2140 次）不同；门禁以 MANIFEST nonce 的 PCAP 命中为准。
7. **镜像/ tar 较大**：镜像 1.55 GB（`bin/grafana` 527 MB + `public/` 535 MB + bundled 插件 67 MB）；
   tar 1.46 GiB。
