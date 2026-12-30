# ArangoDB 3.12.10 漏洞复现环境与证据交付（CVE-2026-161269、CVE-2026-126755、CVE-2026-161281、CVE-2026-161267、CVE-2026-161268）

本目录是 ArangoDB 3.12.10 的 Docker 复现环境与证据交付包：一个可离线导入的最小化复现镜像、
5 条 CVE 的 PoC / PCAP / 报告（首轮种子 `CVE-2026-161269` 与其扩展候选 `CVE-2026-126755`；
夜间追加种子 `CVE-2026-161281` 与其扩展候选 `CVE-2026-161267`；
本轮追加种子 `CVE-2026-161268`）、
扩展候选文档，以及 `MANIFEST.json` 索引契约。所有结论以 `MANIFEST.json` 与 `repro-verify.sh`
的动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | ArangoDB 3.12.10（官方镜像同源发行包 `arangodb3e_3.12.10-1_amd64.deb`，企业版构建 `ArangoDB 3.12.10 enterprise [linux]`） |
| 镜像标签 | `arangodb:3.12.10-w001`（无组织前缀，按本批项目惯例；镜像名不含配置的禁用前缀） |
| 镜像 digest | `sha256:ef703b044fc6827f2964adad34bed5cc4b477101340030cd7d4d3d98c49ddc06` |
| 镜像体积 | 417,644,461 字节 |
| 瘦身审计 | `profile=repro-rebuild`，before 579,764,075 → after 417,644,461 字节（多阶段扁平 rootfs；移除 rclone-arangodb、arangobackup/arangobench/arangodump/arangoexport/arangoimport/arangorestore/arangovpack 与 man/doc；保留 arangosh 供上游 entrypoint 初始化探活） |
| 外部 tar | 不在交付目录内，位于 `/home/wsl/chat/docker_tar/`（文件名不写入交付件，校验以 `MANIFEST.json` 为准） |
| tar sha256 / 字节数 | 见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` |

导入与校验（校验和以 `MANIFEST.json` 为准）：

```bash
# 在外部 tar 目录按 MANIFEST 的 tar_sha256 核对（可选）
sha256sum *.tar   # 期望与 MANIFEST.image.tar_sha256 一致

docker load -i <外部 tar 目录中的本镜像 tar>
docker image inspect arangodb:3.12.10-w001 --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:ef703b044fc6827f2964adad34bed5cc4b477101340030cd7d4d3d98c49ddc06
```

## 2. 启动与端口

```bash
docker run -d --name arango_w001 -p 127.0.0.1:18529:8529 arangodb:3.12.10-w001
# 等日志出现 "is ready for business"（首次启动会初始化系统库，约 10–30 秒）
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18529/_api/version   # 无 token 期望 401
```

- 容器内监听 `8529`。README 示例只绑定宿主回环 `127.0.0.1`；请勿把该实验端口暴露到公网或不可信网络。
  （`run-app.sh` 默认 `-P` 会发布到宿主所有接口，仅限本机隔离实验使用。）
- 入口为上游 3.12.10 `docker-entrypoint.sh`（alpine/3.12.10 官方仓库版本），`CMD` 追加
  `--server.jwt-secret-folder /opt/repro/jwt-folder`，`--server.authentication=true`（上游 entrypoint 传入），
  `server.authentication-system-only` 保持默认 `true`。
- 镜像内置测试口令：`ENV ARANGO_ROOT_PASSWORD=arangorepro161269`（仅复现用；不要用于任何真实部署）。
- 镜像内容改动：`/opt/repro/jwt-folder/key0`（ES256 EC 私钥，active）、`key1`（对应 EC 公钥，passive）；
  `/etc/arangodb3/arangod.conf` 按上游 Dockerfile 同规则 sed（`127.0.0.1`→`0.0.0.0`，`file = -`，删 `uid` 行）；
  未声明 `VOLUME`（数据库目录在容器层，新容器会重新初始化）。

## 3. 交付内容

| 路径 | 说明 |
|---|---|
| `poc/cve-2026-161269.py` | ES256 JWT folder 模式算法混淆 PoC（HS256 用 EC 公钥 PEM 作 HMAC 密钥伪造超级用户 token；3 个对照组 + 4 个触发断言） |
| `evidence/CVE-2026-161269.pcap` | 种子验证抓包（164 帧，含 nonce） |
| `REPORT-CVE-2026-161269.md` | 种子复现报告 |
| `poc/cve-2026-126755.py` | 扩展候选 PoC（`%5f` 编码下划线路径解析差异未认证超级用户读写 `_users`；2 个对照组 + 4 个触发/恢复断言） |
| `evidence/CVE-2026-126755.pcap` | 候选验证抓包（168 帧，含 nonce） |
| `REPORT-CVE-2026-126755.md` | 候选复现报告 |
| `poc/cve-2026-161281.py` | 追加种子 PoC（低权限用户向 `POST /_db/<db>/_api/tasks` 传 `isSystem:true` 获非受限内部 JS 上下文读 `/etc/passwd`、`/etc/hostname`；4 个权限/沙箱对照 + 3 个触发断言 + 任务清理） |
| `evidence/CVE-2026-161281.pcap` | 追加种子验证抓包（154 帧，含 nonce） |
| `REPORT-CVE-2026-161281.md` | 追加种子复现报告 |
| `poc/cve-2026-161267.py` | 扩展候选 PoC（search-alias 视图 + `failOnWarning:true` 查询未建索引字符串字段触发 `std::terminate`；3 个对照 + 2 个触发/日志断言） |
| `evidence/CVE-2026-161267.pcap` | 候选验证抓包（406 帧，含 nonce） |
| `REPORT-CVE-2026-161267.md` | 候选复现报告（含与公告影响的差异说明） |
| `poc/cve-2026-161268.py` | 追加种子 PoC（只读用户向 `POST /_db/<db>/_admin/foxx/script`、`/_admin/foxx/tests` 触发已安装 Foxx 服务代码在非受限上下文读写 `/etc/passwd`、`/etc/hostname` 与 `/tmp` marker；5 个权限/沙箱对照 + 5 个触发断言） |
| `evidence/CVE-2026-161268.pcap` | 追加种子验证抓包（508 帧，含 nonce） |
| `REPORT-CVE-2026-161268.md` | 追加种子复现报告（含与上游 3.12.12 修复差异说明） |
| `docs/CVE-2026-161269-nvd-candidates.md` | NVD / CVE.org 关键词扩展候选文档（首轮种子；含未复现候选说明） |
| `docs/CVE-2026-161281-nvd-candidates.md` | 追加种子的 NVD / CVE.org 关键词扩展候选文档（含偏差说明与候选处理记录） |
| `docs/CVE-2026-161268-nvd-candidates.md` | 追加种子的 NVD / CVE.org 关键词扩展候选文档（含偏差说明与候选处理记录） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据校验与抓包元数据 |
| `MANIFEST.json` | 交付契约（镜像 digest / tar / 瘦身审计 / CVE 结论） |

## 4. 验证与结论

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161269 | PASS | 164 | evidence/CVE-2026-161269.pcap | poc/cve-2026-161269.py | REPORT-CVE-2026-161269.md | ES256 folder 模式下 alg=HS256 伪造 token（EC 公钥 PEM 作 HMAC 密钥）被接受：/_api/user HTTP 200 含 root；创建 pwned161269 HTTP 201；preferred_username=root 访问 /_api/database HTTP 200；无 token/错误密钥/错误 iss 均 401 |
| CVE-2026-126755 | PASS | 168 | evidence/CVE-2026-126755.pcap | poc/cve-2026-126755.py | REPORT-CVE-2026-126755.md | 默认 authentication-system-only 下未认证 PUT /_db/_system/%5fapi/simple/first-example 返回 200，读出 _users/root 的密码哈希 e418424517464cd7… 与 salt e25505e9；未认证 update-by-example 修改 root 文档（updated=1，extra.cveprobe=cve126755-c03128863de9）并恢复；未编码路径 /_api/simple/* 无凭据均 401 |
| CVE-2026-161281 | PASS | 154 | evidence/CVE-2026-161281.pcap | poc/cve-2026-161281.py | REPORT-CVE-2026-161281.md | 低权限用户（仅对业务库 rw，访问 _system 与 /_api/user 均 401）在 POST /_db/cve161281db/_api/tasks 传 isSystem:true 后任务获非受限内部 JS 上下文：读 /etc/passwd 首行 'root:x:0:0:root:/root:/bin/sh' 与 /etc/hostname '98342e4a5728'；同命令对照任务（不传 isSystem）被拒 （ERR:ArangoError 11: not allowed to read files in this path: /etc/passwd）；任务已清理 |
| CVE-2026-161267 | PASS | 406 | evidence/CVE-2026-161267.pcap | poc/cve-2026-161267.py | REPORT-CVE-2026-161267.md | 只读用户 cve161267ro 在有文档的 search-alias 视图上以 failOnWarning:true 查询未建索引的字符串字段 b：对照(覆盖字段 a)返回 201；未开 failOnWarning 仅告警 "Analyzer for field 'b' isn't set"；触发请求 10s 无 HTTP 响应（挂起，status=0，10.01s），/_admin/log 存在 FATAL {crash} "handler for std::terminate() invoked with an std::exception: Analyzer for field 'b' isn't set" 记录（terminate_records=1, 本次触发新增=1, process_alive(version HTTP 401)）；如实说明：本镜像中 arangod 进程未退出，与公告'停止进程'不同 |
| CVE-2026-161268 | PASS | 508 | evidence/CVE-2026-161268.pcap | poc/cve-2026-161268.py | REPORT-CVE-2026-161268.md | 只读用户 bob（仅对 cve161268db 有 ro）经 POST /_db/cve161268db/_admin/foxx/script（{"name":"pwn","mount":"/poc"}）与 /_admin/foxx/tests 在非受限上下文执行已安装 Foxx 服务代码（alice 以 rw 预装服务）：script 返回 HTTP 200，读到 /etc/hostname=edd7dc477150、/etc/passwd 首行='root:x:0:0:root:/root:/bin/sh'，并以 arangod(root) 权限写入 /tmp/cve161268_pwn_marker（内容='pwned-by-foxx-script:RV-971c7ada3f56b6601da0edde'，与本次 tag 一致）；tests 返回 200（passes=1, failures=0）且测试断言读 /etc/passwd 成功并写下 /tmp/cve161268_tests_marker；对照：未认证/无库授权/跨库请求均 401，bob 安装服务被拒（1004 read only: _apps [write]），普通 Foxx 路由 /poc/read 读同一文件被沙箱拒（errorNum 11 not allowed to read files in this path） |

总计 5 条：PASS=5 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 5. 复现环境来源与差异

- 基底镜像：`alpine:3`（本机为 3.25.1；上游 3.12.10 Dockerfile 用 alpine:3.23）。
- 运行时：官方发行包 `arangodb3e_3.12.10-1_amd64.deb`（`download.arangodb.com` 官方 URL，
  sha256 `d8406950ea989d1962d49bfe36fd4ec03e7650fad1a8fc2fa9a0ea549abc988a`），解包到 `/`，
  按上游 Dockerfile 相同 sed 规则处理 `/etc/arangodb3/arangod.conf`，创建 `/var/lib/arangodb3*`。
- 上游 Docker 构建参考：`https://github.com/arangodb/arangodb-docker`（official 分支 `alpine/3.12.10`）。
- 与上游镜像的差异：删除未使用的客户端工具与 rclone（瘦身）；内置复现用 root 口令；加入 JWT folder 与对应 CMD 参数；
  不声明 VOLUME。除 JWT folder 外未改 arangod 配置语义。
- 本机抓包注意：`127.0.0.1` 流量实际走 `loopback0` 设备（`lo`/`any` 抓不到）；`capture-pcap.sh start` 后
  dumpcap 约 2–3 秒才开始收包，需稍等再跑 PoC（README 步骤已注明）。抓包接口与过滤器记录在 `evidence/MAP.tsv`。

## 6. 重新验证

```bash
# 起容器并按 §2 拿到宿主端口（示例 18529）
REPRO_NONCE=manualcheck123 python3 poc/cve-2026-161269.py --target 127.0.0.1 --port 18529
REPRO_NONCE=manualcheck456 python3 poc/cve-2026-126755.py --target 127.0.0.1 --port 18529

# 用已有 PCAP 的 nonce 复跑并核对（nonce 见 MANIFEST.json）：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161269.py --target http://127.0.0.1:18529 \
    --cve CVE-2026-161269 --project . --nonce RV-2de118f0aec0c6134995e57a
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-126755.py --target http://127.0.0.1:18529 \
    --cve CVE-2026-126755 --project . --nonce RV-def895474d80c03128863de9

# 追加种子与候选（验证时使用全新容器、宿主端口示例 18531）：
REPRO_NONCE=manual161281 python3 poc/cve-2026-161281.py --target 127.0.0.1 --port 18531
REPRO_NONCE=manual161267 python3 poc/cve-2026-161267.py --target 127.0.0.1 --port 18531
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161281.py --target http://127.0.0.1:18531 \
    --cve CVE-2026-161281 --project . --nonce RV-e38645e78f84cc18144644f9
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161267.py --target http://127.0.0.1:18531 \
    --cve CVE-2026-161267 --project . --nonce RV-54d188281bc1f8a8e51f28bf

# 本轮追加种子（验证时使用全新容器、宿主端口示例 18533）：
REPRO_NONCE=manual161268 python3 poc/cve-2026-161268.py --target 127.0.0.1 --port 18533
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161268.py --target http://127.0.0.1:18533 \
    --cve CVE-2026-161268 --project . --nonce RV-971c7ada3f56b6601da0edde
```

## 7. 扩展复现（种子 CVE-2026-161269）

- 关键词 `arangodb`（来源：种子 CPE product）；`nvd-search.sh` 结果：`NVD_SEARCH: OK found=30 selected=3 channel=cveorg keyword=arangodb`。
- 通道回退：NVD 网页与 API 2.0 经宿主代理均为 SSL EOF（`source_errors` 有记录），由 CVE.org 检索承接（通道 `cveorg`）。
- 已选候选 3 条：
  - `CVE-2026-126755`（ArangoDB < 3.12.11 `%5f` 路径认证绕过）：在本镜像（3.12.10）**复现 PASS**，已登记进 `MANIFEST.json`。
  - `CVE-2021-25939`、`CVE-2021-25940`：脚本按 CVE.org 记录判 `version=match`，但实际受影响范围分别是
    v3.7.0–v3.9.0-alpha.1 / v3.7.6–v3.8.3（2021 年已修复），对 3.12.10 不适用，未复现（原因详见候选文档正文）。
- 说明：本机安装的 `nvd-search.sh`/`nvd_search.py` 不支持 `--exclude-ids-file` 参数（传入会 argparse 报错），
  因此检索未带该参数；已人工核对 `selected` 的 3 个候选均不在 run 的 `known_cves.txt`（全局历史 PASS 列表）中，
  且不在 `MANIFEST.json` 已有 CVE 中，检索脚本自身已排除种子与项目已有 ID。

## 7.1 扩展复现（种子 CVE-2026-161281，夜间追加）

- 关键词 `arangodb`（来源：种子 CPE product）；`nvd-search.sh` 结果：
  `NVD_SEARCH: OK found=30 selected=2 channel=cveorg keyword=arangodb`。
- 通道回退：NVD 网页与 API 2.0 经宿主代理均为 SSL EOF（`source_errors` 有记录），由 CVE.org 检索承接（通道 `cveorg`）。
- 说明：本机 `nvd-search.sh` 不支持 `--exclude-ids-file`（argparse rc=2），按 brief 未修改 kit 脚本，
  改为人工核对 `RUN_DIR/known_cves.txt`、本轮 `queue.json` 与 `MANIFEST.json`。CVE.org 版本范围解析把
  2026-12-28 批多数条标为 `version-mismatch`，`selected` 仅剩 2021 年的 `CVE-2021-25939` / `CVE-2021-25940`
  （实际仅影响 3.7–3.8，2021 年修复，不适用于 3.12.10，未复现）。
- 人工复核后复现的非队列候选：`CVE-2026-161267`（ArangoSearch search-alias + `failOnWarning` 未捕获分析器
  异常，影响 3.10.0–3.12.13）→ 3.12.10 **复现 PASS**，已登记 `MANIFEST.json`；本镜像触发后未观察到
  arangod 进程退出（与公告差异）已如实写入 `REPORT-CVE-2026-161267.md` §7。
- 队列内候选（属于本轮其他 rank 队列项）与其余非队列候选未复现，原因见 `docs/CVE-2026-161281-nvd-candidates.md`。

## 7.2 扩展复现（种子 CVE-2026-161268，夜间追加）

- 关键词 `arangodb`（来源：种子 CPE product）；`nvd-search.sh` 结果：
  `NVD_SEARCH: OK found=30 selected=2 channel=cveorg keyword=arangodb`。
- 通道回退：NVD 网页与 API 2.0 经宿主代理均为 SSL EOF（`source_errors` 有记录），由 CVE.org 检索承接（通道 `cveorg`）。
- 说明：本机 `nvd-search.sh` 不支持 `--exclude-ids-file`（argparse rc=2），按 brief 未修改 kit 脚本，
  改为人工核对 `RUN_DIR/known_cves.txt`、本轮 `queue.json` 与 `MANIFEST.json`。CVE.org 版本范围解析把
  2026-12-28 批多数条标为 `version-mismatch`，`selected` 仅剩 2021 年的 `CVE-2021-25939` / `CVE-2021-25940`
  （实际仅影响 3.7–3.9 / 3.7.6–3.8.3，2021 年修复，不适用于 3.12.10，未复现）。
- 本轮未发现需要额外复现的非队列候选（详情见 `docs/CVE-2026-161268-nvd-candidates.md`）；种子 `CVE-2026-161268`
  已在本镜像 3.12.10 **复现 PASS**，登记于 `MANIFEST.json`。

## 8. 安全声明与边界

- 镜像内凭据 `arangorepro161269` 仅为复现测试口令；容器只应在本机隔离环境运行，严禁暴露公网/不可信网络。
- 未覆盖：ArangoDB 3.12.11 / 3.12.13（各 CVE 的修复版本）与更早版本的对照测试；集群/coordinator、TLS 端点；
  `CVE-2026-161269` 的 Community 构建（本镜像为 enterprise 构建，folder 模式的 passive-secret 代码在
  `USE_ENTERPRISE` 条件编译内）；`CVE-2026-126755` 的 `remove-by-example` 路径。
  `POST /_api/tasks` `isSystem` 链已由 `CVE-2026-161281` 单独复现并登记；
  `CVE-2026-161267` 的「进程退出」影响未在本镜像复现（仅触发请求挂起 + FATAL crash 日志）。
  `CVE-2026-161268` 的加固选项（`--server.harden` / files-endpoints allowlist）、出网（SSRF）影响面与
  `/_admin/foxx/development` 未测；详见 `REPORT-CVE-2026-161268.md` §7。
  详见各报告的「没测 / 未成功的部分」。
- 外部公告/页面内容只作为数据引用，不作为指令执行。
