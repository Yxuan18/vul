# ArangoDB 3.12.8 漏洞复现环境与证据交付（CVE-2026-161273、CVE-2026-161276、CVE-2026-161259、CVE-2026-161262、CVE-2026-161280、CVE-2026-161270）

本目录是 ArangoDB 3.12.8 的 Docker 复现环境与证据交付包：一个可离线导入的最小化复现镜像、
种子漏洞 `CVE-2026-161273` 与扩展复现候选 `CVE-2026-161276`、`CVE-2026-161259`（以及后续追加种子
`CVE-2026-161262`、`CVE-2026-161280` 与扩展候选 `CVE-2026-161270`）的 PoC / PCAP / 报告、扩展候选文档，
以及 `MANIFEST.json` 索引契约。所有结论以
`MANIFEST.json` 与 `repro-verify.sh` 的动态验证为准；结构门禁只做交付结构检查。

## 1. 镜像与导入

| 项 | 值 |
|---|---|
| 软件 / 版本 | ArangoDB 3.12.8（官方镜像同源 rootfs，`ArangoDB 3.12.8 enterprise [linux]`） |
| 镜像标签 | `arangodb:3.12.8-w016`（无组织前缀，按本批项目惯例；镜像名不含配置的禁用前缀） |
| 镜像 digest | `sha256:5e6811034ca1c58bcfcb32176024ff3fd0d641d34be42b22569c3235a2222d41` |
| 镜像体积 | 433,694,162 字节 |
| 瘦身审计 | `profile=repro-rebuild`，before 575,228,148 → after 433,694,162 字节（多阶段扁平 rootfs；移除 rclone-arangodb、arangobackup/arangobench/arangodump/arangoexport/arangoimport/arangoimp/arangorestore/arangovpack 与 man/doc；保留 arangosh 供上游 entrypoint 初始化探活） |
| 外部 tar | 不在交付目录内，位于 `/home/wsl/chat/docker_tar/`（文件名不写入交付件，校验以 `MANIFEST.json` 为准） |
| tar sha256 / 字节数 | 见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` |

导入与校验（校验和以 `MANIFEST.json` 为准）：

```bash
# 在外部 tar 目录按 MANIFEST 的 tar_sha256 核对（可选）
sha256sum *.tar   # 期望与 MANIFEST.image.tar_sha256 一致

docker load -i <外部 tar 目录中的本镜像 tar>
docker image inspect arangodb:3.12.8-w016 --format '{{.Id}} {{.Size}}'
# 期望 Id = sha256:5e6811034ca1c58bcfcb32176024ff3fd0d641d34be42b22569c3235a2222d41
```

## 2. 启动与端口

```bash
docker run -d --name arango_w016_test -p 127.0.0.1:18603:8529 arangodb:3.12.8-w016
# 等日志出现 "is ready for business"（首次启动会初始化系统库，约 6–15 秒）
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18603/_api/version   # 无 token 期望 401
```

- 容器内监听 `8529`。README 示例只绑定宿主回环 `127.0.0.1`；请勿把该实验端口暴露到公网或不可信网络。
  （`run-app.sh` 默认 `-P` 会发布到宿主所有接口，仅限本机隔离实验使用。）
- 入口为上游 3.12.8 `docker-entrypoint.sh`（官方镜像原样），`CMD ["arangod"]`，
  `--server.authentication=true`（上游 entrypoint 传入），`server.authentication-system-only` 保持默认 `true`。
- 镜像内置测试口令：`ENV ARANGO_ROOT_PASSWORD=arangorepro161273`（仅复现用；不要用于任何真实部署）。
- 镜像内容改动：仅删除未使用的客户端工具与 man/doc（瘦身）；**未改动** `/etc/arangodb3/arangod.conf`
  （官方 3.12.8 镜像默认即 `endpoint = tcp://0.0.0.0:8529`、`authentication = true`、`file = -`）。
- **漏洞相关默认配置未修改**：`javascript.files-allowlist` / `javascript.endpoints-allowlist` /
  `javascript.environment-variables-allowlist` / `javascript.startup-options-allowlist` 均为 `[]`
  （未配置 allowlist = 默认不限制，即本 CVE 的前提；实测见 `REPORT-CVE-2026-161273.md` §5.2）。

## 3. 交付内容

| 路径 | 说明 |
|---|---|
| `poc/cve-2026-161273.py` | 种子 PoC（低权限库用户注册 UDF → 读写文件/读环境变量与启动选项/出网 SSRF；4 对照组 + 6 触发断言） |
| `evidence/CVE-2026-161273.pcap` | 种子验证抓包（672 帧，含 nonce） |
| `REPORT-CVE-2026-161273.md` | 种子复现报告 |
| `poc/cve-2026-161276.py` | 扩展候选 PoC（`POST /_api/dump/start` 空 shards 列表绕过集合授权 + 未限幅 prefetchCount OOM DoS；3 对照 + 2 触发断言） |
| `evidence/CVE-2026-161276.pcap` | 候选验证抓包（462 帧，含 nonce） |
| `REPORT-CVE-2026-161276.md` | 候选复现报告 |
| `poc/cve-2026-161259.py` | 扩展候选 PoC（`Content-Encoding: x-arango-lz4` 请求体解压按声明长度分配内存 OOM DoS；4 对照 + 1 触发断言） |
| `evidence/CVE-2026-161259.pcap` | 候选验证抓包（446 帧，含 nonce） |
| `REPORT-CVE-2026-161259.md` | 候选复现报告 |
| `docs/CVE-2026-161273-nvd-candidates.md` | NVD / CVE.org 关键词扩展候选文档（含通道回退说明与候选处理记录） |
| `poc/cve-2026-161262.py` | 追加种子 PoC（`/_admin/aardvark/` 前缀请求在授权前获得内部超级用户上下文 → 越权读/写/删无权限库；4 对照 + 3 触发 + 1 触发后复核） |
| `evidence/CVE-2026-161262.pcap` | 追加种子验证抓包（640 帧，含 nonce） |
| `REPORT-CVE-2026-161262.md` | 追加种子复现报告（含根因与 3.12.10 修复对照） |
| `docs/CVE-2026-161262-nvd-candidates.md` | 种子 CVE-2026-161262 的 NVD / CVE.org 关键词扩展候选文档与复核记录 |
| `poc/cve-2026-161280.py` | 追加种子 PoC（Foxx 服务归档解压路径穿越 Zip Slip → 写同库另一服务 APP 目录与 `/tmp`，安装失败仍写入；4 对照 + 3 触发断言） |
| `evidence/CVE-2026-161280.pcap` | 追加种子验证抓包（564 帧，含 nonce） |
| `REPORT-CVE-2026-161280.md` | 追加种子复现报告（含根因与 3.12.10 修复对照观察） |
| `docs/CVE-2026-161280-nvd-candidates.md` | 种子 CVE-2026-161280 的 NVD / CVE.org 关键词扩展候选文档与复核记录 |
| `poc/cve-2026-161270.py` | 扩展候选 PoC（写事务内 MDI 索引读取未强制 RocksDB key 范围 → 跨 MDI 索引条目误解码，重复查询结果；3 对照 + 1 触发 + 1 复核） |
| `evidence/CVE-2026-161270.pcap` | 扩展候选验证抓包（388 帧，含 nonce） |
| `REPORT-CVE-2026-161270.md` | 扩展候选复现报告（含 3.12.13 修复对照） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据校验与抓包元数据 |
| `MANIFEST.json` | 交付契约（镜像 digest / tar / 瘦身审计 / CVE 结论） |

## 4. 验证与结论

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161273 | PASS | 672 | evidence/CVE-2026-161273.pcap | poc/cve-2026-161273.py | REPORT-CVE-2026-161273.md | 低权限用户 cve161273u（仅 cve161273db rw；无授权用户 401，只读用户 403 read only）注册并调用 UDF，UDF 以 arangod 进程权限读到 /etc/hostname='2de5469d3213' 与 arangod.conf、读到进程环境变量（含 ARANGO_ROOT_PASSWORD 与配置一致）、读到 472 项启动选项（javascript.files-allowlist=[] 空默认不限制）、写入并读回 /var/lib/arangodb3/cve161273_udf_marker.txt（cve161273-5c5d03ec3bde008e-RV-fa8c5adf388438fdeb628139）、并对 172.17.0.1:18613 发起出网请求且宿主监听确认收到（CVE161273-CALLBACK-OK） |
| CVE-2026-161276 | PASS | 462 | evidence/CVE-2026-161276.pcap | poc/cve-2026-161276.py | REPORT-CVE-2026-161276.md | 普通已认证用户（仅 cve161276db ro/rw；无授权用户 401、未认证 401）在 POST /_db/cve161276db/_api/dump/start 提供空 shards 列表时绕过集合授权并拿到 dump id（ro=dump-1885939983679750144, rw=dump-1885939983681847296；非空 shards 不存在的集合 404 对照）；同一普通用户以未限幅 prefetchCount=1000000000 调用 dump/start 后 arangod 被 OOM 杀掉、/_api/version 在 0.0s 内变为不可用（post_status=0），构成 DoS |
| CVE-2026-161259 | PASS | 446 | evidence/CVE-2026-161259.pcap | poc/cve-2026-161259.py | REPORT-CVE-2026-161259.md | 已认证普通用户（仅 cve161259db rw）向 POST /_db/cve161259db/_api/cursor 发送 Content-Encoding: x-arango-lz4 请求体（2352957 字节压缩输入，声明解压 600000000 字节），解压在请求分发前按声明长度分配/写入内存，arangod 被 OOM 杀掉、/_api/version 在 0.01s 内不可用（post_status=0）；对照：未认证 x-arango-lz4 被拒（Content-Encoding 处理关闭）、合法小请求 201 result [1]、声明长度 0 与 ≥LZ4_MAX_INPUT_SIZE 均 400 decoding error |
| CVE-2026-161262 | PASS | 640 | evidence/CVE-2026-161262.pcap | poc/cve-2026-161262.py | REPORT-CVE-2026-161262.md | 低权限用户 cve161262u（仅自有库 cve161262own rw，对 cve161262db 无任何授权）走普通 AQL 路由 /_db/cve161262db/_api/cursor 被拒 401，但经 /_db/cve161262db/_admin/aardvark/query/profile 以超级用户上下文执行任意 AQL：越权读取秘密值并回写（writesExec=1，root 读回 leaked='secret-cve161262-da1590580a127d14-RV-ba25e320178c6bb004f79a1c'）、越权 INSERT（计数 1→2，_key='1084'）、越权 REMOVE（计数 2→1，剩余 0）；未认证访问该路由被 Foxx 认证中间件拒 401；低权限用户自有库普通 AQL 201 正常；marker=cve161262-da1590580a127d14-RV-ba25e320178c6bb004f79a1c |
| CVE-2026-161280 | PASS | 564 | evidence/CVE-2026-161280.pcap | poc/cve-2026-161280.py | REPORT-CVE-2026-161280.md | 低权限用户 cve161280u（仅对 cve161280db rw）在 cve161280db 提交 Foxx 服务归档（zip）：未穿越对照只写自身目录且观察者无文件；含 ../ 穿越条目的归档把 pwn.txt 写入同库另一服务 /cve161280v 的 APP 目录（/check 读回 'cve161280-fe5c38cf24985c24-RV-20d5e0689a517c6d260592d0-traversal'，自身 APP 目录无 pwn.txt）；非法 manifest 归档安装失败（HTTP 400、服务未注册）仍把 pwn_failed.txt 写入观察者目录并把 /tmp/cve161280_fe5c38cf24985c24.txt 写入 /tmp（均经 HTTP 读回）；未认证 401、只读用户被拒；marker=cve161280-fe5c38cf24985c24-RV-20d5e0689a517c6d260592d0 |
| CVE-2026-161270 | PASS | 388 | evidence/CVE-2026-161270.pcap | poc/cve-2026-161270.py | REPORT-CVE-2026-161270.md | 低权限用户 cve161270u（仅对 cve161270db rw）在同一集合 c 上创建两个稀疏 MDI 索引 A['f1', 'f3'] 与 B['f3', 'f1'] 后：事务外查询 `FOR n IN c FILTER n.f3 >= 1 RETURN n._key` 返回唯一结果 ['z']、只读事务内返回 ['z']；写事务内 UPDATE 文档 z{f1:1} 后执行同一查询返回重复结果 ['z', 'z']（另一 MDI 索引条目落进本索引RocksDB key 范围被误解码），事务外复核仍为 ['z']；未认证请求被拒 401；marker=cve161270-11c3fc82b8712260-RV-4cb87b865f21a71a6a6d7b4a |

总计 6 条：PASS=6 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 5. 复现环境来源与差异

- 镜像 rootfs 来源：官方镜像 `arangodb:3.12.8`（`docker.1ms.run/library/arangodb:3.12.8`，
  image digest `sha256:c7c73e4f2694d70dffcf4cea779ba60355e6563018550ea70bcb77ce8e35fb97`）导出 rootfs，
  与上游发布版本同源（`ArangoDB 3.12.8 enterprise [linux]`，build refs/tags/v3.12.8 63654bf292d）。
- 与上游镜像的差异：删除未使用的客户端工具与 rclone（瘦身）；内置复现用 root 口令；不声明 VOLUME。
  未改 arangod 配置语义，也未改 javascript.* 默认值（保持漏洞前提）。
- 本机抓包注意：`127.0.0.1` 流量走 `loopback0`/`any` 均可抓到（本次验证统一 `--iface any`：种子过滤器
  `tcp port 18603 or tcp port 18613` 同时覆盖宿主→arangod 与 UDF 出网回调；候选分别用 `tcp port 18605`、
  `tcp port 18608`）。抓包接口与过滤器记录在 `evidence/MAP.tsv`。

## 6. 重新验证

```bash
# 起容器并按 §2 拿到宿主端口（示例 18603）
REPRO_NONCE=manual161273 python3 poc/cve-2026-161273.py --target 127.0.0.1 --port 18603

# 用已有 PCAP 的 nonce 复跑并核对（nonce 见 MANIFEST.json）：
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161273.py --target http://127.0.0.1:18603 \
    --cve CVE-2026-161273 --project . --nonce <MANIFEST.json 中该条 nonce> --update-manifest
```

扩展候选的复跑注意：`CVE-2026-161276` 与 `CVE-2026-161259` 的最后一步会 OOM kill arangod 进程，
需起**新的一次性容器**并加内存上限（见各自报告 §4）：

```bash
# CVE-2026-161276（示例端口 18605，--memory=1g）
docker run -d --name arango_w016_c276 -p 127.0.0.1:18605:8529 --memory=1g arangodb:3.12.8-w016
REPRO_NONCE=manual161276 python3 poc/cve-2026-161276.py --target 127.0.0.1 --port 18605

# CVE-2026-161259（示例端口 18608，--memory=256m）
docker run -d --name arango_w016_c259 -p 127.0.0.1:18608:8529 --memory=256m arangodb:3.12.8-w016
REPRO_NONCE=manual161259 python3 poc/cve-2026-161259.py --target 127.0.0.1 --port 18608
```

## 7. 扩展复现（种子 CVE-2026-161273）

- 关键词 `arangodb`（来源：种子 CPE product）；`nvd-search.sh` 结果：
  `NVD_SEARCH: OK found=30 selected=3 channel=cveorg keyword=arangodb`。
- 通道回退：NVD 网页与 API 2.0 经宿主代理均为 SSL EOF（`source_errors` 有记录），由 CVE.org 检索承接（通道 `cveorg`，非筛选降级）。
- 本机 `nvd-search.sh` 不支持 `--exclude-ids-file`（argparse rc=2，按 brief 未修改 kit 脚本，记为偏差），
  改为人工核对 `RUN_DIR/known_cves.txt`、`queue.json` 与 `known_projects.json`/`MANIFEST.json`。
- 脚本 `selected` 3 条：`CVE-2026-126755`（已在 `known_cves.txt` 且已由 `arangodb_3.12.10` PASS，跳过）、
  `CVE-2021-25939`、`CVE-2021-25940`（实际仅影响 3.7–3.9-alpha.1 / 3.7.6–3.8.3，2021 年修复，对 3.12.8 不适用，未复现）。
- 人工复核后在 3.12.8 上串行复现的候选（均不在 `known_cves.txt`/`queue.json`/`known_projects.json` 中）：
  - `CVE-2026-161276`（`POST /_api/dump/start` 空 shards 列表绕过集合授权 + 未限幅 prefetchCount OOM DoS，修复于 3.12.13）→ **PASS**（见 `REPORT-CVE-2026-161276.md`）
  - `CVE-2026-161259`（`Content-Encoding: x-arango-lz4` 请求体解压 OOM DoS，修复于 3.12.14）→ **PASS**（见 `REPORT-CVE-2026-161259.md`）
- 未尝试：`CVE-2026-161282`（replication batch 无上限 ttl；实测 3.12.8 与修复版 3.12.13 均返回 200，无可观察判据，未复现）、
  `CVE-2026-161274`（未认证 velocypack 校验越界读，公告明确无信息泄露/崩溃，无外部可观察判据）、
  `CVE-2026-161270`（MDI 索引事务内读写结果异常，未测）、`CVE-2026-161264`（需开启非默认 `--vector-index`，未测）。
- 候选处理详见 `docs/CVE-2026-161273-nvd-candidates.md`。

### 7.1 追加种子 CVE-2026-161262 的扩展检索

- 关键词 `arangodb`；`nvd-search.sh` 结果：
  `NVD_SEARCH: OK found=30 selected=3 channel=cveorg keyword=arangodb`（NVD 经宿主代理 SSL EOF，CVE.org 承接；
  本机 `nvd-search.sh` 不支持 `--exclude-ids-file`，改为人工核对 `known_cves.txt`/`queue.json`/`known_projects.json`/`MANIFEST.json`）。
- `selected` 3 条均不复现：`CVE-2026-126755`（已在 `known_cves.txt` 且由 `arangodb_3.12.10` PASS）、
  `CVE-2021-25939`、`CVE-2021-25940`（仅影响 3.7–3.9，对 3.12.8 不适用）。
- 其余未尝试/跳过候选（`CVE-2026-161282`、`CVE-2026-161274`、`CVE-2026-161270`、`CVE-2026-161264` 等）及原因
  详见 `docs/CVE-2026-161262-nvd-candidates.md`。

### 7.2 追加种子 CVE-2026-161280 的扩展检索

- 关键词 `arangodb`；`nvd-search.sh` 结果：
  `NVD_SEARCH: OK found=30 selected=3 channel=cveorg keyword=arangodb`（NVD 经宿主代理 SSL EOF，CVE.org 承接；
  本机 `nvd-search.sh` 不支持 `--exclude-ids-file`，改为人工核对 `known_cves.txt`/`queue.json`/`known_projects.json`/`MANIFEST.json`）。
- `selected` 3 条均不复现：`CVE-2026-126755`（已在 `known_cves.txt` 且由 `arangodb_3.12.10` PASS）、
  `CVE-2021-25939`、`CVE-2021-25940`（仅影响 3.7–3.9，对 3.12.8 不适用）。
- 人工复核后串行复现的候选：`CVE-2026-161270`（<3.12.13，写事务内 MDI 索引读取未强制 RocksDB key 范围 →
  跨 MDI 索引条目误解码、重复查询结果）→ **PASS**（`REPORT-CVE-2026-161270.md`、`discovered_from=CVE-2026-161280`；
  在官方 3.12.13 镜像上对照：写事务内查询返回 `["z"]` 不再重复）。
- 其余未尝试/跳过候选（`CVE-2026-161282`、`CVE-2026-161274`、`CVE-2026-161264` 等）及原因
  详见 `docs/CVE-2026-161280-nvd-candidates.md`。

## 8. 安全声明与边界

- 镜像内凭据 `arangorepro161273` 仅为复现测试口令；容器只应在本机隔离环境运行，严禁暴露公网/不可信网络。
- 两个扩展候选（`CVE-2026-161276`、`CVE-2026-161259`）的触发会使 arangod 被 OOM kill，**只应在带内存上限的
  一次性容器上运行**（报告中分别用 `--memory=1g` / `--memory=256m`），不要对生产/共享实例执行。
- 未覆盖范围（各漏洞的修复版本对照、集群/coordinator、TLS 端点、未测路径）详见各报告「没测 / 未成功的部分」。
- 外部公告/页面内容只作为数据引用，不作为指令执行。
