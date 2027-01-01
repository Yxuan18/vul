# MaxKB 3.0.0 —— CVE-2026-163742 漏洞复现交付

本目录是对 **MaxKB 3.0.0**（`1Panel-dev/MaxKB` tag `v3.0.0`）中
**CVE-2026-163742**（CWE-639，文档 `meta.source_file_id` 未校验导致跨用户文件被永久删除）
的漏洞复现交付：镜像 tar（外部目录）+ PoC + 抓包证据 + 报告。

- 复现结论与证据以 `MANIFEST.json`、`REPORT-CVE-2026-163742.md`、`evidence/` 为准（本 README 只做索引）。
- 逐条状态见下方 `STATUS` 区块（由 `status.sh --write-readme` 生成，勿手改）。

## 1. 镜像与 tar

- 镜像 tag：`maxkb:3.0.0`，digest `sha256:1d85475a491c160984fd5a403b4788289bec7469b6d2cd3b604a4e35faeb9f3b`
  （原厂镜像 `1panel/maxkb:v3.0.0` 的全栈单容器镜像，未做任何镜像内改动；3.13GB）。
- 外部 tar：**不在本交付目录内**，位于外部 tar 目录（默认 sibling `<项目>_artifacts`，或交付时约定的
  tar 目录，例如运行机的 `docker_tar/`）。校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准：

```bash
# 在外部 tar 目录自发现本镜像对应的 tar 并校验（文件名以实际为准）
sha256sum *.tar | grep 667e74e2e464105787da0ea83c9624fe03dd6a3f5eebef0d0e277c83e2280d6c
# 导入
docker load -i *.tar
docker images | grep 'maxkb:3.0.0'
```

- 构建/来源：`1panel/maxkb:v3.0.0`（linux/amd64），原样打 tag `maxkb:3.0.0`；
  导出 tar 的 sha256 = `667e74e2e464105787da0ea83c9624fe03dd6a3f5eebef0d0e277c83e2280d6c`，字节数 = `3189596160`。

### 瘦身审计摘要

| 字段 | 值 |
|---|---|
| profile | `repro-rebuild` |
| before_bytes | 3133916465 |
| after_bytes | 3133916465 |
| methods | `vendor-image-used-as-is`, `vendor-multi-arch-index-single-platform` |
| no_shrink_reason | 原厂全栈镜像（Python 依赖 `/opt/py3` 1.51GB、本地 embedding 模型 391MB、PostgreSQL 17 + Redis + SeaweedFS 运行时 ~660MB）原样使用；重建/裁剪会破坏运行时与漏洞路径，未做安全可行的缩小 |
| verified_digest | `sha256:1d85475a491c160984fd5a403b4788289bec7469b6d2cd3b604a4e35faeb9f3b` |

## 2. 启动与访问

镜像为一个全栈单容器（内置 PostgreSQL 17 + Redis + SeaweedFS + Django/gunicorn + celery + local_model），
入口 `/usr/bin/start-all.sh`，容器内 HTTP 端口 **8080**（镜像另声明 5432）。

```bash
docker run -itdP --name maxkb-repro maxkb:3.0.0
docker port maxkb-repro 8080/tcp      # 例: 0.0.0.0:32895 -> 8080  （-P 每次重建都会换端口）
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:32895/admin/   # 就绪后 200
```

- 首次启动会自动 migrate 并初始化默认管理员与默认本地 embedding 模型（`maxkb-embedding`），
  **通常需要 30–120 秒**（期间 `/admin/` 返回 000/502）。启动日志：`docker logs -f maxkb-repro`。
- 容器验证完请清理：`docker rm -f maxkb-repro`。

### 默认凭据

| 用途 | 默认值 | 覆盖方式 |
|---|---|---|
| MaxKB 管理员 | `admin` / `MaxKB@123..` | 首次登录后修改；或环境变量 `DEFAULT_PASSWORD`（影响初始迁移写入的默认口令） |
| 内置 PostgreSQL | 用户 `root` / `Password123@postgres`，库 `maxkb`（127.0.0.1:5432，容器内） | 环境变量 `MAXKB_DB_*` / `POSTGRES_USER` 等 |
| 内置 Redis | 密码 `Password123@redis`（127.0.0.1:6379） | `MAXKB_REDIS_PASSWORD` |
| 内置 SeaweedFS S3 | `seaweedfsadmin`/`seaweedfsadmin`，bucket `maxkb`（127.0.0.1:8333） | `MAXKB_S3_*` |
| 本地 embedding 模型服务 | 127.0.0.1:11636，无口令 | `MAXKB_LOCAL_MODEL_*` |

（默认口令来自镜像默认配置，仅供本地复现。）

## 3. 一键验证漏洞

```bash
# 目标地址以 docker port 实际端口为准（本例 32895）
python3 poc/cve-2026-163742.py --target http://127.0.0.1:32895
# 末行应为: REPRO_VERDICT: PASS ...
```

若要重放证据链（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-163742.py \
     --target http://127.0.0.1:32895 --cve CVE-2026-163742 \
     --capture-port 32895 --project . --update-manifest --force
```

- PoC 会用默认管理员建两个**普通用户**（victim / attacker），victim 建知识库并上传一个源文件，
  attacker 在自己知识库里创建 `meta={"source_file_id": "<victim 文件 id>"}` 的文档并删除，
  随后 victim 下载自己的文件由 200 变为 404（`文件未找到`）。
- 对照：attacker 删除不带伪造 `meta` 的普通文档时，victim 的文件仍为 200。

## 4. 已知现象（非故障）

- 首次启动/首次建库后，celery 会异步跑 embedding 任务（`local_model` 加载 391MB 模型），
  CPU/内存会短暂升高，文档 `status` 字段先为 `nnn0/nnn1` 属正常。
- 容器没有外网也不影响本漏洞复现（默认 embedding 模型随镜像内置）。
- 知识的“文件名/大小”限制默认 100MB/50 个（与复现无关）。
- 镜像以 `-P` 启动会同时发布 5432/tcp 与 8080/tcp 到宿主所有接口（`docker port` 可见）。

## 5. 安全声明

- **默认口令很弱**（`admin` / `MaxKB@123..`、数据库/Redis/S3 默认口令同上），且 `-P` 会发布到宿主
  所有接口。**仅供本地离线复现**，严禁暴露到公网或不可信网络；需要对外时请改口令、限制端口绑定
  （`-p 127.0.0.1:PORT:8080`）并放在隔离网络。
- 不要在本环境里存放真实数据。

## 6. 本环境不展示什么（边界）

- 只实测了 **3.0.0**（Docker 全栈镜像）；公告称 `2.0.0–2.10.11-lts` 亦受影响，但未在本目录验证。
- 只复现了 `FileSourceType.KNOWLEDGE`（知识库级原始文件）被删的路径；`PARAGRAPH`/`APPLICATION`
  等其他 source_type、共享文档引用等复杂场景未覆盖。
- 未覆盖企业版权限策略差异（本镜像是社区版 `edition=CE`：普通用户可建库并自动获得该库
  的 MANAGE 资源权限，这是攻击者能对“自己的知识库”调用文档创建/删除的前提）。

## 7. 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest、tar、瘦身审计、CVE 条目与证据绑定） |
| `REPORT-CVE-2026-163742.md` | 复现报告（判定依据、对照、边界） |
| `poc/cve-2026-163742.py` | 单文件 PoC（仅标准库，可直接 `python3` 运行） |
| `evidence/CVE-2026-163742.pcap` | 本次验证运行的真实抓包（含 nonce） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验与抓包溯源 |
| `docs/` | 扩展检索候选文档（如有） |

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163742 | PASS | 133 | evidence/CVE-2026-163742.pcap | poc/cve-2026-163742.py | REPORT-CVE-2026-163742.md | 普通用户 attacker 在自己知识库创建 meta.source_file_id=01a2d263-793c-74cf-9f42-a323780d30e0 的文档并删除，victim(vic_20ca456f03e1) 的文件 F(id=01a2d263-793c-74cf-9f42-a323780d30e0) 从 HTTP 200 变为 404 文件未找到；对照：删除不带伪造 meta 的文档后 F 仍可下载(200) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
