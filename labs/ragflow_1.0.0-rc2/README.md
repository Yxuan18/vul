# RAGFlow 1.0.0-rc2 漏洞复现环境（CVE-2026-162161、CVE-2026-121585）

本目录是 **RAGFlow 1.0.0-rc2**（上游 tag `v1.0.0-rc2`，Go 重写版）的可复现 Docker 环境与漏洞复现交付。
每条漏洞的结论见对应的 `REPORT-CVE-<id>.md`；本 README 只做使用说明与索引。

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 tag/digest、外部 tar 的 `tar_sha256`/`tar_bytes`、瘦身审计、CVE 条目）
- `poc/cve-2026-162161.py` —— CVE-2026-162161 单文件 PoC（仅 Python 标准库，`python3` 直接运行）
- `poc/cve-2026-121585.py` —— CVE-2026-121585 单文件 PoC（进程内起受控 OpenAI-兼容 mock 模型端点，见报告）
- `evidence/CVE-2026-162161.pcap`、`evidence/CVE-2026-121585.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 抓包证据
- `REPORT-CVE-2026-162161.md`、`REPORT-CVE-2026-121585.md` —— 复现报告
- `docs/CVE-2026-162161-nvd-candidates.md` —— NVD / CVE.org 扩展候选文档

构建上下文（Dockerfile、entrypoint、service_conf 等）不属于交付目录，已随 `clean-delivery.sh`
归档到 sibling `ragflow_1.0.0-rc2_build/`；拿到 tar 即可起环境，不需要重新构建。

## 获取镜像（外部 tar）

镜像 tar **不随本目录交付**，放在外部 tar 目录（本流水线为 `/home/wsl/chat/docker_tar/ragflow_1.0.0-rc2.tar`；
默认回退为 sibling `ragflow_1.0.0-rc2_artifacts/`）。校验和以 `MANIFEST.json` 的
`image.tar_sha256` / `image.tar_bytes` 为准（不要依赖 `.tar.sha256` 伴生文件）。

```bash
# 在外部 tar 目录里按 MANIFEST 的 sha256/字节数核对并导入
sha256sum ragflow_1.0.0-rc2.tar     # 与 MANIFEST.json 的 image.tar_sha256 对比
docker load -i ragflow_1.0.0-rc2.tar
docker images | grep -i ragflow     # 得到镜像名（tag 为 1.0.0-rc2；repo 名带配置前缀）
```

- 镜像 tag（MANIFEST 记录）：`ragflow:1.0.0-rc2`（`docker load` 后实际 repo 名带镜像前缀，请用 `docker images` 查）
- 镜像 digest（ID）：`sha256:a346356d66a4eab6ceaea6ff4e2c3e63dc11ccaedd878a604ce67e12ad46d56d`
- 外部 tar：`1739849728` 字节，sha256 `88c64d8269946baf2c62c5f7d28849a1e7f0631c2e97b9c2dbb8b04ce810c9fa`

## 镜像瘦身审计摘要

- profile：`repro-rebuild`（多阶段重建，允许破坏性优化）
- `before_bytes`：1900804534（1.90 GB，初版单容器栈）
- `after_bytes`：1729234986（1.73 GB）
- methods：`multi-stage-sidecar-binary-copy, apt-no-install-recommends, same-layer-cleanup-apt-cache,
  drop-unused-mysql-client-tools`
- `verified_digest` = 最终镜像 digest（瘦身后重新验证）

## 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep -i 'ragflow:1.0.0-rc2' | head -1)
docker run -d --name ragflow-repro -p 127.0.0.1:18080:80 -p 127.0.0.1:19380:9380 "$IMG"
# 等就绪（约 25–50 秒；首次 MySQL 初始化 + 迁移）
docker logs -f ragflow-repro | grep -m1 'ready: api=:9380'
docker port ragflow-repro          # 查看端口映射（用 -P 时宿主端口每次随机，必须现查）
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/api/v1/system/healthz   # 期望 200
```

- 单容器全栈：nginx（:80，web 前端 + `/api/v1` 反代 API :9380、`/api/v1/admin` 反代 admin :9381）
  + RAGFlow API server（:9380）+ admin server（:9381）+ MySQL 8（:3306）+ Kvrocks（:6379）
  + NATS JetStream（:4222）+ Infinity 文档引擎（:23817/23820）+ Silo 对象存储（:9000），
  组件间均走容器内 127.0.0.1。**无需外部数据库/中间件**。
- 入口 `/ragflow/start-repro.sh` 按顺序起上述组件 → `ragflow_server --migrate` →
  `--admin --init-superuser` → `seed-smtp.sh`（用 admin API 预置演示 mail.* 系统设置）→
  `--api` → nginx → 写 `/var/log/repro/ready`。状态日志在容器内 `/var/log/repro/`。
- 数据都在容器内（MySQL datadir `/var/lib/mysql`、Kvrocks `/var/lib/kvrocks`、Infinity
  `/var/infinity`、Silo `/var/lib/minio`），删容器重建即回到干净初始态。不需要挂载。
- 宿主端口 18080/19380 被占用时自行换端口（`-p 127.0.0.1:<port>:80`）。

## 默认凭据

- admin 面板 superuser：`admin@ragflow.io` / `admin`（`POST /api/v1/admin/login`，body 里口令填
  base64(`admin`) 即 `YWRtaW4=`；也可用于前端登录）。由 `--init-superuser` 首次启动创建。
- 演示 SMTP 口令（system_settings 预置值）：`mail.password=SmtpDemoSecret!2026`
  （`mail.server=smtp.demo.invalid`、`mail.port=465`、`mail.use_ssl=true`、
  `mail.username=ragflow-notify@demo.invalid`、`mail.default_sender=ragflow-notify@demo.invalid`；
  由入口脚本用 admin API 合法写入，纯演示值，不是真实秘密）
- MySQL：`root` / `infini_rag_flow`，库 `rag_flow`（127.0.0.1:3306）
- Kvrocks：口令 `infini_rag_flow`；Silo(S3)：`rag_flow` / `infini_rag_flow`
- 普通用户注册开放：`POST /api/v1/users`（`{"email","password","nickname"}`）→ 返回
  `Authorization` 头与 `is_superuser:false` 的用户信息（RAGFlow 默认 `EnableRegister=true`）
- 可用环境变量覆盖的情形：无（`DOC_ENGINE=infinity` 等已固化在镜像内；要改配置需改
  service_conf.yaml 重建，不通过环境变量）

## 一键验证

```bash
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/                    # 200（web UI，<title>RAGFlow</title>）
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/api/v1/system/healthz # 200
curl --noproxy '*' -sS http://127.0.0.1:18080/api/v1/system/variables                             # 401 Missing Authorization header
# CVE-2026-162161 整条漏洞链（注册普通用户 → 读 mail.password → 改 sandbox 配置 → CodeExec root 命令执行）：
REPRO_NONCE=RV-demo python3 poc/cve-2026-162161.py --target http://127.0.0.1:18080
# 期望末行：REPRO_VERDICT: PASS ...
# CVE-2026-121585 跨租户读取（PoC 自带受控 mock 模型端点，绑 docker0 网关；容器需能访问宿主 172.17.0.1 等网关地址）：
REPRO_NONCE=RV-demo python3 poc/cve-2026-121585.py --target http://127.0.0.1:18080
# 期望末行：REPRO_VERDICT: PASS ...
# 走 repro-verify（自动抓包）：
bash $KIT/scripts/repro-verify.sh poc/cve-2026-162161.py --target http://127.0.0.1:18080 \
     --cve CVE-2026-162161 --capture-port 18080 --project . --update-manifest
bash $KIT/scripts/repro-verify.sh poc/cve-2026-121585.py --target http://127.0.0.1:18080 \
     --cve CVE-2026-121585 --capture-port 18080 --project . --update-manifest
```

## 已知现象

- **启动慢**：首次启动约 25–50 秒（MySQL 初始化 + 迁移 + 各组件）。就绪前 `/api/v1/system/healthz`
  可能 502/503；等 `docker logs` 出现 `ready: api=:9380 admin=:9381 nginx=:80` 再访问。
- **容器内存约 1 GB**（MySQL + Infinity + API + admin + nginx），宿主建议 ≥ 2 GB 空闲内存。
- **对照报错不是环境坏**：未改 sandbox 设置时 debug CodeExec 会返回 `code=500`
  `sandbox: initialize provider "self_managed": ... dial tcp: lookup sandbox-executor-manager ... no such host`
  ——这是预期的对照组（镜像内没有 sandbox-executor-manager）。
- system variables 列表里有 `mysql_migration.database.version=v1.0.0-rc2`，属正常。
- **抓包尾部可能丢失**：`capture-pcap.sh stop` 若紧贴 PoC 结束，dumpcap 可能来不及写出最后约
  0.1 秒的包（表现为缺最后一条 HTTP 响应）。手动抓包请在 PoC 跑完后 `sleep 3` 再 `stop`；
  本交付的 PCAP 就是这么抓的，并用 `repro-verify.sh --pcap ... --nonce ...` 绑定校验。
- `-P` 每次重新随机分配宿主端口，且会把端口发布到宿主**所有接口**；本环境请用
  `-p 127.0.0.1:<port>:80`。
- **CVE-2026-121585 的 PoC 需要容器可达的 mock 模型端点**：默认在宿主 docker0 网关（通常
  `172.17.0.1`）的临时端口起 OpenAI-兼容 mock 端点（容器走默认 bridge 网络即可访问；可用
  `--llm-ip` 或 `REPRO_LLM_BIND` 指定其他宿主地址）。若无法绑定/容器不可达，PoC 返回
  `UNVERIFIED`。等价的真实条件是该租户配置了自己的 chat/embedding 模型。
- CVE-2026-121585 依赖 Infinity 的 SQL 路径（`psql`），镜像已内置 `postgresql-client`；若你换用
  不带 `psql` 的镜像，该路径会报 `psql not found` 并回退向量检索。

## 安全声明

- 默认口令弱（admin 面板 `admin@ragflow.io`/`admin`、MySQL/Kvrocks/Silo 口令 `infini_rag_flow`、
  演示 SMTP 口令 `SmtpDemoSecret!2026`），且注册接口开放；**严禁暴露到公网或不可信网络**，
  仅用于本地隔离实验。`docker run -P` 会把容器端口发布到宿主机所有接口，请自行限制绑定
  （`-p 127.0.0.1:<port>:80`）。
- 本镜像仅用于漏洞复现/教学，不要用于生产。

## 边界（本环境不展示什么）

- 本环境是 **repro 最小可运行镜像**，不是 RAGFlow 官方 docker compose 多容器部署；未包含
  ingestor/syncer/deepdoc 进程，未部署真实 sandbox-executor-manager，未接 LLM/embedding 服务
  （`user_default_llm` 只是占位），也未包含 Elasticsearch（用 Infinity 作文档引擎）。
- 仅实测 **v1.0.0-rc2**；0.26.2–<0.27.3、1.0.0-rc1（Python 版）与 1.0.0-rc3+ 修复版未测。
  Go 版 rc2 需要 `sandbox.provider_type=local` + `sandbox.local={"python_bin":"/bin/sh"}`；
  公告里的 `sandbox.local.python_bin` 是 Python 版扁平键名。
- `mail.password` 能被读出，是因为入口脚本通过 admin API 预置了演示 SMTP 配置（模拟运维配置）；
  未预置时该键不存在，但任意其他 `system_settings` 仍可被普通用户读写。
- 本环境证明两件事：普通用户读写 system variables（信息泄露 + 配置篡改），以及改
  `sandbox.local.python_bin=/bin/sh` 后在 API 容器内以 root 执行 shell 命令（`uid=0(root)`）。
  未评估多容器部署下网络隔离/横向移动等更远影响。
- CVE-2026-121585：仅测 `DOC_ENGINE=infinity` 的 Text-to-SQL 路径（`RunSQL` → `psql -c`）；
  模型输出 SQL 用受控 mock 模型给出（等价于提示注入或租户自配模型），未测真实 LLM 的提示注入
  成功率；只验证了**读取**，未在运行态验证写/破坏性语句（DROP/DELETE/多语句）；其他文档引擎
  （elasticsearch/oceanbase/...）与 Python 版 0.27.x 未测。rc2 会丢弃扁平 `parser_config.field_map`，
  PoC 用 pipeline 模式 canvas 的 component id=`field_map` 把它写入。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162161 | PASS | 204 | evidence/CVE-2026-162161.pcap | poc/cve-2026-162161.py | REPORT-CVE-2026-162161.md | 普通用户注册后读取 /api/v1/system/variables 得到 mail.password='SmtpDemoSecret!2026'，改 sandbox.provider_type=local + sandbox.local.python_bin=/bin/sh 后 CodeExec 返回 stdout='RAGFLOW_RCE_RV-W012SEED3\nuid=0(root) gid=0(root) groups=0(root)\n0c6f573e3be6'（uid=0(root)） |
| CVE-2026-121585 | PASS | 600 | evidence/CVE-2026-121585.pcap | poc/cve-2026-121585.py | REPORT-CVE-2026-121585.md | 攻击者租户 B 普通用户经 /api/v1/chat/completions 的 Text-to-SQL 路径（dataset parser_config.field_map + 受控模型输出 SQL）读取租户 A 的表 ragflow_f4f38e6e96be47cca57a0674bd0d2afa_056090e623b840f8bb4e3313edd098aa，响应 answer 含租户 A 文档正文 'VICTIM_A_CONFIDENTIAL_RV-W012CAND3'（对照：无 field_map 的 chat 不返回该正文；同租户 SQL 只返回 B 自己数据） |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
