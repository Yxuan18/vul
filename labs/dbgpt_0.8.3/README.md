# DB-GPT v0.8.3 —— CVE-2026-158531 / CVE-2026-158532 复现交付

本目录是一个完整的漏洞复现交付：一键 docker 环境 + 每条漏洞的 PoC / 抓包证据 / 复现报告 + 交付清单。

| CVE | 组件 | 结论 |
|---|---|---|
| CVE-2026-158531 | Datasource Management API（`api_v1.py`: `db_connect_edit` / `db_connect_delete` / `db_connect_refresh` / `db_summary`） | PASS |
| CVE-2026-158532 | Editor API（`api_editor_v1.py`: `get_editor_tables` / `editor_sql_run` 等） | PASS |

两条都是 eosphoros-ai DB-GPT ≤ 0.8.3 的 “操纵 `db_name` 参数导致 missing authorization”
（CVSS 7.3 HIGH，CWE-862 / CWE-863）。

## 目录内容

```
MANIFEST.json                    交付契约（镜像 digest / tar / 每条 CVE 的 verdict、pcap、nonce）
README.md                        本文件
REPORT-CVE-2026-158531.md        第一条 CVE 的复现报告
REPORT-CVE-2026-158532.md        第二条 CVE 的复现报告
poc/cve-2026-158531.py           Datasource Management API 的 PoC
poc/cve-2026-158532.py           Editor API 的 PoC
evidence/CVE-2026-158531.pcap    88 帧真实抓包（nonce 绑定）
evidence/CVE-2026-158532.pcap    70 帧真实抓包（nonce 绑定）
evidence/SHA256SUMS              PCAP 校验和
evidence/MAP.tsv                 抓包溯源（iface / filter / 时间 / 帧数 / nonce）
*.tar                            镜像 tar（交付物；校验和见 MANIFEST 的 tar_sha256 / tar_bytes）
```

## 快速开始（一键环境）

```bash
# 1) 导入镜像（tar 文件在本目录）
docker load -i <本目录的 .tar>

# 2) 找到镜像（仓库名带部署配置的前缀，tag 为 0.8.3）
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'dbgpt:0.8.3$' | grep -v pr3362 | head -1)

# 3) 起服务（容器内 5670 端口是 DB-GPT openapi）
docker run -d --name dbgpt-repro -p 15670:5670 "$IMG"
curl -sS --noproxy '*' http://127.0.0.1:15670/healthz
# -> {"status":"ok","dbgpt_version":"0.8.3"}

# 4) 跑两条 PoC（服务端已 seed 好 alice 的 datasource 与内部 dbgpt datasource）
python3 poc/cve-2026-158531.py --target 127.0.0.1:15670
python3 poc/cve-2026-158532.py --target 127.0.0.1:15670

# 5) 收尾
docker rm -f dbgpt-repro
```

> **安全警告**：DB-GPT 0.8.3 开源版的“认证”只是读取 `user-id` 请求头（缺省用户 `001`，`role=admin`），
> 本环境按项目默认配置保持该行为。**严禁把该容器暴露到公网或不可信网络**，只在 `127.0.0.1` 上做复现。
> 容器默认 `-p 15670:5670` 只发布到本机回环；若改成 `-P` 会发布到宿主所有接口。

## 环境说明（哪些是真实代码 / 哪些是 harness）

**真实代码（来自上游 tag `v0.8.3`，commit `547882b84b15b32b2894f1bccc6bfb535b7b70c3`）**：

- `packages/dbgpt-{core,serve,app,ext,client,sandbox}` 全部为 v0.8.3 源码，覆盖安装到镜像的
  site-packages；镜像内 `/app/SOURCE_PROVENANCE.json` 记录 `api_v1.py`、`api_editor_v1.py`、
  `dbgpt_serve/utils/auth.py`、`connect_config_db.py`、`connector_manager.py` 的 sha256 及
  “与 v0.8.3 源码一致”的校验结果。
- 挂载的是**真实 router 对象**：`dbgpt_app.openapi.api_v1.api_v1:router` 与
  `dbgpt_app.openapi.api_v1.editor.api_editor_v1:router`，前缀 `/api`，与
  `dbgpt_app.dbgpt_server.mount_routers()` 完全一致。
- 真实组件与流程：`SystemApp`/`Config`、`ConnectorManager`、`ConnectConfigDao`（connect_config 表）、
  `EditorService`（`component_configs._initialize_openapi`）、`DBSummaryClient`、`StorageManager`、
  以及真实身份依赖 `dbgpt_serve.utils.auth.get_user_from_headers`。
- 依赖：`pip install dbgpt-app==0.8.2`（v0.8.3 未发布到 PyPI，故用 0.8.2 的依赖闭包），并固定
  `pydantic==2.11.3`、`pydantic-core==2.33.1`、`cachetools==5.5.2`（上游 `uv.lock` 的版本；更新的
  cachetools 会让 v0.8.3 的 pydantic model 直接 import 失败）。

**harness（最小入口，见镜像内 `/app/harness/`）**：

- `min_server.py`：只创建 FastAPI app 并挂载上面两个真实 router（不启动 LLM 模型集群、AWEL、
  serve apps、Web UI 静态资源）；metadata 表用 v0.8.3 的真实 SQLAlchemy 模型（
  `db_model_initialization._MODELS`）直接 `create_all()`，代替需要 wheel 内 alembic 模板的迁移流程。
- `seed.py`：幂等写入 `connect_config` 行：`alice_private`（sqlite，owner `alice`）、
  `alice_reporting_mysql`（mysql 配置行，owner `alice`，明文 `db_pwd`）、`dbgpt`
  （DB-GPT 自己的 metadata DB 登记行，`user_id=''`，被列表接口按保留名隐藏）。
- `local_embeddings.py`：确定性的本地 hash embedding factory，仅为了让
  `/api/v1/chat/db/delete`、`/api/v1/chat/db/refresh` 背后的真实向量库代码路径（`DBSummaryClient` →
  `StorageManager.create_vector_store` → chroma）在没有 embedding 模型的复现环境里能执行。
- `dbgpt.toml`：sqlite metadata DB（`/data/pilot/meta_data/dbgpt.db`）、chroma（`/data/pilot/data`）、
  `light=true`、`disable_alembic_upgrade=true`。

因此本镜像不是完整 DB-GPT 产品部署（无模型/知识库/Web UI），但被复现的两条漏洞路径全部运行真实
v0.8.3 代码；完整部署的差异已在两份报告的 §3 与 §7 写明。

## 复现结论与证据

| CVE | verdict | 一句话证据 | PoC | PCAP |
|---|---|---|---|---|
| CVE-2026-158531 | PASS | `user-id: mallory` 调 `POST /api/v1/chat/db/edit` 改写了 alice 的 `alice_private`（alice 的列表里 comment 变为 `pwned-by-mallory-RV-91370bd9c`）；**无身份头** `POST /api/v1/chat/db/delete?db_name=alice_reporting_mysql` 把 alice 的 datasource 删掉；而 mallory 的 `/api/v1/chat/db/list` 从来看不到 alice 的 datasource | `poc/cve-2026-158531.py` | `evidence/CVE-2026-158531.pcap`（88 帧，nonce `RV-91370bd9c8ab8c369262bf59`） |
| CVE-2026-158532 | PASS | `user-id: mallory` 经 `GET /api/v1/editor/db/tables?db_name=dbgpt` 拿到内部 metadata DB 表结构，`POST /api/v1/editor/sql/run`（`db_name=dbgpt`）读出 alice 的明文 `db_pwd`；**无身份头** `POST /api/v1/editor/sql/run`（`db_name=alice_private`）返回 `ALICE_ONLY_SALES_9f31c2ab77` | `poc/cve-2026-158532.py` | `evidence/CVE-2026-158532.pcap`（70 帧，nonce `RV-f0ad5543be3610cb53d5c077`） |

动态验证以 `repro-verify.sh` 为准（两次均 `REPRO_VERIFY: PASS`）。复现步骤、对照表与关键响应原文见
两份报告。

### 固定对照（非交付物）

按公告 remediation 指向的 PR #3362 给 v0.8.3 源码打补丁、另建的镜像 `dbgpt:0.8.3-pr3362`（不随本目录交付）：

- CVE-2026-158532：editor 路由对保留内部 datasource 名返回
  `{"success":false,"err_code":"E000X","err_msg":"Database is not available"}`，PoC 判 FAIL（被拦）；
  但打补丁后匿名 `db_name=alice_private` 读取**仍然成功**（PR #3362 的说明写明 per-user ownership
  留在 #3338，不在该 PR 内）。
- CVE-2026-158531：PR #3362 没有修改 `db_connect_edit` / `db_connect_delete` / `db_connect_refresh` /
  `db_summary`，补丁镜像上 PoC 仍判 PASS（未修复）；上游 `main` 分支这四个函数实现与 v0.8.3 相同。
  这是公告 remediation 与实测/源码的差异，如实记录在 `REPORT-CVE-2026-158531.md` §6。

## 扩展检索（expand）

本轮是**多 CVE 种子**（同产品两条 CVE），按流程不做 NVD/CVE.org 关键词扩展：
**expand 0 selected (multi-CVE seed)**。

## 复核与门禁

- `delivery-check.sh <本目录>` / `clean-delivery.sh <本目录>`：结构门禁（命名、敏感字面量、MANIFEST 契约、
  三件套一致性、证据完整性与 nonce 绑定、PoC 协议静态检查、目录清洁）。
- `repro-verify.sh <poc> --target http://127.0.0.1:15670 --cve <ID> --project . --nonce <nonce>`：
  动态验证 PoC 输出、退出码、PCAP 帧数/校验和/nonce 绑定。
- 抓包说明：本机 `repro-verify.sh --capture-port` 一体化模式下 dumpcap 在 `any` 接口启动约 1s，
  PoC 请求先到导致首轮 0 帧；交付使用 playbook 允许的“手工抓包 + `--nonce`”流程，PCAP 覆盖本次
  PoC 运行且 nonce 已由验证器在 PCAP 原始字节中核对。
