# Flowable REST 8.0.0 漏洞复现交付（CVE-2026-77208 / CVE-2026-77209）

本目录是 Flowable REST 8.0.0 两条已认证（`access-rest-api`）高危漏洞的可复现交付：
环境（上游 Docker 镜像 `flowable/flowable-rest:8.0.0`）、PoC、真实抓包证据与逐条报告。

> 仅用于授权的安全测试与研究。镜像自带默认凭据 `rest-admin / test` 与默认 H2 数据库，
> 严禁暴露到公网或不可信网络；复现容器用完请 `docker rm -f`。

## 交付内容

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 tag/digest、每条 CVE 的 verdict、poc/report/pcap 与 sha256/帧数/nonce） |
| `REPORT-CVE-2026-77208.md` | 反序列化 RCE 报告（PASS） |
| `REPORT-CVE-2026-77209.md` | ORDER BY SQL 注入 → H2 RCE 报告（PASS） |
| `poc/cve-2026-77208.py` | PoC：向变量端点上传序列化 gadget（内嵌 3066B payload） |
| `poc/cve-2026-77209.py` | PoC：`orderAscendingColumn` 注入 → 堆叠 `CREATE ALIAS` → OS 命令 |
| `evidence/CVE-2026-77208.pcap` | 本次 PoC 运行的真实抓包（83 帧，含 `X-Repro-Nonce` 头） |
| `evidence/CVE-2026-77209.pcap` | 本次 PoC 运行的真实抓包（132 帧，含 `X-Repro-Nonce` 头） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | pcap 校验和与抓包溯源（iface / filter / 时间 / nonce） |
| `docs/CVE-2026-77208-payload-generation.md` | gadget 生成器源码与链原理（可复核、可重建 payload） |

## 一键起环境

镜像：`flowable/flowable-rest:8.0.0`
（本地 ID `sha256:d7440cbedfb299215721dcf9aca5318a1be225b6a96f50e28039ebf8d388afd7`）。
未做任何镜像改动或配置改动；镜像默认即为受影响配置
（`rest.variables.allow.serializable=true`、H2 2.4.240、内置 `rest-admin/test`）。

```bash
docker run -itdP --name flowable-repro flowable/flowable-rest:8.0.0
PORT=$(docker port flowable-repro 8080/tcp | head -1 | sed 's/.*://')
# 等 ~10-20 秒，直到返回 {"name":"default",...,"version":"8.0.0"}
curl -s --noproxy '*' -u rest-admin:test \
     "http://127.0.0.1:$PORT/flowable-rest/service/management/engine"
```

- Web 上下文：`/flowable-rest`；引擎 REST API：`/flowable-rest/service/...`
- 默认账号：`rest-admin / test`（`access-rest-api` + `access-admin`）

## 逐条复现

```bash
# 直接跑（PoC 自己找发布该端口的容器读取 RCE 标记文件）
REPRO_NONCE=manual-nonce-1234 python3 poc/cve-2026-77208.py --target http://127.0.0.1:$PORT
REPRO_NONCE=manual-nonce-1234 python3 poc/cve-2026-77209.py --target http://127.0.0.1:$PORT

# 或按交付证据生成方式：抓包 + nonce 绑定 + 回写 MANIFEST
bash <kit>/scripts/repro-verify.sh poc/cve-2026-77208.py --target http://127.0.0.1:$PORT \
     --cve CVE-2026-77208 --project . --capture-port $PORT --update-manifest
bash <kit>/scripts/repro-verify.sh poc/cve-2026-77209.py --target http://127.0.0.1:$PORT \
     --cve CVE-2026-77209 --project . --capture-port $PORT --update-manifest
```

- 两个 PoC 都内建对照（匿名 401、良性输入不触发/正常返回、白名单端点的 400 对照）。
- CVE-2026-77208 的命令执行证据：目标容器内 `/tmp/fl77208-rce.txt`
  （`uid=100(flowable) gid=101(flowable) groups=101(flowable)`）；PoC 通过
  `docker exec` 读取（无 docker 权限时如实降级为 `UNVERIFIED`）。
- CVE-2026-77209 的命令输出直接回显在 HTTP 500 的 SQL 错误里，无需容器访问。
- 抓包用 `dumpcap`（只在宿主机被动抓，不进入容器、不改宿主网络）；抓包状态在
  `~/.cache/vuln-repro-capture/`。

## 复现结论

| CVE | 结论 | 关键证据 |
|---|---|---|
| CVE-2026-77208 | PASS | `type=serializable` 上传 gadget → HTTP 500 `InvocationTargetException`，服务端栈帧 `BaseExecutionVariableResource.setBinaryVariable:165`，容器内写出 `uid=100(flowable)` 标记文件；开关 `REST_VARIABLES_ALLOW_SERIALIZABLE=false` 下同一 payload 返回 415 且不执行 |
| CVE-2026-77209 | PASS | `orderAscendingColumn` 注入 → 错误回显 H2 版本 2.4.240 → 堆叠 `CREATE ALIAS` → `CAST(HBEXEC77209('id') AS INT)` 的 SQL 错误回显 `uid=100(flowable)`；带白名单的 `/runtime/tasks?sort=` 对同样串返回 400 |

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-77208 | PASS | 83 | evidence/CVE-2026-77208.pcap | poc/cve-2026-77208.py | REPORT-CVE-2026-77208.md | authenticated serializable upload executed OS command as uid=100(flowable) (HTTP 500 InvocationTargetException + container marker /tmp/fl77208-rce.txt) |
| CVE-2026-77209 | PASS | 132 | evidence/CVE-2026-77209.pcap | poc/cve-2026-77209.py | REPORT-CVE-2026-77209.md | ORDER BY SQLi on /management/tables/ACT_RU_TASK/data stacked CREATE ALIAS and ran OS commands as uid=100(flowable) (output reflected in the SQL conversion error) |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 已知边界（详见各报告 §7）

- 截至 2026-12-23，Flowable **尚未发布**包含修复 commit（`1c9e84d3` / `6c72a380`）的
  `flowable-rest` 官方 release（Docker Hub 最新 tag 仍为 8.0.0），因此**没有已修复版本镜像对照**。
  CVE-2026-77208 改用官方公告的缓解开关 `REST_VARIABLES_ALLOW_SERIALIZABLE=false` 做开关对照；
  CVE-2026-77209 用端点内白名单对照（`/runtime/tasks` 400）与正常排序 200。
- CVE-2026-77208 只实测 BPMN 进程实例变量端点（`/runtime/process-instances/{id}/variables`），
  task / `/variables-async` / CMMN 同源端点未逐一实测。
- CVE-2026-77209 只在默认 H2 上实测，未测试 PostgreSQL 等其它后端。
- 镜像名/凭据等事实以本 README 与报告为准；镜像 tag 为上游原名 `flowable/flowable-rest:8.0.0`。
