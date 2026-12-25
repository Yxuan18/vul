# FABRIC AMHandlers 2.0.2 漏洞复现环境（CVE-2026-157999）

最小 Docker 镜像：里面是 FABRIC AMHandlers（fabric-testbed/AMHandlers）**原版未改动**的 `fabric_am`
（同时装了受影响版 `rel2.0.2` 与修复版 `rel2.1.0`，用环境变量 `AM_VERSION` 切换），加上一个最小 AM POA
API 前端，把请求里的 POA 数据交给原版 `VMHandler.poa()` → 原版 ansible playbook（`ansible.builtin.shell`）。
复现一条漏洞：

- `CVE-2026-157999`（CVSS 9.4 CRITICAL，CWE-78）：`cpupin` / `numatune` 等 POA 操作把调用方传入的
  `vcpu_cpu_map[].vcpu` / `node_set[]` 未校验地拼进 Ansible `shell` 任务 → 已授权用户可让 worker
  以 Aggregate Manager 账户（`fabric-am`, uid 1000）执行任意命令。详见 `REPORT-CVE-2026-157999.md`。

## 交付物

| 路径 | 说明 |
|---|---|
| `amhandlers_2.0.2.tar` | 镜像 tar（`docker load` 导入；sha256/字节数见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`） |
| `poc/cve-2026-157999.py` | CVE-2026-157999 的 PoC（含无 token 对照、合法值对照、两条注入路径、2.1.0 修复对照） |
| `evidence/CVE-2026-157999.pcap` | 实测 pcap（帧数/sha256/nonce 见 `MANIFEST.json`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`） |
| `REPORT-CVE-2026-157999.md` | 复现报告（环境 / 步骤 / 证据 / 对照 / 边界） |
| `docs/CVE-2026-157999-nvd-candidates.md` | 扩展检索候选文档（NVD + CVE.org，本次 0 候选） |
| `MANIFEST.json` | 交付清单（schema=1）：镜像 digest、tar 校验和、CVE 的 verdict/证据/nonce |

## 导入与启动

```bash
# 1) 导入镜像（校验和以 MANIFEST.json 的 image.tar_sha256 / tar_bytes 为准）
docker load -i amhandlers_2.0.2.tar
IMG=amhandlers:2.0.2

# 2) 受影响版（AMHandlers 2.0.2）
docker run -d --name am202 -e AM_VERSION=2.0.2 -p 127.0.0.1::8080 "$IMG"
# 3) 修复版对照（AMHandlers 2.1.0）
docker run -d --name am210 -e AM_VERSION=2.1.0 -p 127.0.0.1::8080 "$IMG"

# 4) 查端口（-P 每次重新分配宿主端口，必须现查）
P202=$(docker port am202 8080/tcp | head -1 | sed 's/.*://')
P210=$(docker port am210 8080/tcp | head -1 | sed 's/.*://')

# 5) 一键检查
curl -sS --noproxy '*' "http://127.0.0.1:$P202/health"
#   -> {"service":"amhandlers-poa-repro","am_version":"2.0.2","status":"ok",...}
curl -sS --noproxy '*' "http://127.0.0.1:$P210/health"
#   -> {"service":"amhandlers-poa-repro","am_version":"2.1.0","status":"ok",...}
```

> 访问宿主机映射端口请加 `--noproxy '*'`（或确保 `no_proxy` 含 127.0.0.1），否则可能被宿主代理劫持。

服务接口（容器端口 8080，以非 root 用户 `fabric-am` uid 1000 运行）：

| 方法与路径 | 说明 |
|---|---|
| `GET /`、`GET /health` | 服务信息，含 `am_version`（`2.0.2` / `2.1.0`） |
| `POST /api/v1/units/poa` | **POA 端点**（需 `Authorization: Bearer <AM_API_TOKEN>`）。请求体 `{"unit_id","worker_node","instance","poa":{...}}`；`poa.operation` 可为 `cpupin`（`poa.vcpu_cpu_map=[{"vcpu","cpu"}]`）、`numatune`（`poa.node_set=[...]`）、`cpuinfo`、`numainfo`。内部调用原版 `VMHandler.poa(unit, data)` |
| `GET /worker/exec-log` | worker 上 fixture `fabric-virt-tools-cli` 收到的 argv 记录（`/var/lib/am-worker/worker-cli.log`） |
| `GET /worker/files`、`GET /worker/files/<name>` | 读 `/var/lib/am-worker/` 下的文件（注入命令的落盘证据） |
| `POST /worker/reset` | 清空 `/var/lib/am-worker/`（需 token） |

环境变量：`AM_VERSION`（`2.0.2` 默认 / `2.1.0`）、`PORT`（默认 8080）、`AM_API_TOKEN`
（默认 `am-poa-token-8f3c1d2a`）、`AM_WORKER_DIR`（默认 `/var/lib/am-worker`）、
`AM_LOG_FILE`（默认 `/var/log/am/am_api.log`）。

## 结构（镜像内）

- `/opt/amhandlers/2.0.2/fabric_am`、`/opt/amhandlers/2.1.0/fabric_am`：**上游原版源码**
  （tag `rel2.0.2` / `rel2.1.0`，未改动），`AM_VERSION` 决定 `sys.path` 加载哪一个。
- `/app/am_api.py`：最小 AM POA API 前端（模拟 AM actor 把 POA 交给 handler）。
- `/app/inventory.ini`：部署 inventory，`[fabric_site_worker]` 映射到本地连接，代表站点 worker 节点。
- `/app/vm_handler_config.template.yml`：上游 `fabric_am/config/vm_handler_config.yml` 的副本，
  只改了部署路径（`playbooks.location`、`inventory_location`）与 `ansible_python_interpreter`
  （`/usr/local/bin/python3`，上游默认 `python3.9` 在容器不存在）。
- `/usr/local/bin/fabric-virt-tools-cli`：worker 侧 libvirt helper 的 fixture（记录 argv 后 exit 0）。

## 一键复跑验证（需要 kit 脚本时）

```bash
# 两个容器都起着（见上），然后：
POC_FIXED_TARGET="http://127.0.0.1:$P210" bash "$KIT/scripts/repro-verify.sh" \
    poc/cve-2026-157999.py --target "http://127.0.0.1:$P202" --cve CVE-2026-157999 \
    --project . --capture-port "$P202" --update-manifest
```

不依赖 kit 也可以直接跑 PoC（`--fixed-target` 可省略）：

```bash
POC_FIXED_TARGET="http://127.0.0.1:$P210" python3 poc/cve-2026-157999.py --target 127.0.0.1 --port "$P202"
# 或：python3 poc/cve-2026-157999.py --target 127.0.0.1 --port "$P202" --fixed-target 127.0.0.1 --fixed-port "$P210"
```

PoC 约定：末行输出 `REPRO_VERDICT: PASS|FAIL|UNVERIFIED <证据>`；若设置了 `REPRO_NONCE`，会把 nonce 放进
每个请求的 `X-Repro-Nonce` 头，也嵌进注入命令的落盘内容与文件名（证据绑定）。

## 已知现象（不是坏了）

- **`result_code` 语义**：POA 返回 `target.code`；`0` 成功，`-1`（`RESULT_CODE_EXCEPTION`）表示 handler
  抛了 `VmHandlerException`（2.1.0 拒绝恶意输入就是 `-1` + `exception.message`）。HTTP 状态码都是 200，
  必须看 body 的 `result_code` / `exception.message`。
- **无 token 是 401**：`POST /api/v1/units/poa` 缺/错 `Authorization` 直接 401，不进入 handler。
- **`?`/`#` 注释**：注入 payload 以 ` #` 结尾，是为了吃掉 shell 命令里后面的 `--cpu <值>`（2.0.2 的任务是
  一整行 shell）。
- **2.0.2 的 `rescan`（PCI BDF）路径另有校验**：2.0.2 有 `re.fullmatch(r"[0-9A-Fa-f.:]+", addr)`，
  本环境未测该路径（见报告 §7）。
- **2.1.0 需要 `ansible_python_interpreter` 可执行**：否则合法 POA 也会因模块解释器不存在失败
  （镜像里的部署配置已指向 `/usr/local/bin/python3`）。
- **`MAP.tsv` 的 nonce 与 `MANIFEST.json` 的 nonce 不同**：前者是 `capture-pcap.sh` 抓包会话的标识，
  后者是 `repro-verify.sh` 本次运行的 nonce（PCAP 请求头 `X-Repro-Nonce` 与落盘内容里都能检索到）；
  门禁以 MANIFEST 的 nonce 为准。

## 安全声明

- 本镜像仅用于**本地受控环境**的漏洞复现与验证。`POST /api/v1/units/poa` 会在容器内（模拟 worker）
  执行调用方提供的 shell 片段（这本身就是漏洞点），**严禁把 `-p`/`-P` 映射出的端口暴露到公网或不可信网络**；
  默认 token 是弱口令，仅供本地复现。
- 容器以非 root 用户 `fabric-am`（uid 1000）运行、不申请额外权限（无 `--privileged`/`--cap-add`/
  `--device`/`--network host`）；建议只绑定 `-p 127.0.0.1::8080`。

## 这个环境不展示什么（边界）

- **不是完整 FABRIC AM**：没有启动 fabric-cf 的 AM actor、etcd/neo4j/kafka、用户鉴权后端；用户鉴权用静态
  bearer token 模拟"已授权的 AM 用户"。`VMHandler` 以下的调用链（`VMHandler.poa` →
  `__poa_cpupin/__poa_numatune` → `__perform_virsh_server_action` → `Utils.execute_ansible` → 上游
  playbook）是原版代码。
- **worker 是本地连接**（inventory `ansible_connection=local`），不是 SSH 到独立站点节点；机制相同
  （ansible 在 worker 上以 AM 账户跑同一条 shell 命令），但没覆盖真实 SSH / libvirt / KVM。
- **未测 1.5.0–1.9.x**（公告说 1.5.0–2.0.2 受影响）：镜像只带 2.0.2 与 2.1.0。
- **未测 `rescan` / `cpuinfo` / `numainfo` 等其它 POA 操作**。
- **扩展检索无候选**：NVD + CVE.org 用关键词 `amhandlers`（种子 CPE 的 product）命中 1 条（种子自身），
  0 条符合条件的候选；另用 `fabric-testbed` 复核同样 0 候选。详见 `docs/CVE-2026-157999-nvd-candidates.md`。

## 漏洞状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157999 | PASS | 120 | evidence/CVE-2026-157999.pcap | poc/cve-2026-157999.py | REPORT-CVE-2026-157999.md | AMHandlers 2.0.2 POA cpupin/numatune ran injected shell commands on the worker as uid=1000(fabric-am) (marker files carry nonce=RV-f19e405dba642679a771566f + id output); legit POA ok; 2.1.0 rejected both payloads with Invalid vcpu/node_set and legit POA still ok |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
