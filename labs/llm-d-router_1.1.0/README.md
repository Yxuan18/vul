# llm-d-router 1.1.0 漏洞复现交付

本目录是 `llm-d-router` 1.1.0（`pd-sidecar` 组件）两个漏洞的复现交付物：种子 `CVE-2026-160128`
（未认证长 prompt + `prompt_logprobs` 触发 prefill 响应无界缓冲导致 OOM）与扩展候选
`CVE-2026-147571`（默认关闭 SSRF 防护，`x-llm-d-prefiller-host-port` 头导致未认证内网请求与错误响应回读）。
逐条结论与证据见各自的 `REPORT-CVE-*.md`；本文件只做索引导航。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160128 | PASS | 326 | evidence/CVE-2026-160128.pcap | poc/cve-2026-160128.py | REPORT-CVE-2026-160128.md | unauthenticated POST /v1/completions with 1500000-token prompt + prompt_logprobs=1 -> mock vLLM prefill response 91500466 bytes with one logprob entry per prompt token; pd-sidecar v1.1.0 buffers + json.Unmarshal -> cgroup oom_kill 0->1, memory.peak 536875008/536870912 bytes (100% of limit), vulnerable sidecar process dead and /health unreachable while fixed control 4045091a (#5295) still HTTP 200; controls: same 1500000-token prompt without prompt_logprobs HTTP 200 (prefill 446 B), fixed control with prompt_logprobs=1 HTTP 200 (stripped, prefill 446 B), 20k-token prompt_logprobs HTTP 200 (prefill 1220462 B); nonce echoed on controls |
| CVE-2026-147571 | PASS | 68 | evidence/CVE-2026-147571.pcap | poc/cve-2026-147571.py | REPORT-CVE-2026-147571.md | unauthenticated POST /v1/completions to pd-sidecar v1.1.0 (default --enable-ssrf-protection=false): header x-llm-d-prefiller-host-port:127.0.0.1:8200 (container-internal decode listener; host 127.0.0.1:8200 refused) -> HTTP 200 and observer saw prefill 1->1 (delta 0) / decode 1->3 (delta +2, two records with nonce) so the sidecar issued a prefill request to the attacker-chosen internal port; header 127.0.0.1:9002 -> sidecar relayed observer admin HTTP 404 {"error":"not found"} to client; header 127.0.0.1:1 (closed) -> 502; control header 127.0.0.1:9001 -> HTTP 200 (prefill +1/decode +1) with nonce echoed |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 1. 交付物与获取方式

- **镜像 tar（外部目录交付，不在本目录内）**：位于外部目录 `/home/wsl/chat/docker_tar/`，文件名
  `llm-d-router_1.1.0_day055.tar`（180,391,936 字节，sha256
  `2e6338fe855e80a61a9f7aa25d62dfaf3d4ba28fe2c3575d3b5c4bb058d0c6c6`）。如拿到的是打包后的目录，用
  `ls *.tar` 在外部交付目录中自发现；校验和与字节数以 `MANIFEST.json` 的
  `image.tar_sha256` / `image.tar_bytes` 为准，不依赖 `.tar.sha256` 伴生文件。
- **导入镜像**：

  ```bash
  cd /home/wsl/chat/docker_tar
  sha256sum llm-d-router_1.1.0_day055.tar   # 应等于 MANIFEST.json 的 image.tar_sha256
  docker load -i llm-d-router_1.1.0_day055.tar
  docker images | grep llm-d-router   # 应看到 llm-d-router:1.1.0-day055
  ```

  导入后镜像 digest 应为 `sha256:ebcbd9be3487555d505dfc5e4416b1b13efa7487592fa15e10a45545b1ae6398`
  （`docker image inspect llm-d-router:1.1.0-day055 --format '{{.Id}} {{.Size}}'`，大小 177,289,303 字节）。
- **本目录文件**：`MANIFEST.json`（交付契约）、`poc/cve-2026-160128.py`、`poc/cve-2026-147571.py`、
  `REPORT-CVE-2026-160128.md`、`REPORT-CVE-2026-147571.md`、`evidence/CVE-2026-160128.pcap`、
  `evidence/CVE-2026-147571.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`、
  `docs/CVE-2026-160128-nvd-candidates.md`（扩展检索候选与结果）。

## 2. 镜像内容与启动命令

镜像 `llm-d-router:1.1.0-day055`（`role=repro`）内含：

- 漏洞版 `pd-sidecar` v1.1.0（commit `16d145f3`）：容器端口 **8000**（默认 `--secure-serving=false`，
  明文 HTTP/1.1 + h2c；`--kv-connector nixlv2`；`--model-server-port 8200`）；
- 修复对照 `pd-sidecar-fixed`（上游修复 PR #5295 / commit `4045091a` 的本地构建）：容器端口 **8001**；
- mock vLLM 上游 + 观察器 `labbox`：容器内 `127.0.0.1:9001`（mock prefill）、容器内 `:8200`（mock decode）、
  容器端口 **9002**（观察器 `/health`、`/stats`）；
- 启动脚本 `start.sh`（PID 1）依次拉起 labbox 与两个 sidecar 后 `wait`。

启动（**必须带内存上限**，与 Pod 内存 limit 对应；示例端口 28300/28301/28302，均只绑 `127.0.0.1`）：

```bash
docker run -d --name llm-d-router-lab \
  --memory=512m --memory-swap=512m \
  -p 127.0.0.1:28300:8000 \
  -p 127.0.0.1:28301:8001 \
  -p 127.0.0.1:28302:9002 \
  llm-d-router:1.1.0-day055

docker port llm-d-router-lab   # 查看实际端口映射
```

- 用 `-P` 时 Docker 每次都会**重新随机分配**宿主端口，必须用 `docker port` 重新查询后再传给 PoC。
- 启动后等待 2–5 秒，确认 `curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28300/health`
  返回 `200`（容器内 `start.sh` 会等待 labbox ready 后再启动 sidecar，若 8000 暂不可达属正常启动窗口）。
- 端口映射不同时，向 PoC 显式传 `--target` / `--observer`（见下）。

## 3. 默认凭据

- 本镜像**没有任何默认账号、口令或数据库**；两个 sidecar 端口与观察器端口均**无认证**（漏洞前提之一）。
- 启动脚本不读取外部凭据类环境变量，无需覆盖；内部状态目录 `LAB_STATE_DIR=/run/lab` 为镜像固定配置。

## 4. 一键验证

```bash
# 两个 sidecar 与观察器健康检查
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28300/health   # 200（漏洞版）
curl --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' http://127.0.0.1:28301/health   # 200（修复对照）
curl --noproxy '*' -sS http://127.0.0.1:28302/health   # JSON: label 含 llm-d-router-1.1.0-day055-lab
curl --noproxy '*' -sS http://127.0.0.1:28302/stats | python3 -m json.tool   # 观察器计数/最近记录/内存指标
```

运行 PoC（在交付目录下执行；观察器默认取 target 端口 +2，修复对照为 target 端口 +1）：

```bash
# 先跑扩展候选（只发 SSRF 探测请求，不会杀 sidecar）
REPRO_NONCE=RV-demo-147571 python3 poc/cve-2026-147571.py --target http://127.0.0.1:28300
# 再跑种子（触发 OOM 会杀掉 8000 的漏洞版 sidecar；结束后 28300 /health 不可达，28301 仍 200）
REPRO_NONCE=RV-demo-160128 python3 poc/cve-2026-160128.py --target http://127.0.0.1:28300
```

- 端口不是 `28300/28301/28302` 时，追加 `--observer http://127.0.0.1:<9002映射端口>`（种子 PoC 另有
  `--fixed http://127.0.0.1:<8001映射端口>`）；`--json` 可打印机器可读检查结果。
- PoC 末行应为 `REPRO_VERDICT: PASS ...`。种子 PoC 运行后 `REPRO_VERDICT` 为 PASS 即表示观察器记录到
  `oom_kill` 增加、漏洞版 sidecar 进程死亡、修复对照仍 200；对照请求均回显 nonce。
- 若要重新运行种子 PoC，需先 `docker rm -f llm-d-router-lab` 再重新 `docker run`（sidecar 不会自动重启）。

## 5. 已知现象（不是镜像坏了）

- **种子触发后容器仍显示 `Up`，但 `docker inspect` 的 `State.OOMKilled=true`、8000 端口 `/health` 失败**：
  cgroup 只杀掉了内存占用最高的漏洞版 sidecar 进程，PID 1 启动脚本、mock 与修复对照（8001）仍存活；
  镜像内没有 supervisor，被杀进程不会自动重启（真实 Kubernetes Pod 会按 restartPolicy 重启）。
- **种子触发时客户端看到连接断开（`RemoteDisconnected` / 空响应）而不是 HTTP 错误码**：sidecar 在缓冲并
  `json.Unmarshal` 91.5 MB 的 prefill 响应途中被 OOM 杀死，连接被内核重置；这是漏洞命中表现。
- **不带 `--memory=512m --memory-swap=512m` 时种子 PoC 的触发检查返回 UNVERIFIED**：没有 cgroup 上限
  （`memory.max=max`）时观察器无法给出 OOM 证据，PoC 会明确返回 UNVERIFIED 而不是 PASS。
- **PCAP 采样现象**：种子抓包 `evidence/CVE-2026-160128.pcap` 共 326 帧（6,425,800 字节），dumpcap 默认
  snaplen 与环形缓冲在 3 MB 级请求突发时报告 `ifdrop=168`（部分帧未落盘，末尾 FIN 可能缺失），但全部关键
  HTTP 请求/响应与 nonce 均已在包内可查；候选抓包 `evidence/CVE-2026-147571.pcap` 共 68 帧无丢包（PoC 末尾
  有 2 秒 linger 供 dumpcap 刷新）。
- **观察器 `/stats` 的 `recent_prefill`/`recent_decode` 为空时可能是 `null`**：Go 空切片序列化为 `null`，
  是预期行为；环形缓冲只保留最近 64 条记录。
- **mock 上游不是真实 vLLM**：prompt 按空白分词计数；带非空 `prompt_logprobs` 时每个 token 返回一条 60 字节
  logprob 对象（响应大小 = 60 × token 数 + 外层 JSON），否则返回约 446 字节小响应；decode 返回 359 字节 JSON
  并回显 `X-Repro-Nonce` 与 `repro_nonce` 字段。真实 vLLM 的响应形态相同（每 prompt token 一条 logprob），
  mock 只是把规模按 token 数精确放大。
- **启动后 8000 短时间不可达**：`start.sh` 先等 labbox ready 文件再启动 sidecar；容器刚启动的 1–2 秒内
  健康检查可能失败，稍等重试即可。

## 6. 安全声明

- 本镜像的 sidecar 与观察器**完全没有认证**（无默认口令，也无可覆盖的凭据），观察器 `/stats` 还会暴露请求
  记录与 nonce；**严禁把端口暴露到公网或不可信网络**，请按上面的示例只绑定 `127.0.0.1`。
- 不要使用 `--network host`；不要给容器追加 `--privileged`、`--cap-add`、`--device` 等权限。
- 候选漏洞的触发头 `x-llm-d-prefiller-host-port` 可让 sidecar 向攻击者指定的内网地址发请求，请在隔离的
  实验环境中运行，不要指向真实内网服务。

## 7. 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`（允许重建瘦身）
- `before_bytes`: `1054009762`（基线镜像：单阶段构建，含 Go 工具链、源码与运行时）
- `after_bytes`: `177289303`（最终交付镜像，约为基线的 16.8%）
- `methods`: `multi-stage-build`, `debian-bookworm-slim-runtime-base`, `removed-golang-toolchain-and-sources`,
  `stripped-static-go-binaries`, `no-apt-runtime-packages`
- `verified_digest`: `sha256:ebcbd9be3487555d505dfc5e4416b1b13efa7487592fa15e10a45545b1ae6398`（与交付镜像一致）
- 基线镜像 `llm-d-router:1.1.0-day055-before` 仅用于对比审计，不在交付 tar 中；交付的只有瘦身后的
  `llm-d-router:1.1.0-day055`。

## 8. 边界：这个环境不展示什么

- 只复现 `llm-d-router` **v1.1.0**（受影响范围 0.4.0–1.1.0 的上限），未逐版本复现 0.4.0–1.0.x。
- mock 上游不是真实 vLLM：验证的是 pd-sidecar 的无界缓冲/解码与 SSRF 转发逻辑，不测量真实 vLLM 的 CPU/内存
  或吞吐，也不验证真实 vLLM 的 gRPC prefill 路径。
- 内存上限用 Docker cgroup（`--memory=512m --memory-swap=512m`）模拟，不是 Kubernetes Pod 的 OOMKilled /
  自动重启 / 调度行为；容器内 sidecar 被杀后无自动重启。
- 种子漏洞只在 `/v1/completions` + HTTP NIXLv2 串行连接器上端到端动态验证；未测 `/v1/chat/completions`、
  `/v1/responses` 等接口、gRPC、MoRI-IO 并行 dispatch、多并发场景，也未测不同内存上限下的触发阈值曲线。
- 候选漏洞未在开启 `--enable-ssrf-protection=true` 的环境下动态验证拒绝行为（需要 Kubernetes InferencePool
  allowlist 及 CRD/控制器，本镜像不搭 K8s）；也未测主机名/DNS、HTTPS/TLS、gRPC 或 encoder/p2p 等其他目标
  选择路径。
- 抓包在宿主 `lo` 上只看到宿主客户端与 sidecar 之间的流量；sidecar 发往容器内 `127.0.0.1:8200/9001/9002/1`
  的请求在容器网络命名空间内回环，不在 PCAP 中，其发生由观察器计数与客户端收到的响应证明。
- 不包含真实 llm-d 集群、Gateway/EPP 鉴权链路、路由调度与负载均衡行为；若 sidecar 部署在强制认证的网关
  之后，实际攻击面取决于该网关。

## 9. 条目索引

| 条目 | 类型 | 报告 | PoC | PCAP |
|---|---|---|---|---|
| CVE-2026-160128 | 种子 | `REPORT-CVE-2026-160128.md` | `poc/cve-2026-160128.py` | `evidence/CVE-2026-160128.pcap` |
| CVE-2026-147571 | 扩展候选（`discovered_from: CVE-2026-160128`） | `REPORT-CVE-2026-147571.md` | `poc/cve-2026-147571.py` | `evidence/CVE-2026-147571.pcap` |

扩展检索过程与 26 条候选（1 条选中、25 条跳过及原因）见 `docs/CVE-2026-160128-nvd-candidates.md`。
