# Guaardvark 3.5.2 —— 复现镜像 + CVE-2026-163464 复现交付

本目录是交付根目录：一个 Guaardvark **3.5.2**（上游 `guaardvark/guaardvark` tag `v3.5.2`）的单容器
漏洞复现镜像（`role=repro`），以及种子 CVE-2026-163464 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-163464.md`
- PoC：`poc/cve-2026-163464.py`；证据：`evidence/CVE-2026-163464.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-163464-nvd-candidates.md`（`found=2 selected=1`，唯一候选被
  `claim-cve` 判为 `QUEUE_SEED_CVE` 而跳过，未复现）

## 漏洞一句话

Guaardvark < 3.6.0 的 `backend/utils/auth_guard.py` 把「执行调用者程序的危险路由」列在
`RUNS_CODE_PATHS` 里，但 v3.5.2 的列表**漏掉了 Swarm Orchestrator 的三条代理路由**
（`/api/swarm/launch`、`/api/swarm/merge`、`/api/swarm/cleanup`，`backend/api/swarm_api.py`
文件头还写着 "No auth needed — this is a local-only orchestration service"）。因此
`_is_protected()` 对 `POST /api/swarm/launch` 返回 False，`check_endpoint_auth` 直接放行 ——
即使安装已配置 `GUAARDVARK_API_KEY`、请求来自另一台主机，也无需任何凭据即可提交计划。
后端把计划写到 `data/outputs/swarm_plans/` 并代理给 127.0.0.1:8210 的 Swarm sidecar；sidecar
按计划为每个任务建 git worktree，并以

```
claude --print --bare --dangerously-skip-permissions "<任务提示>"
```

（`plugins/swarm/config.yaml`、`plugins/swarm/service/agent_backends/claude_backend.py`）
启动编码 Agent ——**权限确认被关闭**，计划文本里的命令以 Guaardvark 用户执行（CWE-306 → RCE）。
3.6.0 的修复提交 `2d7742d` 把这三条路由加进 `RUNS_CODE_PATHS`（只允许本机或 API key）。

## 镜像

- 交付镜像 tag：`guaardvark:3.5.2-w006`
- digest：`sha256:f355dd40a4a3aa10675b998f5483fcff014da3953a105b7d8b12052d38fa1ab9`
- 大小：971,828,446 字节（瘦身前基线 1,418,182,548 → 最终 971,828,446，减少约 31.5%；
  `profile=repro-rebuild`，methods 见 `MANIFEST.json` 的 `slimming`：
  `trimmed-python-dependency-set`、`dockerignore-source-pruning`、`apt-no-install-recommends`、
  `drop-apt-lists-and-pip-cache`、`drop-backend-tests`、`python-dont-write-bytecode`）
- 来源/构成：上游 v3.5.2 **原样**应用代码（`backend/`、`plugins/`、`extensions/`、`scripts/`、
  `data/`、`VERSION`），未改任何一行；打包层做了 3 处 repro 适配（见报告 §3）：
  裁剪 Python 依赖（`build/requirements-repro.txt`，无 torch/CUDA/音视频/ML 依赖）、
  PostgreSQL 17 + pgvector 放进同一容器、镜像内 `/usr/local/bin/claude` 是 Claude Code CLI 的
  确定性替身（沙箱无 Anthropic 凭据，它按「关闭权限确认的编码 Agent」执行任务提示里的 shell 块）。
  构建材料归档在兄弟目录 `../guaardvark_3.5.2_work/`。
- 容器内服务（全部以非 root 用户 `guaardvark` uid 1000 运行）：
  - `5000/tcp`：Flask 后端（`python -m flask run --host 0.0.0.0 --port 5000`）
  - `127.0.0.1:8210`：Swarm Orchestrator sidecar（uvicorn）
  - `127.0.0.1:5432`：PostgreSQL 17 + pgvector（`guaardvark/guaardvark`，与后端默认 DSN 一致）
- entrypoint 会初始化数据库、拉起 sidecar 与后端；启动约 25–35 秒后 `/api/health` 就绪。

> **安全警告**：镜像是漏洞复现实验环境。内置弱/固定 lab 凭据
> （`GUAARDVARK_API_KEY=lab-api-key-2f8c41d9a6`、`SECRET_KEY=lab-secret-key-7b3e05c9`、
> 数据库口令 `guaardvark`）、无 TLS、无主机加固；**只把端口发布到宿主机回环
> （`-p 127.0.0.1:<port>:5000`），严禁把它暴露到公网或不可信网络**。

## 导入镜像

```bash
# tar 在交付目录之外（/home/wsl/chat/docker_tar/；由 MANIFEST 的 tar_sha256 / tar_bytes 绑定，无伴生 .sha256）
cd /home/wsl/chat/docker_tar
sha256sum <交付的 tar 文件>     # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i <交付的 tar 文件>
docker images --format '{{.Repository}}:{{.Tag}}' | grep 'guaardvark'
```

## 启动

```bash
docker run -d --name guaardvark-w006-test -p 127.0.0.1:15000:5000 guaardvark:3.5.2-w006
# 等 /api/health 就绪
curl --noproxy '*' -s http://127.0.0.1:15000/api/health
# {"disk_version":"3.5.2","index_loaded":true,"status":"ok","version":"3.5.2", ...}
```

- 容器看到的来源 IP 是 docker 网关（`172.17.0.1`，非本机），因此 auth_guard 的
  「本机免检 / 局域网放行」都不适用：`POST /api/code-execution/python` 不带 key 会得到
  `401 {"code":"api_key_required",...}`，而 `POST /api/swarm/launch` 返回 `200`。
- 不需要 `--privileged`、`--network host`、`--cap-add`、`--device`，也不挂载宿主目录或 docker.sock。

## 重跑 PoC（带抓包验证）

```bash
cd <本目录>
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh \
  poc/cve-2026-163464.py --target http://127.0.0.1:15000 --cve CVE-2026-163464 \
  --project . --capture-port 15000 --max-secs 180 --force --update-manifest
# 末行：REPRO_VERIFY: PASS
```

单独跑 PoC（不抓包）：

```bash
python3 poc/cve-2026-163464.py --target http://127.0.0.1:15000
# 末行：REPRO_VERDICT: PASS ...（环境变量 REPRO_NONCE 会写进 X-Repro-Nonce 头与提交的计划）
```

> 说明：Swarm sidecar 在 spawn agent 前有 `_spawn_freeze_guard_block_reason()` 内存闸门
> （`psutil.virtual_memory().available < 6.0 GiB` 时暂缓并每约 5 秒重试，日志
> `Swarm freeze-guard: withholding spawn`）。宿主可用内存低于 6.0 GiB 时任务会停在 pending/queued，
> PoC 会轮询等待；请在内存较空闲时验证，或给容器/宿主更多内存。

## 对照（修复版，非交付物）

```bash
# 同一镜像 + v3.6.0 的修复（三条路由加入 RUNS_CODE_PATHS）
docker run -d --name guaardvark-w006-ctrl -p 127.0.0.1:15002:5000 guaardvark:3.5.2-fixed-control
curl --noproxy '*' -s -o /dev/null -w '%{http_code}\n' -X POST \
  -H 'Content-Type: application/json' \
  -d '{"prompt":"hello","repo_path":"/srv/target-repo"}' \
  http://127.0.0.1:15002/api/swarm/launch      # 401 api_key_required；带 X-API-Key 时 200
```

对照镜像 `guaardvark:3.5.2-fixed-control`（digest `sha256:fbb2512a93b0...`，只在 `../guaardvark_3.5.2_work/`
的 `build/Dockerfile.control` 里重建，不属于交付物）。

## 交付目录结构

```
MANIFEST.json                       交付契约（镜像 digest、tar 绑定、CVE 条目、nonce、瘦身审计）
README.md                           本文件
REPORT-CVE-2026-163464.md           复现报告
poc/cve-2026-163464.py              PoC（单文件、标准库）
evidence/CVE-2026-163464.pcap       抓包证据（102 帧；MAP.tsv/SHA256SUMS 同目录）
docs/CVE-2026-163464-nvd-candidates.md   扩展检索候选文档
```

## 边界

详见 `REPORT-CVE-2026-163464.md` §7：Agent CLI 是确定性替身（无 Anthropic 凭据）；
`/api/swarm/merge`、`/api/swarm/cleanup` 未动态复现；扩展候选 CVE-2026-163465 被 `claim-cve`
判为 `QUEUE_SEED_CVE` 而跳过；关闭了官方安装里的 ML/媒体依赖与前端。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163464 | PASS | 102 | evidence/CVE-2026-163464.pcap | poc/cve-2026-163464.py | REPORT-CVE-2026-163464.md | unauthenticated POST /api/swarm/launch on Guaardvark 3.5.2 -> swarm swarm-20270101-061716-a6300d task record-a-maintenance-note; agent `claude --dangerously-skip-permissions` ran the plan's shell block as guaardvark and printed CVE-2026-163464-PWNED-UNAUTH-RV-93cd55c031fcd4aff1393900; protected /api/code-execution/python gave 401 without the key and 200 with it |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
