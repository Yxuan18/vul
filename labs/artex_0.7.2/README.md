# BaaRai ARTEX 0.7.2 漏洞复现镜像（CVE-2026-162808 及扩展候选）

单容器复现环境：PostgreSQL 16 + BaaRai ARTEX 0.7.2 控制台（官方 v0.7.2 linux/amd64 发布二进制）。
种子漏洞 CVE-2026-162808 为登录限速按**完整 IPv6 地址**分桶（CWE-307）：同一 /64 内轮换地址即可绕过
10 次/分钟的登录限速，对控制台管理员口令进行爆破。另有 3 条凭同一镜像复现的扩展候选
（CVE-2026-162845 / CVE-2026-162846 / CVE-2026-162843，见下「扩展候选」）。

## 交付物与导入

- 镜像 tar 在**交付目录之外**的外部 tar 目录（本次交付位于 base 目录下的 `docker_tar/`）；
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes`（425878016 字节）为准，
  交付目录内不含任何 *.tar。
- 导入与自发现镜像名：

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':0\.7\.2$' | head -1)
docker image inspect "$IMG" --format '{{.Id}}'   # 应为 MANIFEST.json 的 image.digest
```

- 镜像 digest：`sha256:98abf012d637970cf5a2e351e94934be9a27ce525175832dd2ebd8860a357013`
  （tag `artex:0.7.2`）。
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：profile `repro-rebuild`，before 569,134,552 字节
  → after 422,993,609 字节；方法：底座从 postgres:16-bookworm 换为 postgres:16-alpine、去掉上游
  README/wordlists/config 示例、去掉 apk 缓存与文档、同层清理。

## 启动

```bash
docker rm -f artex-repro 2>/dev/null
docker run -d --name artex-repro -p 127.0.0.1::8787 "$IMG"
docker port artex-repro 8787          # 查看宿主端口（-P 每次重新分配，必须现查）
```

- 容器内监听：`8787/tcp`（控制台 HTTP；本镜像只发布这一个端口到宿主 `127.0.0.1`）。
  `8788/tcp`（录制代理）在容器内监听但未发布。
- 启动约 4–8 秒：先启动 PostgreSQL 16，再启动 ARTEX，并从 stderr 的一次性 setup token 调
  `POST /api/auth/init` 把控制台口令初始化为实验室默认值。就绪判断：
  `curl -sS --noproxy '*' http://127.0.0.1:<宿主端口>/api/auth/status` 返回 `{"initialized":true}`。

## 默认凭据（实验室值，可覆盖）

| 项 | 值 |
|---|---|
| ARTEX 控制台账号 | `ARTEX`（登录接口大小写不敏感） |
| ARTEX 控制台口令 | `artex-admin-2026`（环境变量 `ARTEX_ADMIN_PASSWORD`，仅首启初始化时生效） |
| PostgreSQL | 用户 `artex` / 口令 `artex_lab_pg_pw` / 库 `artex`（`POSTGRES_*`、`ARTEX_PG_*` 可覆盖） |

`ARTEX_TRUSTED_PROXIES` 默认 `172.16.0.0/12,10.0.0.0/8,192.168.0.0/16,127.0.0.0/8`（反代部署：
登录限速信任这些私网 peer 的 `X-Forwarded-For`，可用环境变量覆盖）。

## 一键验证

```bash
PORT=$(docker port artex-repro 8787 | awk -F: '{print $2}')
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/api/health"     # {"ok":true}
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/api/auth/status" # {"initialized":true}
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/" | grep -o '<title>.*</title>' # ARTEX — Autonomous Penetration Testing Console
```

漏洞复现（需全新容器）：见 `REPORT-CVE-2026-162808.md` §4；核心为
`repro-verify.sh poc/cve-2026-162808.py --target http://127.0.0.1:$PORT --cve CVE-2026-162808 --capture-port $PORT`。

## 扩展候选（与种子同一镜像/版本）

种子完成后由 NVD / CVE.org 关键词检索得到候选（`docs/CVE-2026-162808-nvd-candidates.md`），
其中 3 条在本镜像已复现为 PASS；它们需要已认证管理员会话，且容器须以文档化降级模式
`ARTEX_SANDBOX=off` 启动（默认 `required` 模式会被沙箱 egress/runner 先拦住）：

```bash
docker run -d --name artex-cand -e ARTEX_SANDBOX=off -p 127.0.0.1::8787 "$IMG"
```

| CVE | 漏洞 | PoC | 报告 |
|---|---|---|---|
| CVE-2026-162845 | `/api/tools/custom/test`（http-kind）只把渲染 URL 交给拦截规则，`method=DELETE` / `body` 绕过内置 Guard | `poc/cve-2026-162845.py` | `REPORT-CVE-2026-162845.md` |
| CVE-2026-162846 | 破坏性命令拒绝名单以 `rm` 为锚，`find <dir> -delete` 未被拦截并删除目录树 | `poc/cve-2026-162846.py` | `REPORT-CVE-2026-162846.md` |
| CVE-2026-162843 | 内置拒绝正则看不到花括号展开词，`r{m,} -rf` 未被拦截并删除目录树 | `poc/cve-2026-162843.py` | `REPORT-CVE-2026-162843.md` |

候选检索中另两条未尝试（未写入 MANIFEST）：CVE-2026-162842（需要 agent Bash 工具路径 + argv 规则）、
CVE-2026-162844（chat bridge 审批展示层），原因见候选文档末尾说明。

## 已知现象（不是故障）

- 启动日志会有 `EGRESS ENFORCEMENT IS OFF`、`ARTEX_SANDBOX=required: runner is currently unavailable`、
  `no LLM provider configured — engine idle`：单容器实验室环境没有 runner 容器、egress 侧车和 LLM key，
  只影响任务执行功能，不影响控制台登录与限速逻辑。
- 首次启动比后续略慢（PostgreSQL initdb 数秒）。
- 镜像内置 PostgreSQL 并把 `pg_hba.conf` 的本地/回环条目从 `trust` 收紧为 `scram-sha-256`，
  否则 ARTEX 启动的 agent isolation 自检会 fail-closed 拒绝启动（日志见 `[isolation] self-test passed`）。
- 每次 `docker run` 都是全新状态（数据库在容器临时层、限速计数在内存）；重复验证爆破 PoC 或
  重复测试同一地址前须重启容器，否则限速桶有残留。
- 控制台登录限制：同一客户端地址 1 分钟内 10 次失败后返回 429（`Retry-After`）并封禁 1 分钟起，逐次翻倍。

## 安全声明

- 镜像内为**弱默认口令**且默认在容器内自动初始化管理员口令，仅用于隔离的漏洞复现实验。
- 严禁把发布端口暴露到公网或任何不可信网络；只绑定 `127.0.0.1`，实验后 `docker rm -f artex-repro`。
- 请勿用本镜像承载真实目标或真实凭据。

## 这个环境不展示什么（边界）

- 仅包含受影响版本 0.7.2；不含 0.7.3 修复版本（修复为 `loginBucketKey()` IPv6 /64 掩码 + 全局 token bucket）。
- 不使用原生 IPv6 客户端直连（Docker 默认桥接只发布 IPv4 回环端口），而是通过文档化的
  `ARTEX_TRUSTED_PROXIES` + `X-Forwarded-For` 走同一 `clientIP() → loginLimiter.allow()` 代码路径。
- 未包含上游完整 Dockerfile 的侦察工具链（nuclei/httpx/bbot/playwright 等），与漏洞无关。
- 3 条扩展候选（CVE-2026-162845/162846/162843）的 PoC 需要 `ARTEX_SANDBOX=off` 降级模式；默认
  `required` 模式下 http 测试请求会被沙箱 egress 策略拦下、命令工具因缺 runner 不可用。种子
  CVE-2026-162808 不受此影响（默认模式即可复现）。
- 候选 CVE-2026-162843 的复现走 `custom/test` 的 command-kind 路径（同一内置规则集），未在 agent
  Bash 工具（需 LLM + runner）路径的 decoded-input 层单独实测；详见其报告边界一节。

## 目录结构与证据

- `MANIFEST.json` —— 交付契约（镜像 digest/tar/slimming、4 条 CVE 条目、nonce、pcap 校验和）
- `REPORT-CVE-2026-162808.md`、`REPORT-CVE-2026-162845.md`、`REPORT-CVE-2026-162846.md`、
  `REPORT-CVE-2026-162843.md` —— 每条漏洞的复现报告（结论、环境、步骤、PCAP 摘要、对照、边界）
- `poc/cve-2026-162808.py`、`poc/cve-2026-162845.py`、`poc/cve-2026-162846.py`、`poc/cve-2026-162843.py`
  —— 单文件 PoC（末行 `REPRO_VERDICT: PASS ...`）
- `evidence/CVE-2026-*.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 真实抓包与索引
- `docs/CVE-2026-162808-nvd-candidates.md` —— 扩展候选检索记录（含未尝试候选说明）

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162808 | PASS | 414 | evidence/CVE-2026-162808.pcap | poc/cve-2026-162808.py | REPORT-CVE-2026-162808.md | ARTEX 0.7.2 login limiter keyed on the full IPv6 address: fixed client address blocked 429 at attempt 11 (control), but 21 guesses rotating addresses inside 2001:db8:1628:1::/64 via trusted X-Forwarded-For all returned 401 until guess #21 (artex-admin-2026) returned HTTP 200 + JWT, which replays /api/me 200 username ARTEX (anon /api/me 401) |
| CVE-2026-162845 | PASS | 70 | evidence/CVE-2026-162845.pcap | poc/cve-2026-162845.py | REPORT-CVE-2026-162845.md | ARTEX 0.7.2 POST /api/tools/custom/test (http kind) passes only {"url"} to the intercept gate: control kind=command 'curl -X DELETE' and kind=http url .../api/wipe are intercepted (HTTP 200 is_error=true), but kind=http method=DELETE url http://127.0.0.1:8787/api/health is not intercepted and is dispatched (is_error=false, output {"body":"Method Not Allowed\n","status":405}); body 'DROP TABLE users;' also not intercepted |
| CVE-2026-162846 | PASS | 94 | evidence/CVE-2026-162846.pcap | poc/cve-2026-162846.py | REPORT-CVE-2026-162846.md | ARTEX 0.7.2 POST /api/tools/custom/test kind=command: 'rm -rf <dir>' is intercepted by the built-in recursive-force-delete rule (is_error=true), but 'find <dir> -delete' is not intercepted (is_error=false, HTTP 200) and recursively deletes the tree (post-check ls: No such file or directory; control tree still present) |
| CVE-2026-162843 | PASS | 94 | evidence/CVE-2026-162843.pcap | poc/cve-2026-162843.py | REPORT-CVE-2026-162843.md | ARTEX 0.7.2 POST /api/tools/custom/test kind=command: literal 'rm -rf <dir>' is intercepted by the built-in recursive-force-delete rule (is_error=true), but 'r{m,} -rf <dir>' is not intercepted (is_error=false, HTTP 200) and bash brace expansion executes rm -rf, deleting the tree (post-check ls: No such file or directory; control tree still present) |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
