# fastavro 1.15.0 漏洞复现交付（CVE-2026-163770）

最小可复现环境：Python Avro 库 `fastavro` 1.15.0 的 `read_array()`（`fastavro/_read.pyx`）无条件信任
Avro 数据里的 64 位数组块计数；当数组项本身不占用输入字节（如 `"null"`，或只含这种字段的 record）时，
`reader()` / `schemaless_reader()` 会按块计数循环把条目追加进列表，几百字节的载荷即可让进程内存耗尽
（拒绝服务）。fastavro 1.16.0 增加了零字节数组项上限（`FASTAVRO_MAX_ZERO_BYTE_ITEMS`，默认 10,000,000）
并抛 `ValueError`。逐条结论见 `REPORT-CVE-2026-163770.md`。

## 交付物

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / 外部 tar 的 sha256 与字节数 / 瘦身审计 / CVE 证据绑定） |
| `poc/cve-2026-163770.py` | 单文件可独立运行的 PoC（末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-163770.pcap` | 93 帧抓包（sha256 见 `evidence/SHA256SUMS`，nonce 见 `MANIFEST.json`） |
| `REPORT-CVE-2026-163770.md` | 复现报告（前置条件、步骤、判定依据、边界） |
| `docs/CVE-2026-163770-nvd-candidates.md` | 扩展检索候选文档 |

镜像 tar 不在交付目录内，由交付方放在外部 tar 目录（本轮为流水线共享的 `docker_tar/`），
校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准（不要依赖 `.tar.sha256`）。导入时自发现文件名：

```bash
docker load -i <外部 tar 目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':1.15.0$' | head -1)
```

## 启动与验证

```bash
# -P 每次重新分配宿主端口，必须用 docker port 现查
docker run -dP --name fastavro-repro "$IMG"
PORT=$(docker port fastavro-repro 8080 | head -1 | sed 's/.*://')
curl -s --noproxy '*' "http://127.0.0.1:${PORT}/health"
# 期望: {"status":"alive","service":"fastavro-ocf-reader-repro","backends":{"vuln":"1.15.0","fixed":"1.16.0"},"memory_limit_mb":512,...}

# 一键跑 PoC（对照 → 触发 → 修复对照；约 15 秒，含两次有界的内存耗尽）
REPRO_NONCE=demo-nonce-0001 python3 poc/cve-2026-163770.py --target "http://127.0.0.1:${PORT}"
# 期望末行: REPRO_VERDICT: PASS ...
```

- 容器内服务监听 8080（环境变量 `PORT` 可覆盖），以非 root 用户（uid 10001）运行。
- **无默认凭据 / 无认证**：接口不做鉴权，仅用于本地复现。
- 接口（所有响应回显请求头 `X-Repro-Nonce`）：
  - `GET /health` —— 两个后端版本与子进程内存上限
  - `POST /reader` —— 请求体为原始 Avro OCF 字节，用 fastavro **1.15.0**（受影响）`reader()` 解码
  - `POST /reader/fixed` —— 同一字节用 fastavro **1.16.0**（修复对照）解码
  - `POST /schemaless` / `POST /schemaless/fixed` —— 请求体 `{"schema": ..., "data_b64": ...}`，
    分别用 1.15.0 / 1.16.0 调 `schemaless_reader()`
- 每次解码在子进程里执行，子进程设 `RLIMIT_AS`（`FASTAVRO_MEMORY_LIMIT_MB`，默认 512）与超时
  （`FASTAVRO_DECODE_TIMEOUT_SECS`，默认 30），返回 `status` / `error_type` / `maxrss_kb` / `elapsed_ms`。

## 镜像瘦身审计

- profile：`repro-rebuild`（见 `MANIFEST.json` 的 `image.slimming`）
- before_bytes：184974824（单阶段基线 `:1.15.0-before`：保留 pip 缓存、wheel 与两份上游 sdist 源码树；
  见外部交付说明/构建材料归档）
- after_bytes：148454524（交付镜像）
- methods：`multi-stage-build`、`slim-python312-slim-base`、`pip-no-cache-dir`、
  `drop-sdist-sources-wheels-and-pip-cache`、`pycache-disabled`、
  `set-permissions-in-builder-to-avoid-overlay2-copy-up`

## 已知现象

- 对 `/reader` 或 `/schemaless` 发送块计数为 10^12 的零字节项数组时，**这次请求的解码子进程**会以
  `status: "memory_exhausted"`（`MemoryError`）+ 约 477 MB 峰值 RSS 结束，耗时约 3–8 秒（取决于机器）。
  这是漏洞现象本身；HTTP 服务进程仍在运行，可以连续测试。
- 修复版端点（`/reader/fixed`、`/schemaless/fixed`）对同一载荷返回 `status: "error"` +
  `ValueError: Cannot read 1000000000000 array items that take no bytes in the data, the limit for one datum is 10000000...`，
  这是**预期行为**。
- 每个解码子进程都有 `RLIMIT_AS=512 MB`，所以恶意载荷只会让该子进程抛 `MemoryError`，不会 OOM-kill 容器。
  真实部署没有这个限制，同一循环会继续增长直到进程被 OOM kill——观测到的 477 MB 只是下界。
- 抓包注意：WSL2 上 `dumpcap` 启动后约 1 秒才真正开始收包；一体化验证（`repro-verify.sh --capture-port`）
  的抓包窗口覆盖整个 PoC 运行（~16 秒），不受影响。
- 报告/文档里的宿主端口每次重建都会变，以 `docker port` 为准。
- `evidence/MAP.tsv` 的 `nonce` 列是抓包工具自己的标签 nonce，与 `MANIFEST.json` 登记、PCAP 内可检索的
  PoC nonce 不同，属工具设计。

## 安全声明

- 镜像内服务**无认证**、会按请求耗尽子进程内存（有界），仅用于本地隔离复现；**严禁暴露到公网或不可信网络**。
  `docker run -P` 默认发布到宿主所有接口，请只在受控主机上运行，必要时改用 `-p 127.0.0.1:<端口>:8080`。
- 容器以非 root 用户运行，不需要 `--privileged` / `--cap-add` / `--device` / `--network host`。

## 边界（这个环境不展示什么）

- 不是完整的 fastavro 应用，只承载「不可信 Avro OCF / schemaless 数据 → `reader()` / `schemaless_reader()`
  → `read_array()`」这一条路径；不包含任何真实宿主应用的鉴权/业务层。
- 未演示**无内存限制**时的完整 OOM（见上）；未覆盖压缩 codec（deflate/snappy/zstandard 等）OCF 变体；
  未单独复现 `skip_array()`/`skip_map()` 零字节项路径（1.16.0 一并修复）。
- 镜像内的 `/reader/fixed`、`/schemaless/fixed`（fastavro 1.16.0）只是修复对照，不属于受影响版本。
- 构建材料（Dockerfile、server.py、worker.py、wheel、sdist）已随构建归档放在交付目录外的
  `<项目>_build/`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163770 | PASS | 93 | evidence/CVE-2026-163770.pcap | poc/cve-2026-163770.py | REPORT-CVE-2026-163770.md | fastavro 1.15.0 reader() on a 178-byte OCF declaring array block_count=10^12 of 'null' items raised MemoryError at 476728 KB peak RSS in 3855 ms (6-byte schemaless array: 475548 KB); patched 1.16.0 rejected both with ValueError 'Cannot read 1000000000000 array items that take no bytes ... limit ... 10000000' at 24164 KB; valid 3-item array decoded on both (24196 KB) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
