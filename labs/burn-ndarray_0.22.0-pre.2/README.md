# burn-ndarray 0.22.0-pre.2 漏洞复现交付（CVE-2026-163733）

最小可复现环境：`burn-ndarray`（Rust Burn 框架的 ndarray 后端）0.22.0-pre.2 在反序列化
`TensorData` 时未校验 `bytes` 长度与 `shape` 元素数一致，ndarray 后端用未校验的
`ArrayD::from_shape_vec_unchecked` 建张量，恶意权重文件放大 `shape` 即可造成越界读写
（0.22.0-pre.3 修复）。逐条结论见 `REPORT-CVE-2026-163733.md`。

## 交付物

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / 外部 tar 的 sha256 与字节数 / 瘦身审计 / CVE 证据绑定） |
| `poc/cve-2026-163733.py` | 单文件可独立运行的 PoC（末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-163733.pcap` | 106 帧抓包（sha256 见 `evidence/SHA256SUMS`） |
| `REPORT-CVE-2026-163733.md` | 复现报告（前置条件、步骤、判定依据、边界） |
| `docs/CVE-2026-163733-nvd-candidates.md` | 扩展检索候选文档（通道/折叠结果；不含未复现候选文件） |

镜像 tar 不在交付目录内，由交付方放在外部 tar 目录（本轮为流水线共享的 `docker_tar/`），
文件名 `*.tar`，校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准（不要依赖 `.tar.sha256`）。
导入时自发现文件名：

```bash
docker load -i <外部 tar 目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':0.22.0-pre.2$' | head -1)
```

## 启动与验证

```bash
# -P 每次重新分配宿主端口，必须用 docker port 现查
docker run -dP --name burn-weight-repro "$IMG"
docker port burn-weight-repro 8080
curl -s --noproxy '*' "http://127.0.0.1:<宿主端口>/health"
# 期望: {"status":"alive","backend":"burn-ndarray","backend_version":"0.22.0-pre.2","nonce":""}

# 一键跑 PoC（对照 → 触发 → 修复对照）
REPRO_NONCE=demo-nonce-0001 python3 poc/cve-2026-163733.py --target "http://127.0.0.1:<宿主端口>"
# 期望末行: REPRO_VERDICT: PASS ...
```

- 容器内服务监听 8080（环境变量 `PORT` 可覆盖），以非 root 用户（uid 10001）运行。
- **无默认凭据 / 无认证**：接口不做鉴权，仅用于本地复现。
- 接口：
  - `GET /health`
  - `POST /load[?op=sum|select_add]` —— 受影响版本 `burn-ndarray 0.22.0-pre.2`
  - `POST /load/fixed[?op=sum|select_add]` —— 修复版本 `0.22.0-pre.3`（对照组，随镜像附带）
  - 请求体为 `TensorData` 的 serde JSON：`{"bytes":[u8,...],"shape":[usize,...],"dtype":"F32"}`
  - `op=sum`：对权重求和（越界读）；`op=select_add`：在声明 shape 的最后一个下标加 1.0（越界写）
  - 所有响应回显请求头 `X-Repro-Nonce`。

## 镜像瘦身审计

- profile：`repro-rebuild`（见 `MANIFEST.json` 的 `image.slimming`）
- before_bytes：853358399（`burn-weight:0.22.0-pre.2-before`，把 Rust 源码与两套 cargo target 树
  一起放进运行镜像的未瘦身基线）
- after_bytes：87851340（交付镜像，仅 2 个静态链接二进制 + `debian:bookworm-slim`）
- methods：`drop-cargo-target-trees`、`build-tree-and-sources-removed-from-runtime`、
  `static-glibc-binaries-runtime-only`、`slim-debian-bookworm-base`、`nonroot-user`

## 已知现象

- 畸形权重文件会让**单次请求的子进程**崩溃（`HTTP 500 {"status":"worker_crashed","signal":11}`），
  这是漏洞现象本身；HTTP 监听进程仍存活。每次 `/load` 都是独立子进程，所以可以连续测试。
- 修复版本端点（`/load/fixed`）对畸形文件返回 `HTTP 500 {"status":"worker_error",...}`
  并在 `worker_output.error` 里写明 `Shape ... is invalid for input of size 4 bytes`，
  这是**预期行为**（反序列化阶段拒绝）。
- 抓包注意：在 WSL2 上 `dumpcap` 打印 `Capturing on` 后约 1 秒才真正开始收包，抓包刚启动就发请求
  会抓到 0 帧（PoC 已内置 2 秒等待，非漏洞相关）。
- 报告/文档里的宿主机端口每次重建都会变，以 `docker port` 为准。

## 安全声明

- 镜像内服务**无认证**、会按请求崩溃子进程，仅用于本地隔离复现；**严禁暴露到公网或不可信网络**。
  `docker run -P` 默认发布到宿主所有接口，请只在受控主机上运行，必要时改用 `-p 127.0.0.1:<端口>:8080`。
- 容器以非 root 用户运行，不需要 `--privileged` / `--cap-add` / `--device`。

## 边界（这个环境不展示什么）

- 不是完整的 Burn 训练/推理框架，只承载 “serde 反序列化 `TensorData` → ndarray 后端建张量”
  这一条路径；未含 Burn `.mpk` / burnpack 文件 recorder 的封装格式。
- 未覆盖量化张量（`DType::QFloat`）路径；未演示越界写之后的具体利用后果（RCE 等）。
- 镜像内的 `/load/fixed`（0.22.0-pre.3）只是修复对照，不属于受影响版本。
- 二进制在构建宿主用 Rust 1.100.1 静态链接生成（构建期镜像加速器不可用、容器内无法访问
  rust-lang.org），源码与 Cargo.lock 已随构建材料归档在 `<项目>_build/docker/`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163733 | PASS | 106 | evidence/CVE-2026-163733.pcap | poc/cve-2026-163733.py | REPORT-CVE-2026-163733.md | burn-ndarray 0.22.0-pre.2 accepted a 4-byte TensorData declaring shape [50000000]/[1,50000000] and the worker died with SIGSEGV (signal 11) on sum (OOB read) and select_add (OOB write); shape [16000] was accepted silently; patched 0.22.0-pre.3 rejected the same files with 'is invalid for input of size'; control valid weights sum=10 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
