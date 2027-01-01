# bincode-next 3.2.1 漏洞复现交付

最小可复现环境：Rust crate `bincode-next` ≤ 3.2.1 在 `HashMap` / `HashSet` 的
`Decode` / `BorrowDecode` 实现里把反序列化得到的元素个数直接传给
`with_capacity_and_hasher(len, ..)`（默认 `config::standard()` 是 `NoLimit`，长度不被限制），
攻击者给一个 9 字节的 `usize::MAX` 长度前缀就会让解码 panic（`Hash table capacity overflow`），
或给超大长度导致巨量预分配失败 abort —— 后者在单进程应用里直接终止进程（CWE-789）。
逐条结论与边界见 `REPORT-CVE-2026-163685.md`。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163685 | PASS | 196 | evidence/CVE-2026-163685.pcap | poc/cve-2026-163685.py | REPORT-CVE-2026-163685.md | bincode-next 3.2.1: usize::MAX length (9-byte varint) makes HashMap/HashSet decode+borrow workers abort with SIGABRT 'Hash table capacity overflow' (4/4 paths); huge length (map 2^28 / set 2^30) -> 'memory allocation of ... failed' SIGABRT (4/4); patched build 0dfee511 returns UnexpectedEnd without crash (4/4); in-process decode aborts the server process and /health becomes unreachable; valid payload control decoded 2 entries |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付物

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / 外部 tar 的 sha256 与字节数 / 瘦身审计 / CVE 证据绑定） |
| `poc/cve-2026-163685.py` | 单文件可独立运行的 PoC（末行 `REPRO_VERDICT: PASS ...`） |
| `evidence/CVE-2026-163685.pcap` | 196 帧抓包（sha256 见 `evidence/SHA256SUMS` 与 `evidence/MAP.tsv`） |
| `REPORT-CVE-2026-163685.md` | 复现报告（前置条件、步骤、判定依据、边界） |
| `docs/CVE-2026-163685-nvd-candidates.md` | 扩展检索候选文档（本次无同产品候选，见正文） |

镜像 tar 不在交付目录内，放在外部 tar 目录（本轮为流水线共享的 `docker_tar/`），
文件名 `*.tar`，校验和以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准（不要依赖 `.tar.sha256`）。
导入时自发现文件名：

```bash
docker load -i <外部 tar 目录>/*.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.2.1$' | head -1)
```

## 启动与验证

```bash
# -P 每次（重新）启动都会重新分配宿主端口，必须用 docker port 现查
docker run -dP --name bincode-hash-repro "$IMG"
docker port bincode-hash-repro 8080
curl -s --noproxy '*' "http://127.0.0.1:<宿主端口>/health"
# 期望: {"status":"alive","service":"bincode-hash-server","bincode_next":"3.2.1","pid":1,...}

# 一键跑 PoC（对照 → 触发 → 修复对照 → 进程内触发）
REPRO_NONCE=demo-nonce-0001 python3 poc/cve-2026-163685.py --target "http://127.0.0.1:<宿主端口>"
# 期望末行: REPRO_VERDICT: PASS ...
```

- 容器内服务监听 8080（环境变量 `PORT` 可覆盖），以非 root 用户（uid 10001）运行。
- **没有默认凭据 / 不做任何认证**：接口仅用于本地漏洞复现。
- 接口（所有响应回显请求头 `X-Repro-Nonce`）：
  - `GET /health` —— 存活检查 + 版本
  - `POST /decode?kind=hashmap|hashset&mode=decode|borrow` —— 用 `bincode-next 3.2.1`
    解码请求体；默认在子进程 worker 中解码，worker 崩溃时返回 HTTP 500 +
    `worker:"crashed", signal:<n>, stderr_tail`；加 `&exec=inproc` 则在服务进程内解码
    （无 catch_unwind，会直接打死整个进程）
  - `POST /decode/fixed?kind=...&mode=...` —— 同一份源码但在上游修复提交
    `0dfee511` 的 bincode-next 上构建的对照二进制（`/opt/bincode-hash/bincode-hash-server-fixed`）
  - 载荷：`config::standard()` 编码；`kind=hashmap` 对应 `HashMap<(u64,u64),u64>`，
    `kind=hashset` 对应 `HashSet<(u64,u64)>`
- **PoC 会杀死容器**（最后一步是进程内触发），重跑前需要 `docker start bincode-hash-repro`
  并重新用 `docker port` 取端口（端口每次重启用都会变）。

## 镜像瘦身审计

- profile：`repro-rebuild`（见 `MANIFEST.json` 的 `image.slimming`）
- before_bytes：112003443（未瘦身基线 `bincode-hash:3.2.1-before`：同样的运行内容加上
  Rust 源码、补丁版 bincode-next 源码与 cargo target 树）
- after_bytes：81148081（交付镜像 = `debian:bookworm-slim` + 2 个静态链接二进制，非 root 用户）
- methods：`host-built-static-glibc-binaries`、`drop-cargo-target-trees`、
  `sources-removed-from-runtime`、`slim-debian-bookworm-slim-base`、`nonroot-user`
- 两个二进制在宿主上用 Rust 1.100.1 静态链接 glibc 编译（`-C target-feature=+crt-static`），
  运行镜像只需要 slim 底座。

## 已知现象

- **重跑 PoC 前必须重启容器**：`exec=inproc` 那一步会让服务进程 abort、容器退出（这是漏洞现象本身），
  之后再跑 `/health` 会得到 `Connection reset by peer`。
- 用默认 `docker run -dP` 每次重启端口都会变，端口不要写死。
- 本机只有 7.6 GiB 内存时，`2^28`（HashMap，约 12.5 GiB）/ `2^30`（HashSet，约 18 GiB）
  的预分配会立刻失败并 abort；内存更大的宿主上同一长度可能能分配成功（随后返回 `UnexpectedEnd`），
  这属于宿主内存差异，不是复现失败。
- 修复对照用的是上游 fix commit 的源码（crates.io 尚未发布 3.2.2），不是发布包；该提交的
  `Cargo.toml` 版本号仍写着 3.2.1，二进制里的版本串标成 `3.2.1+fix-0dfee51`。
- 抓包时如果发现 `evidence/*.pcap` 只有几十帧或 0 帧，说明抓包被截断了（本机验证期间
  `dumpcap -i any` 偶发抓不到包），按 `REPORT` §4 的手工 `capture-pcap.sh start/stop` 流程重抓即可。

## 安全声明

- 服务无认证、可被任意请求打死，**只允许在隔离的本地环境里使用**；`-P` 会把端口发布到宿主所有接口，
  严禁暴露到公网或不可信网络。
- 不要把这个镜像当作生产服务模板；它只为复现 CVE-2026-163685 而存在。

## 这个环境不展示什么（边界）

- 只覆盖公告指出的 `HashMap` / `HashSet` × `Decode` / `BorrowDecode` 四条解码路径，
  没有测 `Vec` / `Box<[T]>` / `BTreeMap` 等其它容器。
- 进程内触发用的是 `panic = "abort"` 的 release 构建；宿主若用默认 `unwind` 且在某线程里解码，
  panic 只会终止那个线程/任务，进程是否退出取决于宿主实现。
- 没有测 crates.io 上未发布的 3.2.2 发布包（用 fix commit 源码代替），也没有在加内存限制的容器里
  复测 OOM 型杀进程。
