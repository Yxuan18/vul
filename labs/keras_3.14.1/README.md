# keras 3.14.1 —— 复现镜像 + CVE-2026-18339 复现交付

本目录是交付根目录。包含一个基于 PyPI `keras==3.14.1` 的最小可复现环境（`role=repro`，一个模拟
「不可信模型文件检视」的最小 HTTP 服务）与一条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-18339`（CWE-190，CVSS 3.1 **7.5 HIGH**）：`keras.saving.KerasFileEditor` 打开恶意构造的
  `.weights.h5` / `.keras` 文件时内存耗尽（DoS）。成因（`keras/src/saving/file_editor.py`）：
  1. **整数溢出**：`num_elems = int(np.prod(shape))` 在 numpy int64 上溢出（如 `shape=(2**31, 2**32)`
     → `-2**63`），`size_bytes = num_elems * dtype.itemsize` 变成负数，绕过 `size_bytes > MAX_BYTES
     (4 GiB)` 检查，随后 `value[()]` 仍按声明的 shape 去分配内存。3.15.0 改为 `math.prod(shape)`。
  2. **无解压比 / 文件大小约束**：`MAX_BYTES` 是 4 GiB，一个几十 KB 的 gzip 压缩 HDF5 文件声明
     1.2 GB 逻辑数据集即可通过检查并真实分配到 ~1.3 GB 峰值 RSS（实测）。
  3. **无累计内存预算**：上限按单个数据集检查；一个 125 KB 的文件里 3 个 1.2 GB 数据集（每个都
     ≤ 4 GiB）合计 ~3.4 GB，检视进程在内存受限下 `MemoryError` / 被 OOM 杀死。
  修复：3.15.0（`np.prod` → `math.prod`，另加 virtual dataset / SoftLink / ExternalLink 拒绝）。
  影响：检查不可信模型文件再加载的工具、CI、上传网关。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-18339.md`
- PoC：`poc/cve-2026-18339.py`（4 个样本文件 zlib+base64 内嵌，自包含）
- 证据：`evidence/CVE-2026-18339.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-18339-nvd-candidates.md`（NVD/CVE.org 关键词扩展检索）
- 镜像 tar：`keras_3.14.1.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-18339 | PASS | 82 | evidence/CVE-2026-18339.pcap | poc/cve-2026-18339.py | REPORT-CVE-2026-18339.md | keras 3.14.1 KerasFileEditor: 对照 good 文件 200 (peak 193.3 MB); overflow shape=(2**31,2**32) 经 np.prod int64 溢出绕过 4GiB 上限 -> ValueError: array is too big; `arr.size * arr.dtype.itemsize` is larger than the; 80762 字节的 mem_gb.weights.h5 使检视子进程峰值 RSS 1353.0 MB (200 ok); 124739 字节的 mem_multi.weights.h5 (3x1.2GB) -> peak 1351.7 MB / MemoryError: Unable to allocate 1.12 GiB for an array with shape (150000000,) and data type float64; fixed http=500 guard_hit=True error=ValueError: HDF5 dataset too large to load safely (73786976294838206464 bytes; limit is 4294967296). |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i keras_3.14.1.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':3.14.1$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `keras:3.14.1` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `python:3.12-slim`（经本机加速器 `docker.1ms.run` 拉取）。
- `pip install keras==3.14.1 scipy jax` —— keras 3 不绑后端，本镜像用 **numpy 后端**
  （`KERAS_BACKEND=numpy`，不装 tensorflow/torch）；`scipy` 与 `jax` 是 keras 3.14.x 的 numpy 后端
  自身的导入依赖（`keras/src/backend/numpy/nn.py` 直接 `import jax`、`linalg.py` 要 scipy）。
  镜像内实测 keras 3.14.1、Python 3.12、numpy 后端，服务进程用户 root。
- `/opt/app/server.py`：极简「不可信模型文件检视服务」（标准库 `http.server` + keras），模拟一类常见
  工具/CI：把调用方提交的 `.weights.h5` / `.keras` 文件交给 `keras.saving.KerasFileEditor(path)` 打开
  并返回权重结构。每个请求在**独立子进程**里跑 `/opt/app/inspect_worker.py`（真实 `KerasFileEditor`
  调用），因此单个请求的内存爆炸不会直接打死 HTTP 服务，且响应里带子进程的 `peak_rss_mb` /
  `returncode` / `signal`，可量化内存放大。
  - `GET /health` → `{"status":"ok","service":"keras-file-inspect","keras":"3.14.1","backend":"numpy","rlimit_mb":...}`
  - `POST /api/v1/files/summary` → body = 原始文件字节（`application/octet-stream`），`X-File-Name`
    头给文件名（`.weights.h5` / `.keras`）；文件写到临时目录后调用 `KerasFileEditor`。
    成功 200（`weights` = 权重路径→shape/dtype）；子进程异常 500；内存不足 507（`error` 含
    `MemoryError` / `Unable to allocate` 或子进程被信号 9 杀死时）。
  - `INSPECT_RLIMIT_MB` 环境变量（默认 0 = 不限制）：给检视子进程设 `RLIMIT_AS` 上限（MiB），
    用于在内存充足的宿主上**模拟/约束 OOM**。本交付验证时用 `-e INSPECT_RLIMIT_MB=3072`。
- 镜像默认 `APP_PORT=8080`，`CMD ["python3", "/opt/app/server.py"]`，`EXPOSE 8080`（无认证）。
- 构建材料（`Dockerfile`、`build.sh`、`server.py`、`inspect_worker.py`、`gen_payload.py`）不在交付
  目录，已归档到兄弟目录 `keras_3.14.1_build/docker/`（可重跑构建）。

## 启动与访问

镜像不需要任何额外配置或环境变量，默认即监听 `0.0.0.0:8080`、无认证。推荐启动（绑回环 + 内存上限）：

```bash
docker run -d --name keras18339-vuln -p 127.0.0.1:18431:8080 -e INSPECT_RLIMIT_MB=3072 "$IMG"
curl --noproxy '*' -sS http://127.0.0.1:18431/health
# {"status": "ok", "service": "keras-file-inspect", "keras": "3.14.1", "backend": "numpy", "rlimit_mb": 3072}
```

修复版对照（可选，不在交付镜像内）：用归档的 `Dockerfile` 以 `--build-arg KERAS_VERSION=3.15.0`
构建，标签自定（例如 `<prefix>/keras:3.15.0-fixed`），同样 `-p 127.0.0.1:<端口>:8080 -e INSPECT_RLIMIT_MB=3072`
启动：

```bash
docker run -d --name keras18339-fixed -p 127.0.0.1:18432:8080 -e INSPECT_RLIMIT_MB=3072 "$FIXED_IMG"
```

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
cd <交付目录>
KERAS_FIXED_TARGET=http://127.0.0.1:18432 bash <kit>/scripts/repro-verify.sh \
    poc/cve-2026-18339.py --target http://127.0.0.1:18431 --cve CVE-2026-18339 \
    --capture-filter "tcp port 18431 or tcp port 18432" --iface lo \
    --timeout 240 --project "$PWD" --update-manifest
# 末行应为 REPRO_VERIFY: PASS
```

手工最小复现（无 `KERAS_FIXED_TARGET` 时跳过对照 C2F）：

```bash
REPRO_NONCE=manual-nonce-18339 KERAS_FIXED_TARGET=http://127.0.0.1:18432 \
    python3 poc/cve-2026-18339.py --target http://127.0.0.1:18431
# 末行应为 REPRO_VERDICT: PASS ...
```

访问宿主机映射端口务必带 `--noproxy '*'`（或像 PoC 那样显式禁用代理）。

## 默认凭据

**无认证**——`server.py` 是复现靶，不带任何认证机制；漏洞的前提是应用把不可信的模型文件交给
`KerasFileEditor` 检视。

## 已知现象（非缺陷，避免误判镜像坏了）

1. **C3 的 1.2 GB 分配是真实的**：`mem_gb.weights.h5` 只有 ~80 KB（gzip 压缩的 chunk），
   检视子进程峰值 RSS 实测 ~1.35 GB 且返回 200 ok。若宿主内存紧张可用 `-e INSPECT_RLIMIT_MB=3072`
   （默认值 0 = 不限制），不影响判定。
2. **C4 在 `INSPECT_RLIMIT_MB=3072` 下返回 HTTP 507 `MemoryError`**：3 个 1.2 GB 数据集累计 ~3.4 GB
   超出子进程 RLIMIT_AS；若把 `INSPECT_RLIMIT_MB` 设为 0 且宿主有足够内存，则会真的分配到 ≥3 GB 并
   返回 200（PoC 两种结果都判通过，都是「无累计预算」的证据）。
3. **C2 的错误文本是 `ValueError: array is too big; ...`**（来自 numpy/h5py 分配器），不是 4 GiB 上限
   的 `HDF5 dataset too large to load safely`——这正是 `np.prod(shape)` int64 溢出绕过了上限；修复版
   (3.15.0) 同一文件会返回 `HDF5 dataset too large to load safely (73786976294838206464 bytes; limit is 4294967296)`。
4. **每次请求子进程都要重新 import keras/jax（~2-3 秒）**，PoC 单个请求 3~7 秒，属正常。
5. **镜像约 723 MB / tar 约 700 MB**：主要体积来自 `scipy` + `jaxlib`（numpy 后端依赖）。
6. **`GET /health` 以外路径 404**；`POST` 非上述路径 404。

## 安全声明（必读）

该镜像**默认无认证地暴露一个会把请求体当 `.weights.h5` 交给 `keras.saving.KerasFileEditor()` 打开的
HTTP 服务**，进程为 root，且任何能访问 8080 的客户端都可以向它提交几十 KB 的文件让检视子进程分配
GB 级内存（DoS）——这正是被复现的漏洞面。`docker run -P` 会把端口发布到宿主机所有接口。
**仅在隔离的本地实验网络使用，严禁暴露公网、办公网或任何不可信网络。** 用完及时
`docker rm -f keras18339-vuln`。

## 这个交付不展示什么（边界）

- 不覆盖真实应用的鉴权/限流/上传大小限制层：靶服务不做任何校验（这正是攻击面）；它只加了一道
  `INSPECT_RLIMIT_MB` 进程内存上限（可关），用来在内存充足的宿主上量化/约束 OOM。
- 不覆盖 `.keras`（zip 包）入口的打开路径（`KerasFileEditor` 对 `.keras` 会先 `zipfile` 解包再读 h5）；
  本 PoC 只走 `.weights.h5` 分支，两者的 `_extract_weights_from_store` 是同一段代码。
- 不覆盖 `keras.saving.load_model()` / `load_weights()` 等加载路径（公告说的是 KerasFileEditor 检视路径）。
- 3.15.0 只修了整数溢出（`np.prod`→`math.prod`）与 virtual dataset/链接拒绝；单数据集 4 GiB 上限与
  无累计预算在 3.15.0 仍存在（报告 §7 如实记录）。
- 内存限制（`RLIMIT_AS=3072 MiB`）是**用于模拟 OOM** 的环境约束，不是漏洞成立的前提；C3 的 ~1.35 GB
  分配是在该限制下真实发生的。
- 抓包在宿主 `lo` 上完成（容器端口绑 127.0.0.1），非容器内抓包；不含 TLS。

## 目录

- `MANIFEST.json` —— 交付契约（镜像 digest/tar、CVE 条目、nonce、PCAP sha256/帧数）
- `REPORT-CVE-2026-18339.md` —— 漏洞复现报告（结论/环境/步骤/证据/对照/边界）
- `poc/cve-2026-18339.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-18339.pcap` + `SHA256SUMS` + `MAP.tsv`
- `docs/CVE-2026-18339-nvd-candidates.md` —— 扩展检索候选文档
- `keras_3.14.1.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）
