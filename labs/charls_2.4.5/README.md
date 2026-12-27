# CharLS 2.4.5 —— CVE-2026-160089 复现交付

本目录是交付根目录，针对 Team CharLS（github.com/team-charls/charls）1.0–2.4.5 的
`jls_codec_factory::create_codec()` 在 sample-interleaved 扫描 + 非默认 RESET 值时选错单分量
codec，导致 JPEG-LS 解码堆越界读/堆内存作为像素数据泄漏（CVE-2026-160089，CVSS 3.1 7.5 HIGH /
4.0 8.7，CWE-125）的库级复现。

## 漏洞摘要

- 2.4.5 的 `src/jpegls.cpp:143` 仅在 `preset_coding_parameters.reset_value == default_reset_value`
  （64）时调用 `try_create_optimized_codec()` 按采样交织模式选择 `triplet<uint8_t>` / `quad<uint8_t>`
  codec；RESET 为其他值时落入 148–158 行兜底分支，对 3 分量 sample-interleaved 扫描仍构造
  `default_traits<uint8_t, uint8_t>`（单分量）codec。
- `src/scan.h:549-592` 的 `decode_lines()` 按单分量分配行缓冲：`1 * (width+4) * 2` 字节
  （64x1 图像为 136 字节）；`src/process_line.h:350-382` 的 `decode_transform()` 仍按 3 分量
  triplets 读取 64 个 triplet（192 字节），从第二行起读出 125 字节堆越界数据并写入调用方像素缓冲，
  `decode()` 返回成功（信息泄漏，CWE-125）。
- 2.4.6 在 `create_codec()` 中按 `interleave_mode::sample` 选择 `triplet`/`quad` codec 修复
  （commit `fb40d6ac021f86f1dc6151fcbc8a3993b54b3e0a`，GHSA-2c27-3j98-j5g9）。
- 触发文件为 55 字节：SOF55（64x1、3 分量、8 bit）+ LSE（RESET=63）+ SOS（3 分量、ILV=sample）
  + 3 字节扫描数据 + EOI。

## 交付内容

- 复现镜像：`charls:2.4.5-day056`（role=repro，多阶段构建：`debian:trixie` 编译 →
  `debian:trixie-slim` 运行；内置 CharLS 2.4.5 ASan/release 解码器、2.4.6 ASan 对照解码器与
  最小 HTTP 包装服务），digest 与 tar 校验和见 `MANIFEST.json`。
- PoC：`poc/cve-2026-160089.py`
- 报告：`REPORT-CVE-2026-160089.md`
- 证据：`evidence/CVE-2026-160089.pcap`（70 帧）、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-160089-nvd-candidates.md`

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160089 | PASS | 70 | evidence/CVE-2026-160089.pcap | poc/cve-2026-160089.py | REPORT-CVE-2026-160089.md | CharLS 2.4.5 (image) POST /decode 55B JPEG-LS (SOF 64x1x3 8-bit, LSE RESET=63, ILV=sample) -> ASan heap-buffer-overflow READ of size 1 in transform_line/decode_transform/decode_lines on 136-byte line buffer (rc=1); controls: fixed 2.4.6 ASan same file rc=0 192 zero bytes, benign 40B default-RESET file on 2.4.5 ASan rc=0 192 zero bytes; 2.4.5 release decode returns rc=0 192 bytes with first 67 zero and 4 non-zero heap bytes in over-read tail (e.g. offset 67=0x21, control release all zero) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入与运行

外部 tar 位于交付目录之外的 `docker_tar/` 目录（**不在本交付目录内**），按 `MANIFEST.json` 的
`tar_sha256` / `tar_bytes` 校验：

```bash
docker load -i /home/wsl/chat/docker_tar/charls_2.4.5_day056.tar
docker run -d --name charls-day056 --publish 127.0.0.1::8080 charls:2.4.5-day056
PORT=$(docker port charls-day056 8080/tcp | head -1 | sed 's/.*://')
echo "http://127.0.0.1:${PORT}"
```

容器内只有一个 HTTP 服务（8080），把请求体交给三个解码子程序之一：

| `ver` 参数 | 子程序 | CharLS 版本 / 构建 | 用途 |
|---|---|---|---|
| `245-asan` | `/app/decoder_245_asan` | 2.4.5 + AddressSanitizer | 主触发与良性对照 |
| `245-release` | `/app/decoder_245_release` | 2.4.5 普通 -O2 | 信息泄漏演示 |
| `246-asan` | `/app/decoder_246_asan` | 2.4.6 + AddressSanitizer（修复版） | 同文件修复对照 |

端点：

- `GET /healthz?nonce=<n>` → `{"ok":true,"service":"charls-jpegls-repro","versions":[...]}`（回显 nonce）
- `POST /decode?ver=245-asan|245-release|246-asan&nonce=<n>`（请求体 = JPEG-LS 文件）→ JSON 返回
  `exit_code` / `asan_error` / `asan_heap_overread` / `asan_error_line` / `asan_summary` /
  `result_line` / `pixels_hex` / `decoded_bytes` / `nonce` 等字段（服务回显 `X-Repro-Nonce` 响应头）。

一键验证：

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
# 推荐：一体化抓包 + nonce + PCAP 归档 + 回写 MANIFEST（需自选/自备抓包端口）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160089.py \
  --target "http://127.0.0.1:${PORT}" --cve CVE-2026-160089 \
  --capture-port "${PORT}" --project . --update-manifest

# 或手工运行 PoC
REPRO_NONCE=LOCALNONCE python3 poc/cve-2026-160089.py --target "http://127.0.0.1:${PORT}"
# 末行应为：REPRO_VERDICT: PASS ...
```

预期：`245-asan` + 55 字节恶意文件 → `AddressSanitizer: heap-buffer-overflow`、`READ of size 1`、
`136-byte region`、exit=1；`246-asan` 同文件与 `245-asan` 40 字节良性文件均 exit=0、192 字节全 0；
`245-release` + 恶意文件 exit=0 返回 192 字节像素，前 67 字节为 0、其后出现越界读到的非零堆字节
（良性对照全 0）。

## 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- `before_bytes`: 446593578（`debian:trixie` 单阶段基线：g++/make、两套源码树、构建产物全保留）
- `after_bytes`: 101536244（`debian:trixie-slim` + 仅 4 个二进制 + `libasan8/libstdc++6/libgcc-s1`）
- `methods`: multi-stage-build, slim-base, strip-release-and-service-binaries, drop-source-tree-and-toolchain, cleanup-apt-lists
- `verified_digest`: 与 `MANIFEST.json` 的 `image.digest` 一致；瘦身镜像重新运行 `repro-verify.sh` 与
  抓包验证后写入。

## 扩展检索（单跳）

- 关键词 `charls`（来源 `cpe`），通道 `api+cveorg`，命中 1（仅种子自身）、候选 0、selected 0；
  无候选进入复现，也没有未尝试/被跳过的候选 ID。详见 `docs/CVE-2026-160089-nvd-candidates.md`。
- `warnings`：使用 CVE.org 种子详情补全 CPE；NVD 网页搜索未解析出 CVE 链接，降级 NVD API
  keywordSearch（`source_errors.nvd-web`）。属于检索通道回退，不是候选筛选降级。

## 已知现象与边界

- 镜像为库级最小复现：HTTP 包装把客户端提交的 JPEG-LS 交给 CharLS 解码器，不代表某个具体产品服务。
- 仅覆盖 CWE-125 解码堆越界读；advisory 同时提到的编码器侧堆越界写（CWE-787）未测试；16 bit、
  4 分量、超大宽度变体与 1.0–2.4.4 各版本未逐一实测。详见报告 §7。
- 初版 Debian bookworm（gcc 12）ASan 在本机容器环境启动期偶发 `AddressSanitizer:DEADLYSIGNAL`
  （约 20–40%）；最终镜像改用 Debian trixie（gcc 14 / 较新 libasan8），重复运行稳定。详见报告 §3。
- 镜像无默认凭据；**安全声明**：实验容器应只绑定 `127.0.0.1`，严禁暴露到公网或不可信网络。
