# nltk 3.10.0-rc1 —— 12 条安全漏洞复现（多 CVE 种子）

本目录是 **nltk 3.10.0-rc1**（git tag `v3.10.0-rc1` @ `16a32d68`）一组 12 条漏洞的复现交付包：
每条一个 PoC + 一份报告，全部为 `PASS` 的条目另附抓包 PCAP（nonce 绑定到本次验证运行）。

## 一览

- 软件 / 版本：`nltk` / `3.10.0-rc1`
- 被测镜像：`nltk:3.10.0-rc1`，digest 与 tar 校验和见 `MANIFEST.json`
- 复现环境：`python:3.13-slim` + 两个 venv（受影响构建 nltk 3.10.0-rc1 / 修复对照 nltk 3.10.4）
  + 一个最小 HTTP 包装服务（镜像内 `/opt/app/server.py` + `worker.py`）
- 每条 CVE 三件套：`poc/cve-<id>.py`、`REPORT-CVE-<id>.md`、`evidence/CVE-<id>.pcap`（+ `MANIFEST.json` 条目）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-12674 | PASS | 26 | evidence/CVE-2026-12674.pcap | poc/cve-2026-12674.py | REPORT-CVE-2026-12674.md | nltk 3.10.0-rc1 的 Downloader 词法路径包含检查未 realpath：subdir=corpora/evil 符号链接指向 /srv/outside_rc1/OWNED.txt，下载包被写到下载根目录之外并带攻击者内容 'nltk-package-payload tag=RV-5b85104c21f62bd8a6e5d93a\n'；修复版 3.10.4 同请求报 "Path traversal blocked: package 'OWNED' attempted to write outside download directory (subdir='corpora/evil')" 且 outside.exists=False |
| CVE-2026-12830 | PASS | 24 | evidence/CVE-2026-12830.pcap | poc/cve-2026-12830.py | REPORT-CVE-2026-12830.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.143s 正常；恶意输入触发 worker timeout（8.021s, Timeout）；修复版 3.10.4 同输入 ok（0.951s, ok）；触发后 /health 仍 ok |
| CVE-2026-12833 | PASS | 26 | evidence/CVE-2026-12833.pcap | poc/cve-2026-12833.py | REPORT-CVE-2026-12833.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.192s 正常；恶意输入触发 worker timeout（8.01s, Timeout）；修复版 3.10.4 同输入 error（0.276s, AttributeError）；触发后 /health 仍 ok |
| CVE-2026-12836 | PASS | 46 | evidence/CVE-2026-12836.pcap | poc/cve-2026-12836.py | REPORT-CVE-2026-12836.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.184s 正常；恶意输入触发 worker timeout（8.009s, Timeout）；修复版 3.10.4 同输入 error（0.434s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12838 | PASS | 24 | evidence/CVE-2026-12838.pcap | poc/cve-2026-12838.py | REPORT-CVE-2026-12838.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.616s 正常；恶意输入触发 worker error（1.246s, MemoryError）；修复版 3.10.4 同输入 error（0.527s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12839 | PASS | 24 | evidence/CVE-2026-12839.pcap | poc/cve-2026-12839.py | REPORT-CVE-2026-12839.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.246s 正常；恶意输入触发 worker error（1.009s, MemoryError）；修复版 3.10.4 同输入 ok（0.276s, ok）；触发后 /health 仍 ok |
| CVE-2026-12840 | PASS | 46 | evidence/CVE-2026-12840.pcap | poc/cve-2026-12840.py | REPORT-CVE-2026-12840.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.191s 正常；恶意输入触发 worker timeout（8.004s, Timeout）；修复版 3.10.4 同输入 error（0.263s, Error）；触发后 /health 仍 ok |
| CVE-2026-12861 | PASS | 24 | evidence/CVE-2026-12861.pcap | poc/cve-2026-12861.py | REPORT-CVE-2026-12861.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.211s 正常；恶意输入触发 worker error（0.848s, MemoryError）；修复版 3.10.4 同输入 error（0.209s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12870 | PASS | 24 | evidence/CVE-2026-12870.pcap | poc/cve-2026-12870.py | REPORT-CVE-2026-12870.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.174s 正常；恶意输入触发 worker error（7.006s, MemoryError）；修复版 3.10.4 同输入 error（0.248s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12873 | PASS | 24 | evidence/CVE-2026-12873.pcap | poc/cve-2026-12873.py | REPORT-CVE-2026-12873.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.183s 正常；恶意输入触发 worker timeout（8.034s, Timeout）；修复版 3.10.4 同输入 error（5.773s, AnaphoraResolutionException）；触发后 /health 仍 ok |
| CVE-2026-12886 | PASS | 26 | evidence/CVE-2026-12886.pcap | poc/cve-2026-12886.py | REPORT-CVE-2026-12886.md | nltk 3.10.0-rc1: 小输入 control 耗时 0.186s 正常；恶意输入触发 worker error（3.179s, MemoryError）；修复版 3.10.4 同输入 error（1.331s, ValueError）；触发后 /health 仍 ok |
| CVE-2026-12928 | PASS | 31 | evidence/CVE-2026-12928.pcap | poc/cve-2026-12928.py | REPORT-CVE-2026-12928.md | nltk 3.10.0-rc1 的 NgramCounter 无上限：5000 token 的 control 0.183s 正常，500000 互异 token 使 worker 在 384MB 限额下 MemoryError（4.842s）；修复版 3.10.4 有 MAX_NGRAMS 守卫并在阈值 100000 时以 ValueError 拒绝（1.252s） |

总计 12 条：PASS=12 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像与复现环境

镜像内两个版本并排跑：

| 容器端口 | 宿主绑定 | 版本 | 构建指纹 (`GET /health`) |
|---|---|---|---|
| 8080 | `127.0.0.1:18400` | nltk 3.10.0-rc1（受影响） | `build=v3.10.0-rc1@16a32d68`, `has_security_caps=false` |
| 8081 | `127.0.0.1:18401` | nltk 3.10.4（修复对照） | `build=pypi-3.10.4`, `has_security_caps=true` |

服务接口：

- `GET /health` —— 存活 + 构建指纹 + 安全上限常量（`MAX_*`）是否存在
- `GET /pkg/payload?tag=X` —— 下载镜像用的小文件（仅 CVE-2026-12674 的任务用到）
- `POST /run/<task>` —— 请求体是任务参数 JSON；每次调用在**独立 worker 子进程**里执行真实 NLTK API，
  子进程受地址空间（默认 384MB，可用 `mem_mb` 请求参数放宽，上限 4096MB）、CPU（60s）约束，
  服务端墙钟超时（默认 8s，超时杀子进程）。

启动容器（只绑定宿主机回环，不使用 `--network host` / `--privileged` / `--cap-add` / `--device`）：

```bash
docker run -d --name nltk-rc1-repro -p 127.0.0.1:18400:8080 -p 127.0.0.1:18401:8081 nltk:3.10.0-rc1
curl -sS --noproxy '*' --max-time 10 http://127.0.0.1:18400/health
```

**注意**：本服务刻意暴露可被恶意输入耗尽的库接口，容器与端口只应在本机/隔离环境使用；
不要把 18400/18401 暴露到公网或不可信网络。验证结束后用 `docker rm -f nltk-rc1-repro` 清理。

## 重跑某一条 CVE

```bash
KIT=<vul 插件 kit 目录>
docker run -d --name nltk-rc1-repro -p 127.0.0.1:18400:8080 -p 127.0.0.1:18401:8081 nltk:3.10.0-rc1
# 单跑（不抓包）
REPRO_NONCE=manual-nonce python3 poc/cve-2026-12674.py --target 127.0.0.1:18400
# 严格验证 + 一体化抓包 + 回写 MANIFEST（已有 evidence/<ID>.pcap 时加 --force 覆盖）
"$KIT/scripts/repro-verify.sh" poc/cve-2026-12674.py --target 127.0.0.1:18400 \
    --cve CVE-2026-12674 --capture-port 18400 --project . --update-manifest
```

## 判定口径（每条一致）

1. **C1 对照**：受影响构建 + 良性输入 → 200、`status=ok`、耗时 < 2s。
2. **C2 触发**：受影响构建 + 恶意输入 → worker 资源耗尽（`status=timeout` 被 8s 墙钟杀掉，或
   `error_type=MemoryError` 在 384MB 上限下分配失败）。
3. **C3 对照**：修复版 3.10.4 + **同一恶意输入** → 快速拒绝/完成（`ValueError`/`Error`/
   `AnaphoraResolutionException`，或稀疏/滚动实现下直接 `ok`），不耗资源。
4. **C4 存活**：触发后 `GET /health` 仍 200 `ok=true`（DoS 被隔离在 worker 子进程）。

证据绑定：每次 `repro-verify.sh` 生成 nonce（`REPRO_NONCE`），PoC 把它作为 `X-Repro-Nonce`
请求头发给服务，PCAP 里必须能搜到该 nonce；`evidence/SHA256SUMS`、`evidence/MAP.tsv` 与
`MANIFEST.json` 的 `pcap_sha256`/`pcap_packets`/`nonce` 三方一致。

## 目录

- `poc/` —— 12 个可独立运行的 PoC（`cve-<id>.py`）
- `evidence/` —— 12 份 PCAP + `SHA256SUMS` + `MAP.tsv`
- `REPORT-CVE-<id>.md` —— 12 份复现报告（含逐项断言输出、边界与对照表）
- `MANIFEST.json` —— 交付契约（镜像 digest/tar、每条 CVE 的 verdict/证据/nonce）
- `nltk_3.10.0-rc1.tar` —— 镜像归档（校验和见 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes`）

## 已知边界（详见各报告 §7）

- DoS 类证据在带资源上限的一次性 worker 子进程里呈现（超时杀 / MemoryError），HTTP 服务本身存活；
  真实进程内调用会直接卡死或 OOM 掉应用进程。
- 两处为在 384MB worker 限额内展示补丁生效而使用了服务旋钮：
  `CVE-2026-12886` 用请求级 `mem_mb=1024`；`CVE-2026-12928` 用 `cap` 参数把修复版的
  `MAX_NGRAMS` 阈值降到 100000（默认 10,000,000 在本限额内不可达）。
- `CVE-2026-12833` 修复版对畸形行返回 `AttributeError`（快速失败）而非 `ValueError`。
- 本批为多 CVE 种子批量复现，**未做 NVD/CVE.org 关键词扩展**（按规则：多种子不扩展）。
