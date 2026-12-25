# NASA CryptoLib 1.5.1 — 整数下溢漏洞复现环境（CVE-2026-157171 / CVE-2026-157172）

本目录是 NASA CryptoLib **v1.5.1**（上游 tag `v1.5.1` = commit `5b98c8b2561b22822a9d4e26c959677ed93c815a`）两条整数下溢漏洞的
可复现 Docker 环境与交付证据包。镜像内同时包含 **v1.5.1（有漏洞）** 与 **v1.5.2（修复版）** 两个 ASan 构建的真实库，
最小 HTTP 包装把收到的帧字节原样喂给真实入口 `Crypto_AOS_ProcessSecurity()` / `Crypto_TM_ProcessSecurity()`
（后者进入 `Crypto_TM_Do_Decrypt()`）。

## 交付物清单

| 文件 | 说明 |
|---|---|
| `cryptolib_1.5.1.tar` | 镜像 tar（`docker load -i` 导入），sha256/字节数见 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` |
| `MANIFEST.json` | 交付契约（镜像 digest、tar 校验和、每条 CVE 的 verdict/poc/pcap/nonce/verified_on） |
| `poc/cve-2026-157171.py` | AOS 整数下溢 PoC（POST /process 触发 1.5.1 / 对照 1.5.2 + 合法帧对照） |
| `poc/cve-2026-157172.py` | TM 整数下溢 PoC（同上） |
| `evidence/CVE-2026-157171.pcap` | AOS 复现抓包（36 帧，含本次 nonce；sha256 见 `evidence/SHA256SUMS`） |
| `evidence/CVE-2026-157172.pcap` | TM 复现抓包（36 帧，含本次 nonce；sha256 见 `evidence/SHA256SUMS`） |
| `evidence/SHA256SUMS` / `evidence/MAP.tsv` | 证据索引（pcap 哈希与抓包溯源） |
| `REPORT-CVE-2026-157171.md` / `REPORT-CVE-2026-157172.md` | 每条漏洞的复现报告（结论、边界、复现步骤、判定依据） |
| `README.md` | 本文件 |

> 镜像名含配置的 `image_prefix`（`<image_prefix>/cryptolib:1.5.1`），本交付文本不写该字面量；以
> `docker load` 回显的 tag 或 `MANIFEST.json` 的 `image.tag` 为准。

## 导入与启动

```bash
docker load -i cryptolib_1.5.1.tar
docker images | grep cryptolib              # 镜像: <image_prefix>/cryptolib:1.5.1

# 启动（-p 8080:8080 或交给 Docker 随机映射；本环境仅需普通 TCP 端口，无需任何特权/额外能力）
docker run -d --name cryptolib-151-repro -p 8080:8080 <image>
docker port cryptolib-151-repro             # 查看宿主端口
curl --noproxy '*' http://127.0.0.1:8080/healthz   # -> ok
```

容器内服务：`python3 /app/server.py` 监听 `0.0.0.0:8080`
- `GET /` 服务说明；`GET /healthz` 存活检查
- `POST /process`：body `{"lib":"1.5.1"|"1.5.2","mode":"aos"|"tm","frame":"<hex>"}`
  → 每次请求以子进程运行 `/app/bin/harness-<ver> <mode> <hex>`（隔离 ASan abort），返回：
  `exit_code` / `signal` / `returned_status` / `crashed` / `asan_error` / `asan_summary` / `asan_frames` / `stdout` / `stderr_tail`

镜像内还保留：
- `/app/bin/1.5.1/libcryptolib.so` + `/app/bin/harness-1.5.1`（v1.5.1 漏洞版，ASan）
- `/app/bin/1.5.2/libcryptolib.so` + `/app/bin/harness-1.5.2`（v1.5.2 修复版，ASan）
- `/app/src/1.5.1`、`/app/src/1.5.2` 上游源码与 `/app/include` 头文件

## 复验漏洞（可重跑）

```bash
# 起容器后记下宿主端口（例：33131）
bash <vul-kit>/scripts/repro-verify.sh poc/cve-2026-157171.py \
     --target http://127.0.0.1:<宿主端口> --cve CVE-2026-157171 \
     --project . --capture-port <宿主端口> --update-manifest --force
bash <vul-kit>/scripts/repro-verify.sh poc/cve-2026-157172.py \
     --target http://127.0.0.1:<宿主端口> --cve CVE-2026-157172 \
     --project . --capture-port <宿主端口> --update-manifest --force
# 末行 REPRO_VERIFY: PASS；重跑会重新抓包并校验 PCAP 含本次 nonce
```

单独观察（不用 HTTP 包装）：

```bash
# 触发帧（64B hex）与对照帧见对应 REPORT 的 §4；示例 AOS 触发帧：
TRIG='40c0fedcba980005101010101010101010101010fffffedcba98000510101010101010101010101040c0fedcba9800051010101010101010101010101010a41f'
docker run --rm <image> /app/bin/harness-1.5.1 aos "$TRIG"   # ASan heap-buffer-overflow, crypto_aos.c:1884, memcpy, READ size 4294901801
docker run --rm <image> /app/bin/harness-1.5.2 aos "$TRIG"   # RETURNED_STATUS=-100 (CRYPTO_LIB_ERR_PARSED_PADDING)
```

## 漏洞摘要

| CVE | 位置 | 触发（Pad Length 字段 2 字节） | 1.5.1 实测 | 1.5.2 修复 |
|---|---|---|---|---|
| CVE-2026-157171 | `src/core/crypto_aos.c` `Crypto_AOS_ProcessSecurity()`（1884 行） | 64B AOS 帧，Pad Length=`0xFFFF`（65535），`pdu_len=40` | `pdu_len - padding` 无符号下溢为 `4294901801`（`0xFFFF0029`），`memcpy(aos_pdu, ..., 4294901801)` 触发 ASan `heap-buffer-overflow`（越界读 ~4GB），exit 1 | `CRYPTO_LIB_ERR_PARSED_PADDING (-100)`，不崩溃（commit `36062d75` / PR #560） |
| CVE-2026-157172 | `src/core/crypto_tm.c` `Crypto_TM_Do_Decrypt()`（1725 行） | 64B TM 帧，Pad Length=`0xFFFF`（取低字节 `0xFF`=255），`max_frame_size=64`、`fecf_len=2` | `max_frame_size - padding - fecf_len = -193` → `memmove` 写 2 字节越过堆缓冲区（ASan `heap-buffer-overflow` WRITE size 2），随后 `pdu_len(40) -= 255` 回绕 `65321`（65KB 级 PDU 拷贝，被 ASan 提前终止），exit 1 | `CRYPTO_LIB_ERR_PARSED_PADDING (-100)`，不崩溃（同 commit / PR #560） |

对照（两条 CVE 各自验证）：合法帧（Pad Length=`0x0000`）在 1.5.1 上正常返回 `0` 且不崩溃；同一触发帧在 1.5.2 上返回 `-100` 且不崩溃。
每条 CVE 的具体 ASan 原文、PCAP 帧摘要、nonce、以及**未覆盖边界**（如仅在 CLEAR 明文 SA 配置下验证、ASan 提前 abort 未实际执行第二条 64KB 拷贝）见对应 `REPORT-CVE-*.md`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-157171 | PASS | 36 | evidence/CVE-2026-157171.pcap | poc/cve-2026-157171.py | REPORT-CVE-2026-157171.md | 1.5.1 收到 Pad Length=0xFFFF 的 64B AOS 帧时 pdu_len(40)-padding(65535) 无符号下溢为 -65495（无符号 0xFFFF0029 = 4294901801），memcpy(pp_processed_frame->aos_pdu,...,4294901801) 触发 ASan heap-buffer-overflow memcpy @ crypto_aos.c:1884 in Crypto_AOS_ProcessSecurity；对照 C1 合法帧返回 0、C2 修复版 1.5.2 返回 -100 不崩溃 |
| CVE-2026-157172 | PASS | 36 | evidence/CVE-2026-157172.pcap | poc/cve-2026-157172.py | REPORT-CVE-2026-157172.md | 1.5.1 收到 Pad Length=0xFFFF 的 64B TM 帧时 Crypto_TM_Do_Decrypt 取 padding=0xFF(255)>max_frame_size(64)，max_frame_size-padding-fecf_len=-193 使 memmove 写 2 字节越过堆缓冲区（ASan heap-buffer-overflow WRITE @ crypto_tm.c:1725），随后 pdu_len(40)-255 下溢为 65321；对照 C1 合法帧返回 0、C2 修复版 1.5.2 返回 -100 不崩溃 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 安全声明与已知现象

- 本环境是**漏洞复现**用途的最小 HTTP 包装（无认证、无输入清理，直接把 hex 帧喂给真实库）；**严禁暴露到公网或不可信网络**，仅在本地/隔离网络中使用。
- 容器无需 `--privileged`、`--cap-add`、`--device` 或 `--network host`；服务只监听容器内 `8080/tcp`。
- 触发请求会让 harness 子进程以 ASan abort 退出（exit 1）：这是**预期现象**，HTTP 包装保持 200 并返回 `crashed:true` 与 ASan 摘要，不影响后续请求（每次请求独立子进程）。
- 镜像内为 ASan 构建（`-fsanitize=address -g -O0`），崩溃行为与发行版非 ASan 构建可能不同（非 ASan 下约 4GB `memcpy` 通常很快 SEGV，未实测）。
- 未做 NVD/CVE.org 关键词扩展：本轮为多 CVE 种子（CVE-2026-157171 + CVE-2026-157172），按工作流不做 expand（expand 0 selected, multi-CVE seed）。
- 容器若以 `-P` 随机发布宿主端口，端口每次重建都会变化，须用 `docker port` 现查；访问宿主映射端口请加 `--noproxy '*'`。
