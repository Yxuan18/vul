# @inverz/shield 0.4.1 漏洞复现交付

CVE-2026-160214：`@inverz/shield` 0.3.0–0.4.1 的 urlencoded 表单解析 `setNested()` 对重复 `a[]=` 键呈二次复杂度（CWE-407），约 200 KB 请求体可阻塞 Node.js 事件循环数秒至十余秒；0.4.2 修复。

## 镜像与环境

- 镜像：`inverz-shield:0.4.1-day059`（digest `sha256:18b75731e625977ad3c6c2c476f72093d731c05a37d2ceaadc23d2bc5330140d`，role=repro）
- 大小：130,959,724 字节（瘦身基线 229,756,465 字节；profile `repro-rebuild`，多阶段 + scratch + 仅复制 node 二进制/共享库）
- 镜像内四个独立 Node 进程（Node v22.24.0）：

| 容器端口 | 变体 | @inverz/shield 版本 | 角色 |
|---|---|---|---|
| 8080 | v041 | 0.4.1 | 最新受影响（PoC 主目标） |
| 8081 | v042 | 0.4.2 | 修复对照 |
| 8082 | v030 | 0.3.0 | 最早受影响 |
| 8083 | v040 | 0.4.0 | 区间中段受影响 |

路由：`GET /healthz`（不经 shield），`POST /form`、`POST /echo`（均经 `shield.middleware()`，默认 `mode:'block'`）。

```bash
docker run -d --name inverz-shield-day059 \
    -p 127.0.0.1:18590:8080 -p 127.0.0.1:18591:8081 \
    -p 127.0.0.1:18592:8082 -p 127.0.0.1:18593:8083 \
    inverz-shield:0.4.1-day059
```

## 复现与验证

```bash
# 一体化抓包 + PoC + nonce 校验（约 20 秒，200KB 触发请求耗时 12–18 秒）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh \
    poc/cve-2026-160214.py --target http://127.0.0.1:18590 \
    --cve CVE-2026-160214 --project . \
    --capture-filter 'tcp and (port 18590 or port 18591 or port 18592 or port 18593)' \
    --iface any --max-secs 180 --timeout 180 --update-manifest --force
```

PoC 自带对照：0.4.1 同尺寸无方括号 `a=x&` 对照、0.4.2 修复版同 body 对照、并发 `/healthz` 事件循环探针、0.3.0/0.4.0 受影响版本验证。

## 交付物

- `REPORT-CVE-2026-160214.md` —— 完整报告（环境、步骤、抓包时间线、对照表、边界）
- `poc/cve-2026-160214.py` —— 可独立运行 PoC
- `evidence/CVE-2026-160214.pcap` —— 185 帧抓包（nonce 绑定本次运行）
- `evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 证据校验与抓包溯源
- `docs/CVE-2026-160214-nvd-candidates.md` —— 扩展检索候选文档（`selected=0`，无候选复现）
- `MANIFEST.json` —— 交付契约（镜像 digest/瘦身审计/外部 tar 校验和/CVE 条目）

外部 tar 位于交付目录之外，由 `export-image.sh` 按 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 校验。

## 边界

- 只验证了 Node 内置 `http` + `shield.middleware()` 默认配置与 urlencoded body；未覆盖 Express/Fastify/Koa 适配器、压缩/chunked body 与其他阈值配置。
- 扩展检索通道 `api`（NVD API keywordSearch），`found=3 selected=0`；候选 CVE-2026-160126、CVE-2026-160125 因 NVD 记录无 CPE 被 `no-cpe` 跳过，未复现、未创建候选文件。`nvd-web` 无链接、`cveorg` 服务端错误，详见候选文档与报告 §7。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160214 | PASS | 185 | evidence/CVE-2026-160214.pcap | poc/cve-2026-160214.py | REPORT-CVE-2026-160214.md | 0.4.1 200KB a[]= (33k pairs) POST HTTP 413 input_overflow in 12.21s, concurrent /healthz delayed 12.01s (event loop blocked); 0.4.2 same body HTTP 413 in 0.20s (ratio 60x); 0.4.1 benign 200KB a=x body in 0.20s; 120KB a[]=: 0.4.2 0.017s vs 0.3.0 2.12s / 0.4.0 2.32s; nonce=RV-e89e436f9515a070605d6887 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
