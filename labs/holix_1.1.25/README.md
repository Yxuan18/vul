# Holix 1.1.25 漏洞复现交付

## 概述

- 软件/版本：Holix 1.1.25（上游 GitHub `javded-itres/Holix` tag `v1.1.25`，公告影响范围 `< 1.1.26`，
  修复 commit `5d33b79d3450cddebcf717f1ebcdfc502ed243ef`）
- 镜像：`holix:1.1.25`（role=`repro`），digest
  `sha256:1c0e2eec942bbcdbd17e61eec158b09a6c25cd66d57be8d7dd05f003e970a498`
- 单容器实验环境：Python 3.12-slim + 上游 Holix v1.1.25 `core/` 与 `config.py` + 极薄 HTTP harness
  （端口 `8000/tcp`，容器内以非 root 用户 `holix` uid=1000 运行）
- 外部镜像 tar（**不在交付目录内**）：放在外部 tar 目录（`<外部 tar 目录>`）下，139708928 字节，
  sha256 `44fc858df7a26197f8a352a187a0eeffc2b642b053db5006ac3d531dbba33b96`
  （与 `MANIFEST.json` 的 `image.tar_sha256`/`image.tar_bytes` 一致）
- 瘦身审计：`profile=repro-rebuild`，before 147099636 → after 134806315 字节
  （完整上游源码树 + 保留 pip 缓存的基线镜像 → 只保留 `core/`+`config.py`、`--no-cache-dir`、
  禁用 `__pycache__`）
- 交付 CVE：
  - `CVE-2026-163503`（种子，PASS）—— `MathCalculatorTool.execute()`（工具名 `calculate`）把
    `expression` 直接交给 `eval()`（仅把 `__builtins__` 置空），`ActionGuard` 又把 `calculate`
    固定判为 `RiskLevel.NO`（"Pure calculation"）自动放行不弹确认；表达式经
    `().__class__.__base__.__subclasses__()` 取 `catch_warnings._module.__builtins__` 逃逸到
    `os.popen` / `os.system`，以服务用户执行命令（CWE-95）
- 每条 CVE 的详细报告：`REPORT-CVE-2026-163503.md`
- 扩展检索记录：`docs/CVE-2026-163503-nvd-candidates.md`（关键词 `holix`，通道 `api+cveorg`，
  命中 1（即种子自身）/ 候选 0 / 已选 0，无扩展候选）

## 1. 镜像导入与启动

```bash
# 1) 导入镜像（tar 在外部 tar 目录，不在本交付目录内）
docker load -i <外部 tar 目录>/<holix 1.1.25 的 tar 文件>
docker images | grep 'holix.*1.1.25'

# 2) 启动（随机宿主端口；不要加 --network host / --privileged）
run-app.sh holix:1.1.25 holix-repro
docker port holix-repro 8000/tcp
```

> 说明：本镜像只用于本机复现实验。`run-app.sh` 的 `-P` 会把端口发布到宿主所有接口，**禁止把该端口
> 暴露到公网或不可信网络**。

## 2. 接口（harness）

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/health` | `{"status":"ok","software":"Holix","version":"1.1.25"}` |
| POST | `/calculate` | body `{"expression":"..."}`；经上游 `ActionGuard.check_and_execute("calculate", ...)` → 上游 `MathCalculatorTool.execute()` |
| POST | `/control/high` | body `{"command":"..."}`；同一 ActionGuard 下的 HIGH 风险工具对照（应被拒/要求确认） |
| GET | `/proof/<name>` | 读取 `/tmp/holix-proof/<name>`，用于确认被注入命令的落盘副作用 |

## 3. 复现与证据

```bash
# 手工抓包 + PoC（详见 REPORT-CVE-2026-163503.md §4）
capture-pcap.sh start w104-holix-163503 --port <宿主端口> --iface any --max-secs 300
REPRO_NONCE=<nonce> python3 poc/cve-2026-163503.py --target http://127.0.0.1:<宿主端口>
capture-pcap.sh stop w104-holix-163503 --summary      # 建议 stop 前留 ~1.5s 让 dumpcap 冲刷缓冲
capture-pcap.sh archive w104-holix-163503 evidence/CVE-2026-163503.pcap --force
capture-pcap.sh discard w104-holix-163503
repro-verify.sh poc/cve-2026-163503.py --target http://127.0.0.1:<宿主端口> \
    --cve CVE-2026-163503 --nonce <nonce> \
    --pcap evidence/CVE-2026-163503.pcap --report REPORT-CVE-2026-163503.md --update-manifest
```

证据文件：
- `poc/cve-2026-163503.py` —— 单文件 PoC（标准库，末行 `REPRO_VERDICT: PASS ...`）
- `evidence/CVE-2026-163503.pcap` —— 80 帧，13100 字节，sha256
  `a84c85ce14f3741533fd3afcc601fd89123c2cf7c87d1c7062d70c1a5174dc0f`
- `evidence/SHA256SUMS`、`evidence/MAP.tsv` —— pcap 校验和与抓包溯源
- `REPORT-CVE-2026-163503.md` —— 复现报告（含对照与判定、边界）

## 4. 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163503 | PASS | 80 | evidence/CVE-2026-163503.pcap | poc/cve-2026-163503.py | REPORT-CVE-2026-163503.md | Holix 1.1.25 ActionGuard 将 calculate 判为 risk=no（Pure calculation，自动放行、不弹确认）后 MathCalculatorTool.execute 直接把 expression 交给 eval(expression, {'__builtins__': {}}, {})（未做 AST 限制）；表达式经 ().__class__.__base__.__subclasses__() 取 catch_warnings._module.__builtins__ 逃逸到 os.popen/os.system，回显 uid=1000(holix) 并在容器内写出 proof 文件；对照：2+2 正常、HIGH 风险工具被要求确认、触发前 proof 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 5. 边界与说明

- 公告中的 "prompt injection 让未确认的 calculate 工具执行恶意表达式" 是 agent 层触发路径；本复现从
  `ActionGuard.check_and_execute("calculate", ...)` 边界进入，未复现 LLM 提示注入本身。
- 未在 Holix 1.1.26（修复版）上做反向对照；修复依据为上游 commit `5d33b79d`（改为 AST 白名单求值）。
- 镜像运行时只安装了使上游模块可 import 的最小依赖（`pydantic`、`pydantic-settings`、`aiosqlite`），
  未装 Holix 完整运行时依赖（chromadb / langgraph 等），不影响 `calculate` 路径。
- 更多边界见 `REPORT-CVE-2026-163503.md` §7。
