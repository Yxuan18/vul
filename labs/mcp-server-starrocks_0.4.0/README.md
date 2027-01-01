# StarRocks mcp-server-starrocks 0.4.0 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163493 | PASS | 76 | evidence/CVE-2026-163493.pcap | poc/cve-2026-163493.py | REPORT-CVE-2026-163493.md | StarRocks mcp-server-starrocks 0.4.0 query_and_plotly_chart: validate_plotly_expr 被 trendline='rolling'+trendline_options(func=df.__class__.eval) 绕过，DataFrame.eval 经 @np.testing._private.utils.os.system 以服务进程用户(uid=0 root)执行 shell 命令；对照组直接 __import__('os').system 被校验拒绝；tag=RV-010fe36c1fc29c3b9436e75c |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 概述

本目录交付 StarRocks 官方 MCP 服务器 `mcp-server-starrocks` 0.4.0（受影响版本；0.5.0 已移除该工具修复）
中 `query_and_plotly_chart` 的 `plotly_expr` 校验绕过 → eval 注入 → 操作系统命令执行的复现。
漏洞编号：CVE-2026-163493（CWE-95）。详细结论、证据与边界见 `REPORT-CVE-2026-163493.md`。

## 交付内容

- `MANIFEST.json` —— 交付契约（镜像 digest / 外部 tar sha256 / 瘦身审计 / CVE 条目与 nonce）
- `REPORT-CVE-2026-163493.md` —— 复现报告（结论、环境、可重跑步骤、pcap 摘要、对照、边界）
- `poc/cve-2026-163493.py` —— 单文件独立 PoC（`python3 poc/cve-2026-163493.py --target http://127.0.0.1:<端口>`）
- `evidence/CVE-2026-163493.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv` —— 抓包证据
- `README.md` —— 本文件

## 镜像与复现环境

- 镜像：`mcp-server-starrocks:0.4.0`，role=`repro`，digest `sha256:8d0283e5f966ec8933fd23aec3a30cdc6c9ea086b9bf7d0708129a3d44a7b340`；
  对应外部 tar 位于 `docker_tar` 目录（见 MANIFEST `image.tar_sha256`/`tar_bytes`）。
- 启动：`run-app.sh mcp-server-starrocks:0.4.0 sr-mcp-0.4.0-w044`（默认 `-P` 随机宿主端口映射容器 8000/tcp，
  未加 `--privileged`/`--cap-add`/`--device`/`--network host`）。
- 复现适配（边界）：上游包是 MCP stdio 服务器；镜像内 `/app/app.py` 是**最小网络包装层**，`POST /call` 通过
  fastmcp 内存 `Client` 调用真实的 `query_and_plotly_chart` 工具，`GET /proof?name=` 回读注入命令写入
  `/tmp/rce_proof/` 的取证文件，`GET /health` 健康检查；`server.db_client.execute` 被替换为固定 3 行
  DataFrame（镜像内无 StarRocks FE，仅模拟查询结果，不影响漏洞路径）。
- 清理：`docker rm -f sr-mcp-0.4.0-w044`。

## 安全警告

- 本镜像为漏洞复现专用，**不要**暴露到公网或不可信网络；`run-app.sh` 默认 `-P` 会发布到宿主所有接口。
- 镜像内无任何真实数据库/外部服务，仅内存夹具；不要将其用作生产用途。

## 镜像瘦身

`repro-rebuild`：底座 `python:3.12-slim` + `pip --no-cache-dir` 单层安装；去除 `kaleido`（221MB，仅图表
导出 png/jpeg 时使用，本漏洞复现路径 `format=json` 不需要）、`__pycache__` 与 pip 缓存。
1002970165 → 662994377 字节（实测，见 MANIFEST `image.slimming`）。
