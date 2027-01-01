# WROLPi 0.40.0-beta 归档微服务（CVE-2026-162641 复现环境）

本目录是 CVE-2026-162641 的最小可复现环境与证据（WROLPi 0.40.0-beta 的 archive 微服务
`docker/archive/main.py`：`POST /json` 的 `url` 参数 OS 命令注入）。

## 目录内容

| 路径 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / tar 校验和 / 漏洞条目 / 瘦身审计） |
| `poc/cve-2026-162641.py` | 单文件 PoC（`--target http://127.0.0.1:<映射端口>`） |
| `evidence/CVE-2026-162641.pcap` | 真实抓包（nonce 绑定，见 `evidence/SHA256SUMS`、`evidence/MAP.tsv`） |
| `REPORT-CVE-2026-162641.md` | 复现报告（判定依据、对照、边界） |
| `docs/` | 扩展候选文档 |

## 镜像与 tar

- 镜像：`MANIFEST.json` 的 `image.tag` / `image.digest`（`sha256:cdd1545c26d5014dd70e98bc630c4fec8871668be597f080f48d43524aa04f13`）。
- 镜像 tar 是**外部交付物**，不在本目录内：位于外部 tar 目录（默认流水线 `docker_tar/`）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准
  （`tar_sha256=c5433272561a82a18d9ab8b5c9e8b16d6f8f90f868201b26c6f66b50d74721c4`，`tar_bytes=164004352`）。
- 导入与确认：

```bash
docker load -i <tar目录>/*.tar          # 或指定实际 tar 文件
docker images | grep -i wrolpi          # 确认载入的镜像名/tag 与 MANIFEST 一致
```

## 启动

```bash
docker run -d --name wrolpi-archive -p 127.0.0.1:18080:8080 <镜像>   # 镜像名见 docker images 输出
docker port wrolpi-archive
curl -sS --noproxy '*' http://127.0.0.1:18080/
```

- 容器内服务端口为 **8080**（Sanic）。upstream docker-compose 把 8083 映射到 8080。
- 用 `-P` 时每次都会重新分配宿主端口，必须用 `docker port <容器名>` 现查端口，不要假设固定端口。
- 访问宿主机映射端口请加 `--noproxy '*'`（否则可能被全局代理劫持）。

## 一键验证（CVE-2026-162641）

```bash
REPRO_NONCE=local-check-0001 python3 poc/cve-2026-162641.py --target http://127.0.0.1:18080
# 预期末行：REPRO_VERDICT: PASS ...
```

PoC 先跑两条对照（普通 url、双引号内的 `;id`），再跑两条注入路径（`run_single_file` 的 stderr 回显、
`extract_readability` 的 readability 字段回显），两条注入都应返回 `uid=0`（容器内命令以 root 执行）。

## 已知现象（不是坏的）

- 镜像内 `/usr/local/bin/deno`、`/usr/bin/google-chrome`、`/usr/src/app/node_modules/single-file-cli/single-file`
  是**最小替身**，不是真实 Deno / Chrome / single-file-cli（真实镜像基于 browserless/chrome，体积大且需外网下载）。
  `/app/main.py` 是 upstream `v0.40.0-beta` `docker/archive/main.py` 的逐字节原样拷贝，漏洞就在该文件里。
- 服务日志里反复出现 `readability-extractor: not found` / `Failed to extract readability` 属正常：镜像没有
  readability-extractor 二进制，`POST /json` 的 `readability` 字段此时为 `null`（PoC 的触发 B 用注入的
  shell 命令自行输出 JSON，不需要该二进制）。
- 服务启动日志里 Sanic 显示 `mode: production, w/ 4 workers` 与 `auto-reload: enabled`（upstream `main.py`
  里 `app.run('0.0.0.0', 8080, workers=4, auto_reload=True)`），正常。
- 容器内存在 4 个 worker 进程（`app.run(..., workers=4)`，与 upstream 一致）。

## 镜像瘦身审计摘要

- `profile=repro-rebuild`，`before_bytes=158382482`，`after_bytes=158382482`（未缩小，`no_shrink_reason`
  说明镜像直接由 `python:3.12-slim` + `--no-cache-dir` 装 `sanic==24.12.1` + 一个 `main.py` + 极小替身
  程序构成，没有可再去掉的构建阶段/缓存层）。
- `methods`: `python-slim-base, no-cache-pip-install, minimal-stub-binaries, single-layer-cleanup`。
- `verified_digest` = `image.digest`。

## 安全声明

- **该归档微服务本身没有认证**（upstream 设计为内网微服务，由 WROLPi archive 模块调用；docker-compose 会把
  端口发布到宿主所有接口）。本镜像只用于漏洞复现实验：**严禁暴露到公网或不可信网络**，实验结束请
  `docker rm -f <容器名>`。
- 镜像内命令以 root 执行（与 upstream 一致），请勿在共享/生产宿主上长期运行。

## 这个环境不展示什么（边界）

- 只覆盖 CVE 点名的归档微服务 `POST /json` 的 url 注入（`run_single_file` 与 `extract_readability` 两条路径
  已动态验证；`take_screenshot` 的同一拼接点在本地截图成功时不会走到，未单独动态触发，详见报告 §7）。
- 不覆盖 WROLPi 的主 API / web / archive 模块 / 数据库等其他组件。
- 不使用真实 Chrome/Deno/readability-extractor，因此不演示真实网页归档行为。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162641 | PASS | 48 | evidence/CVE-2026-162641.pcap | poc/cve-2026-162641.py | REPORT-CVE-2026-162641.md | WROLPi 0.40.0-beta archive service POST /json url double-quote break-out shells out: run_single_file sink returned `WROLPI-CMD-INJ-A-RV-e4551ccb55f94820be4382fd uid=0` in error stderr; extract_readability sink returned readability.content `<p>uid=0 host=5e0af44ed35e</p>` (uid=0 + container hostname); benign url and quoted-semicolon controls produced no command output |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
