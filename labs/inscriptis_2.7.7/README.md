# inscriptis 2.7.7 —— 复现镜像 + 两条 CWE-770 资源消耗漏洞复现交付

本目录是交付根目录。包含一个基于 PyPI 包 `inscriptis`（Python HTML -> text）的最小可复现环境
（`role=repro`：一个把调用方 HTML 交给真实 `inscriptis.get_text()` 的最小 HTTP「Inscriptis API」服务）
与两条漏洞复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-158252`（CWE-770，CVSS 3.1 **7.5 HIGH**）：`inscriptis` < 2.9.0 的
  `Canvas.open_block()` / `Canvas.close_block()` 为 block margin 追加换行时只限制单条 CSS
  值（`MAX_EM_LEN=100000`），**跨元素累计无上限**。攻击者 HTML 用重复 sibling 块元素配大
  `margin-top` / `margin-bottom`，令 `get_text()` 分配巨量输出（几百 KB 输入 -> GB 级输出）耗尽内存。
  修复版 2.9.0 在 `Canvas._write_margin()` 累计超过 `MAX_RENDERED_MARGIN=1_000_000` 时抛
  `MarginOutputLimitError` 拒绝。
- `CVE-2026-158253`（CWE-770，CVSS 3.1 **7.5 HIGH**）：`inscriptis` < 2.8.0 的
  `Prefix.register_prefix()` 把嵌套元素的 `padding-left` 无上限累加进 `current_padding`，
  再用 `" " * current_padding` 给每行加前缀。几十层大 padding 元素包裹重复行，就能把 KB 级输入
  变成 GB 级输出耗尽内存。修复版 2.9.0 把每行实际缩进截到 `MAX_RENDERED_PADDING=256` 字符。
- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-158252.md`、`REPORT-CVE-2026-158253.md`
- PoC：`poc/cve-2026-158252.py`、`poc/cve-2026-158253.py`
- 证据：`evidence/CVE-2026-158252.pcap`、`evidence/CVE-2026-158253.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 镜像 tar：`inscriptis_2.7.7.tar`（校验以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准）
- 构建材料（`Dockerfile`、`server.py`、`worker.py`、探测脚本与两版 inscriptis 源码）：归档在兄弟目录
  `inscriptis_2.7.7_build/`（不在交付目录内；交付目录只放 tar/三件套/清单/文档）
- 文档：本 README 的「已知现象 / 边界」两节（多 CVE 种子，按规则不做 NVD/CVE.org 关键词扩展，故无 `docs/` 候选文档）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158252 | PASS | 795 | evidence/CVE-2026-158252.pcap | poc/cve-2026-158252.py | REPORT-CVE-2026-158252.md | inscriptis 2.7.7 Canvas 无界换行：18586B 输入→32001279B 输出(1721.8x)；12000 个 sibling 块 696026B 输入令 get_text() 子进程 MemoryError(HTTP 507)；对照正常 HTML 200/19B；修复版 2.9.0 同一载荷 MarginOutputLimitError(HTTP 422) 秒拒 |
| CVE-2026-158253 | PASS | 341 | evidence/CVE-2026-158253.pcap | poc/cve-2026-158253.py | REPORT-CVE-2026-158253.md | inscriptis 2.7.7 Prefix padding 无界累加：1730B 输入→32000023B 输出(18497.1x)；40 层嵌套 + 400 行 4866B 输入令 get_text() 子进程 MemoryError(HTTP 507)；对照正常 HTML 200/19B；修复版 2.9.0 同载荷仅 ~100KB 输出（256 字符截断） |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准；不保留 .tar.sha256）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i inscriptis_2.7.7.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'inscriptis:2.7.7$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），MANIFEST 的
`image.tag` 只记录 `inscriptis:2.7.7` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 镜像构成（一键启动的复现环境）

- 基础镜像 `docker.1ms.run/library/python:3.12-slim`；镜像内装了两套**真实 PyPI 包**（`pip install --target`）：
  - `/opt/inscriptis/py-vuln` → `inscriptis==2.7.7`（本靶被测的受影响版本：同时 `<2.8.0` 且 `<2.9.0`）
  - `/opt/inscriptis/py-fixed` → `inscriptis==2.9.0`（**修复版对照**，不是产品行为，只为让同一载荷在
    同一靶上重放对比）
- `/opt/app/server.py`：极简「Inscriptis API」（Python 3.12 标准库 `http.server`）。模拟把调用方提交的
  HTML 交给 `inscriptis.get_text()` 的一类应用（HTML 转纯文本/摘要/归档服务）：
  - `GET /health` → `{"status":"ok","service":"inscriptis-api","engines":{"default":"2.7.7","fixed":"2.9.0"},"labels":{...},"limits":{"default_limit_mb":1024,"default_timeout_secs":15.0}}`
  - `POST /api/v1/convert` → body JSON：
    `{"html": "<HTML>", "engine": "default"|"fixed", "limit_mb": 1024, "timeout_secs": 15}`
    成功 200 返回 `{"ok":true,"engine","version","output_chars","output_bytes","elapsed_ms","text",...}`；
    子进程分配失败返回 507 `{"ok":false,"error":"MemoryError","message":"unable to allocate rendered output within RLIMIT_AS=1024 MB",...}`；
    超时返回 504 `{"ok":false,"error":"Timeout",...}`；修复版 `MarginOutputLimitError` 返回 422
    `{"ok":false,"error":"MarginOutputLimitError","message":"Rendered block margins exceed the 1000000-character limit."}`。
    请求体上限 4 MiB，`limit_mb` 可设 64–2048，`timeout_secs` 可设 1–30。
- `/opt/app/worker.py`：每次转换都在**独立子进程**里 `import inscriptis; inscriptis.get_text(html)`，
  子进程先设 `resource.setrlimit(RLIMIT_AS, limit_mb)` 再导入包；父进程再对其施以超时。
  这样 OOM 只影响子进程，服务本身保持可应答；请求头的 `X-Repro-Nonce` 不校验但会随请求一起进 PCAP。
- 没有认证，没有持久化状态；不需要任何特权（`--privileged` / `--cap-add` / `--device` 都不需要）。

## 启动与验证

```bash
# 默认 -P 每次重新分配宿主端口（必须 docker port 现查）；推荐显式绑定到 127.0.0.1
docker run -d --name inscriptis-repro-1 -p 127.0.0.1:8080:8080 "$IMG"
docker port inscriptis-repro-1 8080/tcp      # 看宿主实际端口
curl --noproxy '*' http://127.0.0.1:8080/health
```

**注意**：在 oracle 式容器上用 `-P` 会把端口发布到宿主所有接口，而这里没有认证、且接口能触发 OOM；
**严禁暴露到公网或不可信网络**，只绑 `127.0.0.1` 或专用实验网段。

一键验证（能看到 `ok: true` 和两个引擎版本即为正常）：

```bash
curl --noproxy '*' -s http://127.0.0.1:8080/health
curl --noproxy '*' -s -X POST http://127.0.0.1:8080/api/v1/convert \
  -H 'Content-Type: application/json' \
  -d '{"html":"<h1>Title</h1><p>Hello world</p>","engine":"default"}'
# -> HTTP 200 {"ok":true,"engine":"default","version":"2.7.7","output_bytes":19,"text":"Title\n\nHello world\n",...}

# 触发（CVE-2026-158252，default 引擎，约 5 秒后 HTTP 507 MemoryError；请勿在无内存限制的宿主上放大规模）
python3 poc/cve-2026-158252.py --target 127.0.0.1:8080
# 触发（CVE-2026-158253）
python3 poc/cve-2026-158253.py --target 127.0.0.1:8080
```

带抓包 + nonce 绑定的正式复现（以宿主端口 33129 为例）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158252.py --target 127.0.0.1:33129 \
    --cve CVE-2026-158252 --capture-port 33129 --timeout 120 --update-manifest
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158253.py --target 127.0.0.1:33129 \
    --cve CVE-2026-158253 --capture-port 33129 --timeout 120 --update-manifest
```

## 默认凭据

无认证、无凭据；**不要**把它暴露到任何不可信网络（见上）。

## 已知现象（不是坏了）

- 第一条请求 / 每个新连接会慢约 0.3–0.6 s：每次转换都要起一个 Python 子进程并导入 lxml/inscriptis。
- 触发载荷返回 **HTTP 507**（`MemoryError`）是预期现象：子进程在 `RLIMIT_AS=1024 MB` 处分配渲染输出失败，
  这正是漏洞的复现证据；服务本身会继续应答后续请求（例如修复版对照）。
- 32 MB 级别的响应体（放大测量的返回）很大：`GET /health` 之后立刻 `curl` 大载荷可能看到数秒延迟。
- 修复版 `engine=fixed` 对 CVE-2026-158252 的载荷返回 **HTTP 422** `MarginOutputLimitError`，
  对 CVE-2026-158253 的载荷则返回 200 但输出只有 KB/百 KB 级（缩进被截到 256 字符）。这两者都是"已修复"的预期表现。
- 同时装 2.7.7 与 2.9.0 是为了对照；`engine` 默认 `default`（2.7.7 受影响版本）。如果只看 `GET /health` 的
  `engines` 字段会看到两个版本都在位。

## 边界（这个环境不展示什么）

- **OOM 是用 `RLIMIT_AS`（默认 1024 MB）模拟的**：真实无上限部署里，PoC 的触发载荷会请求约 1–1.6 GB 渲染输出
  （`inscriptis` 的输出全在内存中，最后 `"\n".join(blocks)` 还要再复制一份），进程会被系统 OOM killer 杀掉或
  耗尽整机内存。这里让子进程在 1 GB 处得到 `MemoryError`，以便稳定复现、可重放，且不拖垮宿主。
  请求体里的 `limit_mb` 可以改（64–2048），用来复现不同上限下的表现。
- 只实测了 `inscriptis 2.7.7`（受影响）与 `inscriptis 2.9.0`（修复版）；**未测 2.8.x**（例如 158253 的修复
  在 2.8.0，158252 的修复在 2.9.0）。
- 这是**最小复现环境**，不是官方产品：真实攻击面是「应用把不可信 HTML 交给 `inscriptis.get_text()`」，
  靶服务只是这种用法的一个最小包装。
- PCAP 里两条 32 MB 级巨量响应体被 dumpcap 截断（只抓到前面若干 MB），但 HTTP 头 `Content-Length` 与响应
  JSON 的 `output_bytes` 都在包内；最后一条请求的响应尾包在抓包停止时尚未落盘（详见各自的报告 §7）。
- 多 CVE 种子（两条 CVE 同批交付），**未做 NVD/CVE.org 扩展复现**（expand 0 selected (multi-CVE seed)）。

## 安全声明

- 靶服务无认证、可被用于触发子进程 OOM；**只允许在隔离实验环境（127.0.0.1 / 专用网段）运行**，
  严禁暴露到公网或不可信网络。
- 镜像不需要也不应使用 `--privileged` / `--cap-add` / `--device` / `--network host`。
- 实验容器用完请 `docker rm -f inscriptis-repro-1`。
