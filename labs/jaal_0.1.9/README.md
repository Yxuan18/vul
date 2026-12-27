# Jaal 0.1.9 漏洞复现交付

本目录是对 **Jaal 0.1.9**（PyPI `jaal==0.1.9`）的漏洞复现交付：种子 `CVE-2026-160220`
（dashboard filter 传入 pandas `DataFrame.query()` 导致代码注入，经 DNS rebinding 绕过本地
Dash 服务访问限制）的复现结果、PoC、PCAP 证据与报告。扩展检索无候选（见 §3）。

## 1. 交付概览

- 软件：Jaal 0.1.9（PyPI `jaal==0.1.9`，wheel
  `jaal-0.1.9-py3-none-any.whl` sha256
  `f8e4e7424efc97c3000d2c74455162149152807066197c41ca1ebe8f4c9d270f`，4,492,568 字节；
  sdist sha256 `44c527a691b260538c2633a2a9036f6f1b90749338f17d1b0c2e18fb6b54b88d`；
  上游 GitHub tag `v0.1.9`；影响范围 `Jaal < 0.2.0`，修复于 v0.2.0）。
- 镜像：`jaal:0.1.9-day039`（role=`repro`），digest
  `sha256:34237630e38cd9b76b2dfd9ae7ef7f6f2271faf043c48f9a877f8200e70d68ed`，
  大小 327,510,044 字节（约 312 MiB），构建于 2026-12-27。
- 镜像命名：按配置的 `image_prefix` 约定，本交付镜像 tag 未加该前缀（交付文档 / PoC / 报告 /
  MANIFEST 均不含该敏感字面量）；容器名与抓包 tag 带唯一后缀 `day039`。
- 外部 tar：`/home/wsl/chat/docker_tar/jaal_0.1.9_day039.tar`（位于交付目录之外，不覆盖
  既有文件），sha256 `1f40c38f334c9e60add8733b5aa3113d02225d17bcfa88fae77824f5da2c3078`，
  337,047,552 字节；其 sha256 与字节数登记在 `MANIFEST.json` 的 `image.tar_sha256` /
  `image.tar_bytes`，校验/门禁时用 `--tar-dir /home/wsl/chat/docker_tar`。
- 保留的构建产物：基线镜像 `jaal:0.1.9-day039-before`
  （`sha256:4f31b8b704b57204ecd9d421c63e5e1f8c58047faaddb340febf551206087132`，
  1,472,098,268 字节）与构建目录 `/home/wsl/chat/jaal_0.1.9_build/`（`Dockerfile.before`、
  `Dockerfile.slim`、`victim.py`、`relay.py`、`entrypoint.sh` 等）。

导入与校验：

```bash
docker load -i /home/wsl/chat/docker_tar/jaal_0.1.9_day039.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep 'jaal:0.1.9-day039'
sha256sum /home/wsl/chat/docker_tar/jaal_0.1.9_day039.tar   # 与 MANIFEST image.tar_sha256 对比
```

## 2. 镜像与瘦身

- 瘦身 profile：`repro-rebuild`（repro 镜像允许重建瘦身）。
- 字节数：before = 1,472,098,268；after = 327,510,044；节省 1,144,588,224 字节（约 77.8%）。
- 瘦身手段（`image.slimming.methods`）：
  - `slim-base-python312-slim`：基线用完整 `python:3.12`（含工具链/文档），运行时改用
    `python:3.12-slim`；
  - `no-cache-dir-pip-install`：`pip install --no-cache-dir "jaal==0.1.9"`，不在镜像层保留
    pip 缓存（基线保留缓存）；
  - `single-layer-install`：依赖安装、字节码清理、缓存清理合并到一个 `RUN` 层（overlay2 下
    同层删除才真正减小体积）；
  - `drop-pycache-and-caches`：删除 site-packages 下 `__pycache__`、`/root/.cache`、`/tmp/*`。
- 运行时组成：`python:3.12-slim` + jaal 0.1.9（pip 实际解析依赖：dash 4.5.2、pandas 3.1.2、
  numpy 2.5.5、plotly 7.3.0、visdcc 0.0.63、dash_bootstrap_components 0.13.1）+
  `/app/victim.py`（jaal README quick start：`Jaal(edge_df, node_df).plot(host=127.0.0.1, port=8051)`）+
  `/app/relay.py`（容器内 TCP 中继 `0.0.0.0:8050 -> 127.0.0.1:8051`）+
  `/app/entrypoint.sh`。
- 启动方式（**推荐只绑宿主 `127.0.0.1`**；`work/out` 挂到容器 `/out` 用于 PoC 回读命令
  执行结果，未挂载时触发请求仍会执行但 PoC 落盘检查失败）：

  ```bash
  mkdir -p work/out
  docker run -d --name jaal-repro-day039 -p 127.0.0.1:18392:8050 \
      -v "$PWD/work/out:/out:rw" jaal:0.1.9-day039
  ```

  也可用 `docker run -itdP --name jaal-demo-day039 jaal:0.1.9-day039`；注意 **`-P` 会把端口
  发布到宿主所有接口**，且每次重建分配的宿主端口都不同，需 `docker port jaal-demo-day039`
  现查。
- 一键验证：`curl --noproxy '*' -H 'Host: 127.0.0.1:8050' http://127.0.0.1:18392/`
  应返回 HTTP 200 且页面含 `<title>Dash</title>`；容器日志显示
  `Dash is running on http://127.0.0.1:8051/`。
- 默认凭据：**无**（Jaal dashboard 没有登录/认证；这正是漏洞前提之一）。
- 已知现象 / 非直觉的坑：
  - 容器内 Jaal 只监听环回 `127.0.0.1:8051`（保留 `plot()` 默认 loopback 绑定），由
    容器内 `relay.py` 在 `0.0.0.0:8050` 转发；`Host`/`Origin` 原样透传。因此宿主访问
    `127.0.0.1:<host port>` 即可到达，但容器内直接 `curl 127.0.0.1:8050` 是 relay 端口。
  - 首次启动约需 5–10 秒（加载 GoT 数据集并构建布局）；启动前连接会被拒绝，重试即可。
  - 启动日志中的 `dash_html_components package is deprecated` 警告属正常
    （jaal 0.1.9 依赖 dash-bootstrap-components 0.13.1），不影响功能。
  - 默认示例数据为 jaal 自带的 Game of Thrones 网络（79 nodes / 174 edges）。
  - 容器内进程以 root 运行（仅演示用途，不代表生产部署）。
- 安全警告：本镜像内 Jaal dashboard 无认证且存在代码注入（CVE-2026-160220），仅可在隔离
  实验环境使用；**严禁暴露公网或不可信网络**。默认 `docker -P` 会发布到宿主所有接口。

## 3. 复现结果摘要

种子与扩展候选的完整证据、请求序列与判定依据见各自的 `REPORT-CVE-*.md`；证据摘要见 §4
自动生成状态表。

- 种子 `CVE-2026-160220`（CVSS 7.5 HIGH，CWE-95）——**PASS**：未认证
  `POST /_dash-update-component`，以 DNS-rebound 页面视角的 `Host`/`Origin`
  `rebind.attacker.test:8050` 提交 `filter_nodes="@pd.io.common.os.system('...')"`（以及
  `filter_edges`）→ HTTP 200，容器内进程以 `uid=0(root)` 执行命令并写出宿主挂载的标记文件
  （含本次 nonce、hostname）；对照：良性 filter（`index >= 0`/`index < 3`/`weight > 100`）
  正常返回 79/3 nodes、4 edges，攻击者 Host 的良性请求被接受但无副作用，触发前无标记文件，
  OPTIONS 预检无 `Access-Control-Allow-Origin`（普通跨源被浏览器拦截，需 DNS rebinding）。
- 扩展检索：`nvd-search.sh --seed CVE-2026-160220`，关键词 `jaal`（来源 `cpe`），通道
  `api+cveorg`（NVD API + CVE.org），命中 1（仅种子自身）/ 候选 0 / 已选 0；`source_errors:
  nvd-web`（网页未解析出 CVE 链接），警告：网页搜索不可用/无结果，降级 NVD API
  keywordSearch、使用 CVE.org 种子详情补全 CPE；另行直接核对 NVD API 与 CVE.org 搜索
  `jaal` 的 `totalResults`/`resultsTotal` 均为 1。无扩展候选可复现（未扩张）。候选文档：
  `docs/CVE-2026-160220-nvd-candidates.md`。

## 4. 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160220 | PASS | 100 | evidence/CVE-2026-160220.pcap | poc/cve-2026-160220.py | REPORT-CVE-2026-160220.md | jaal 0.1.9 unauthenticated /_dash-update-component from attacker Host/Origin rebind.attacker.test:8050: filter_nodes=@pd.io.common.os.system(...) -> HTTP 200, command ran in server process and wrote host-mounted work/out/CVE-2026-160220-RV-7c7193667f2021ca7d218b3b.txt ('uid=0(root) gid=0(root) groups=0(root)', 'NONCE=RV-7c7193667f2021ca7d218b3b', hostname 'a60bb8adf7b7', 'CVE-2026-160220-EXEC-OK-RV-7c7193667f2021ca7d218b3b'); filter_edges=@pd.io.common.os.system(...) -> HTTP 200 and wrote work/out/CVE-2026-160220-edge-RV-7c7193667f2021ca7d218b3b.txt ('uid=0(root) gid=0(root) groups=0(root)', 'CVE-2026-160220-EDGE-EXEC-OK-RV-7c7193667f2021ca7d218b3b'); controls: benign filter_nodes 'index >= 0' -> 79 nodes, 'index < 3' -> 3 nodes, filter_edges 'weight > 100' -> 4 edges (HTTP 200); same attacker Host/Origin benign filter -> HTTP 200 3 nodes with no marker; markers absent before trigger; OPTIONS preflight has no Access-Control-Allow-Origin (nonce=RV-7c7193667f2021ca7d218b3b) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 5. 复现与校验命令

```bash
# 1) 起环境（只绑宿主 127.0.0.1）
cd /home/wsl/chat/jaal_0.1.9
mkdir -p work/out
docker rm -f jaal-repro-day039 >/dev/null 2>&1 || true
docker run -d --name jaal-repro-day039 -p 127.0.0.1:18392:8050 \
    -v "$PWD/work/out:/out:rw" jaal:0.1.9-day039

# 2) 等就绪（HTTP 200 + <title>Dash</title>）
for i in $(seq 1 30); do
  code=$(curl -s --noproxy '*' -o /dev/null -w '%{http_code}' \
      -H 'Host: 127.0.0.1:8050' http://127.0.0.1:18392/)
  [ "$code" = 200 ] && break
  sleep 1
done

# 3) 抓包 + 跑 PoC + nonce 绑定 + 归档（pcap 已存在时加 --force）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh \
    poc/cve-2026-160220.py --target http://127.0.0.1:18392 \
    --cve CVE-2026-160220 --capture-port 18392 --update-manifest --force

# 4) 门禁
bash /home/wsl/yixuan_skills/vul/kit/scripts/clean-delivery.sh /home/wsl/chat/jaal_0.1.9 \
    --tar-dir /home/wsl/chat/docker_tar
```

## 6. 这个环境不展示什么（边界）

- 只验证了 **Jaal 0.1.9**（受影响版本）；0.2.0 的修复行为（Host 校验 403、过滤表达式白名单）
  只在临时容器里做过参考验证，不属于交付镜像证据（详见 `REPORT-CVE-2026-160220.md` §7）。
- **真实浏览器 DNS rebinding 端到端流程未演示**：PoC 在 HTTP 层模拟 DNS-rebound 页面的同源
  请求（`Host`/`Origin` 为攻击者域名）；`OPTIONS` 预检无 `Access-Control-Allow-Origin` 的对照
  说明为何需要 rebinding。
- 未覆盖 `plot(host="0.0.0.0")`、`create()` 自托管模式；search/color/size 回调未测（不走
  `DataFrame.query()`）。
- 镜像内代码注入依赖 pandas `DataFrame.query()` 的调用帧解析行为，镜像内 pandas 3.1.2 实测有效。
