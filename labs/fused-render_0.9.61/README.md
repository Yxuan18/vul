# fused-render 0.9.61 —— 复现镜像 + CVE-2026-160238 复现交付

本目录是交付根目录：一个 fused-render **0.9.61**（PyPI 包 `fused-render`）的单容器漏洞复现镜像
（`role=repro`），以及种子 CVE-2026-160238 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、瘦身审计、CVE 条目、nonce、PCAP 绑定）
- 复现报告：`REPORT-CVE-2026-160238.md`
- PoC：`poc/cve-2026-160238.py`；证据：`evidence/CVE-2026-160238.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160238-nvd-candidates.md`

## 漏洞一句话

**CVE-2026-160238**（CWE-346，CVSS 3.1 7.5 HIGH，种子）：fused-render < 0.9.62 的本地服务
（`fused_render/server/routers/terminal.py`）只靠 `X-Fused: 1` 自定义头挡住跨站盲 POST，
**从未校验 HTTP `Host` 头**。恶意网页把自己的域名 DNS rebinding 到 127.0.0.1 后即与本地服务同源，
可带 `X-Fused: 1` 调用 `POST /api/terminal` 创建 pty 会话、`POST /api/terminal/{sid}/input`
写入命令、`GET /api/terminal/{sid}/text` 读回输出，以运行服务的本地用户身份执行任意命令。
0.9.62（commit `5ce647d`）新增 `LoopbackHostOnly` ASGI 中间件，对非 `/v1` 请求校验 Host 必须为
loopback（127.0.0.1 / localhost / ::1 / `*.localhost`），否则返回 421。

## 镜像

- 交付镜像 tag：`fused-render:0.9.61-day043`
- digest：`sha256:20fa984354495ecbb52060f3bd24bae0e14fd4d495a730f1c71b122db3e56b25`
- 大小：355,699,693 字节（瘦身前 baseline 767,850,555 → 最终 355,699,693；
  `profile=repro-rebuild`，methods：`multi-stage-build`、`shared-deps-single-venv`、
  `patched-version-no-deps-target-dir`、`drop-pip-setuptools-from-venv`、`no-bytecode-compile`、
  `same-layer-cleanup`）
- 来源/构成：PyPI wheel `fused_render-0.9.61-py3-none-any.whl`（sha256
  `f3eba27872a783c22203a66d85a9f3986d0a4f063bedc531577e8c57a8171a10`）原样安装到
  `/opt/venv`（Python 3.12 venv，含依赖）；修复对照版 `fused_render-0.9.62-py3-none-any.whl`
  （sha256 `3175a6440cded9d8c2f15f6ca52062f81baa9e20d4f15a7309b5181b97343f4b`）以
  `--no-deps --target /opt/fr62` 安装，运行时用 `PYTHONPATH=/opt/fr62` 选择。两者 `Requires-Dist`
  完全一致，因此共享依赖。未修改任何应用代码。
- 构建材料与日志归档在兄弟目录 `../fused-render_0.9.61_build/`（含 Dockerfile、start-lab.sh、
  tcp-relay.py、wheel、构建日志）。

### 容器内服务与配置

| 项 | 值 |
|---|---|
| 端口 | 容器内 `18100/tcp` → TCP relay → `127.0.0.1:8100`（fused-render **0.9.61**，受影响）；`18101/tcp` → TCP relay → `127.0.0.1:8101`（fused-render **0.9.62**，修复对照） |
| 启动命令 | `start-lab.sh`：`python3 tcp-relay.py 18100 8100 18101 8101`；`/opt/venv/bin/fused-render open /srv/app --port 8100 --no-browser`；`PYTHONPATH=/opt/fr62 /opt/venv/bin/fused-render open /srv/app --port 8101 --no-browser` |
| 运行用户 | `fused`（uid 1001，非 root）；`HOME=/home/fused` |
| Lab 数据 | `/srv/app/index.html`（静态页，作为 `fused-render open` 的起始 app） |
| 认证 | 无（`X-Fused: 1` 是 CSRF 护栏，不是认证） |

**为什么有 TCP relay**：fused-render 的本地服务硬编码绑定容器内 `127.0.0.1`，而 Docker 发布端口
无法直达容器 loopback。镜像内的纯 Python TCP relay 在 `0.0.0.0:18100/18101` 原样转发字节到
`127.0.0.1:8100/8101`（HTTP `Host` 头逐字节透传，不改变漏洞语义）。容器内 18100/18101 监听在
容器网络命名空间内；宿主机发布时只绑 `127.0.0.1`。

## 导入镜像

```bash
# tar 位于交付目录之外的外部目录（本机为 /home/wsl/chat/docker_tar/，文件名 fused-render_0.9.61_day043.tar），
# 不在交付目录内；校验和以 MANIFEST.json 的 image.tar_sha256 / image.tar_bytes 为准（无伴生 .sha256 文件）：
cd /home/wsl/chat/docker_tar
sha256sum fused-render_0.9.61_day043.tar   # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker load -i fused-render_0.9.61_day043.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':0\.9\.61-day043$'
```

## 启动

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name fused-render-day043 \
  -p 127.0.0.1::18100 -p 127.0.0.1::18101 fused-render:0.9.61-day043
# 端口每次重建都重新分配，必须用 docker port 现查：
V=$(docker port fused-render-day043 18100/tcp | head -1 | sed 's/.*://')   # 0.9.61（受影响）
P=$(docker port fused-render-day043 18101/tcp | head -1 | sed 's/.*://')   # 0.9.62（修复对照）
```

就绪约 1–3 秒，两个服务都提供 `GET /api/health`：

```bash
curl -s --noproxy '*' "http://127.0.0.1:$V/api/health"   # {"version":"0.9.61",...}
curl -s --noproxy '*' "http://127.0.0.1:$P/api/health"   # {"version":"0.9.62",...}
```

### 复现验证

```bash
# 单独跑 PoC（手动 nonce；--patched-port 可用 REPRO_PATCHED_PORT 或 --patched-port 指定）
REPRO_NONCE=RV-demo-160238 REPRO_PATCHED_PORT=$P \
  python3 poc/cve-2026-160238.py --target "127.0.0.1:$V"

# 完整门禁验证（自动生成 nonce、抓包、归档、校验 PCAP 含 nonce、回写 MANIFEST）
bash <插件>/kit/scripts/repro-verify.sh poc/cve-2026-160238.py \
  --target "127.0.0.1:$V" --cve CVE-2026-160238 \
  --capture-filter "tcp port $V or tcp port $P" --update-manifest --project .
```

PoC 断言（全部作用在响应内容/命令实际输出上）：loopback Host 对照可正常执行命令；rebound Host
不带 `X-Fused` → 403；rebound Host + 同域 Origin + `X-Fused: 1` 在 0.9.61 创建 pty 会话并执行
`printf 'PWNED-%s-uid%s\n' '<nonce>' "$(id -u)"`，从 `/text` 读回 `PWNED-<nonce>-uid1001`；
同样的 rebound Host 在 0.9.62 上返回 421 拒绝。最后删除本次创建的所有会话。

## 已知现象（预期行为，不是镜像坏了）

- 容器启动后 18100/18101 可能短暂不可用（1–3 秒内两个 Python 服务才监听完毕）；用 `/api/health` 轮询。
- 启动日志里两个服务都打印 `fused-render open at http://127.0.0.1:8100/...` / `:8101/...`；这是
  容器内地址，宿主请用 `docker port` 得到的端口。
- 容器内 18100/18101 两个 relay 监听在 `0.0.0.0`（容器网络命名空间内），宿主机是否可达只取决于
  `docker run -p` 的绑定；**请始终用 `-p 127.0.0.1::...`**，不要把端口发布到公网或不可信网络。
- 0.9.62 拒绝非 loopback Host 时，uvicorn 访问日志显示 `421 Misdirected Request`，详细告警
  `refused a http addressed to [...]` 写在其日志文件 `/home/fused/logs/` 下（不在 stdout）。
- `fused-render open` 是 lean 模式，只启动单 app 渲染/终端所需子系统；没有 `~/Fused`
  工作区扫描、AI/Claude 探针等 `serve` 模式后台任务。

## 本环境不展示什么

- 不在真实浏览器里做 DNS rebinding；PoC 直接构造 rebinding 后浏览器会发送的 `Host`/`Origin` 头
  （浏览器本身不允许 JS 设置 Host，这正是漏洞依赖的机制）。
- 不覆盖桌面原生入口 `fused_render/app.py`、`fused-render serve` 完整模式（需 `[cli]` extras）与
  WebSocket `/api/terminal/{sid}/stream`；0.9.62 的修复同时覆盖这些入口（`LoopbackHostOnly`
  包在 `cli.py` 的 serve/open 与 `app.py` 上，`ws_origin_ok` 同步校验 loopback Host）。
- 容器内服务以非 root 用户 `fused`（uid 1001）运行；漏洞给攻击者的权限上限即该用户权限，
  不演示容器逃逸。

## 安全声明

本镜像仅用于本地漏洞复现与教学研究。镜像内服务无认证，且内置的 TCP relay 在容器内监听
`0.0.0.0`；**严禁把宿主发布端口暴露到公网或不可信网络**，务必只绑定 `127.0.0.1`。
测试完成后用 `docker rm -f fused-render-day043` 清理容器。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160238 | PASS | 172 | evidence/CVE-2026-160238.pcap | poc/cve-2026-160238.py | REPORT-CVE-2026-160238.md | fused-render 0.9.61 accepted Host: rebind.attacker.example:32920 with X-Fused and created a pty session; POST /api/terminal/{sid}/input executed the shell command and GET /api/terminal/{sid}/text returned PWNED-RV-66cdd2d010f12176efb340c0-uid1001 (uid of the container user running the server); controls: loopback Host worked, rebound Host without X-Fused -> 403, patched 0.9.62 same rebound Host -> 421 'this server answers only to localhost and 127.0.0.1' |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
