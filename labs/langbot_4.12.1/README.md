# LangBot 4.12.1 漏洞复现交付（CVE-2026-105159）

langbot-app/LangBot `v4.12.1`（受影响区间 4.11.0-beta.5 ≤ x < 4.12.2；上游 release tag `v4.12.1`，镜像内源码与官方发布镜像逐字节一致、未打补丁）的漏洞复现镜像与证据。
本交付为 `repro` 最小复现镜像（不是完整固件/整机仿真）。构建上下文与未改动上游源码在交付前归档到兄弟目录 `<项目>_build/`。

## 1. 交付物

| 项 | 值 |
|---|---|
| 镜像（本地名） | `langbot:4.12.1`（同镜像亦打配置前缀标签；本文件不写该前缀字面量） |
| 镜像 digest | `sha256:25995d1c3ec1ebb7f16de80a8f80f35f46a6793f739bea61a3d9ea8820bac4a1` |
| 镜像角色 / 体积 | `repro` / 799,474,629 字节（约 762 MiB） |
| 外部 tar | 位于交付目录**之外**的外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar`），文件名带配置前缀，按 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 校验 |
| tar sha256 | `612829b00d9686aecadcf1e5d4073e5a498cd84884726b65e23eb9a4c4f4f80c` |
| tar 字节数 | `830509568` |

外部 tar 的获取：向交付人索取交付目录之外 tar 目录中的 `*langbot-4.12.1.tar`（tar 按约定不放进本交付目录）。
在 tar 目录内校验并导入（自发现文件名，避免写入内部前缀字面量）：

```bash
sha256sum *langbot-4.12.1.tar      # 应为上面的 tar_sha256
docker load -i *langbot-4.12.1.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep 'langbot:4.12.1'
```

（`docker load` 后镜像名为 `langbot:4.12.1`，同时也带有配置前缀标签，指向同一 digest。）

## 2. 镜像瘦身审计

| 字段 | 值 |
|---|---|
| profile | `repro-rebuild` |
| before_bytes | `1002481092`（上游官方发布镜像 `rockchin/langbot:v4.12.1`，digest `sha256:c4e724842873…`，1,002,481,092 字节） |
| after_bytes | `799474629`（最终镜像实测 `docker image inspect --format '{{.Size}}'`） |
| methods | `rebuild-on-clean-python312-slim-trixie-base`, `drop-node-npm-runtime`, `drop-docker-ce-cli-and-gnupg`, `drop-nsjail-and-sandbox-libs`, `drop-ffmpeg-and-audio-codecs`, `keep-only-runtime-source-paths`, `drop-web-build-sources-keep-dist` |
| verified_digest | `sha256:25995d1c3ec1ebb7f16de80a8f80f35f46a6793f739bea61a3d9ea8820bac4a1` |

做法：把官方镜像的 `/app/.venv`、`/app/src`、`/app/sdk`、`/app/res`、`/app/web/dist`、`main.py`、`pyproject.toml`、`uv.lock` 原样拷到干净的 `python:3.12-slim-trixie` 底座上，去掉仅服务可选 Box 沙箱/语音转码的 node+npm、docker-ce-cli、nsjail、ffmpeg 与源码树其余目录。
瘦身后已重新跑 `repro-verify.sh`（REPRO_VERIFY: PASS），`MANIFEST.json` 中 CVE 的 `verified_on` 与 `slimming.verified_digest` 均等于最终镜像 digest。

## 3. 启动与访问

LangBot 官方部署是**两个容器**（核心 + 插件运行时，同一镜像），本交付同样需要两个容器、放在一个私有 user-defined 网络里（核心按主机名 `langbot_plugin_runtime` 连插件运行时；**不要**用 `--network host`）：

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'langbot:4.12.1' | head -1)
docker network create langbot-net
docker run -d --name langbot_plugin_runtime --network langbot-net "$IMG" \
    uv run --no-sync -m langbot_plugin.cli.__init__ rt
docker run -d --name langbot-core --network langbot-net -p 127.0.0.1:0:5300 "$IMG"
PORT=$(docker port langbot-core 5300/tcp | cut -d: -f2)
echo "http://127.0.0.1:$PORT/"
```

- 容器内服务端口：`5300`（WebUI 与 HTTP API 同源同端口；`/api/v1/*` 为 API，其余为 WebUI 静态文件）。
- 若改用 `docker run -itdP`：`-P` **每次重建都会重新分配宿主端口**，必须用 `docker port <容器> 5300/tcp` 现查；且 `-P` 会把端口发布到宿主所有接口（见 §7 安全声明）。
- 首次启动约 25–30 秒就绪；日志出现 `Connected to instance-scoped plugin runtime.` 后消息处理才完整可用（见 §6）。
- 数据（SQLite、`data/` 配置与媒体存储）在容器内 `/app/data`，未挂卷，重建容器即全新实例。

## 4. 默认凭据

- LangBot 4.12.1 出厂**没有默认账号**：首次访问 `/api/v1/user/init` 处于「未初始化」状态，任何人可提交第一组邮箱/口令建立唯一管理员（安装向导同一接口）。
- 本复现环境的 PoC 会在未初始化时建立固定账号：`admin@langbot.local` / `LangBot-Repro-2026!`，并用它创建 `web_page_bot` 嵌入机器人。**这不是产品默认值**，仅本复现环境使用；请勿在真实实例沿用。
- 没有可覆盖凭据的环境变量。

## 5. 一键验证

```bash
curl -s "http://127.0.0.1:$PORT/api/v1/system/info"      # -> JSON: "version":"v4.12.1"
curl -s -o /dev/null -w '%{http_code} %{content_type}\n' "http://127.0.0.1:$PORT/"   # -> 200 text/html; charset=utf-8（WebUI）
```

漏洞复现（未认证攻击 + 对照，全部断言通过则末行 `REPRO_VERDICT: PASS`）：

```bash
REPRO_NONCE=manual-nonce-123 python3 poc/cve-2026-105159.py --target "http://127.0.0.1:$PORT"
```

（PoC 会幂等完成管理员/`web_page_bot` 的部署前置，再走未认证 embed WebSocket 写入 `data:text/html` 图片 → 未认证 GET 媒体端点拿回 `text/html` 攻击者页面；详见 `REPORT-CVE-2026-105159.md`。）

## 6. 已知现象（不是坏了）

- **必须同时起插件运行时容器**：只起核心容器时，日志会周期性出现 `Plugin runtime reconnection failed ... Name or service not known`；发消息会等 30 秒插件通知超时后被放弃（`Plugin notification for message.received failed: Plugin runtime is reconnecting; not ready after 30 seconds`），媒体不会落盘。按 §3 起 `langbot_plugin_runtime` 即可。
- **Box 沙箱警告**：日志里 `Failed to connect to Box runtime (ws://langbot_box:5410/rpc/ws)` 是可选 `langbot_box` 服务未启用时的正常告警（`LangBot Box runtime unavailable, sandbox features disabled`），不影响 HTTP 核心与漏洞复现。
- **WebSocket 握手需要 `Origin` 头**：Quart-CORS（`allow_origin='*'`）会让不带 `Origin` 的 WebSocket 握手直接得到 `400`（hypercorn h11 报 `can't handle event type Response`）。浏览器/`curl ws://` 之外的裸 socket 客户端记得带 `Origin`；PoC 已带。
- **首次创建机器人可能慢**：插件运行时尚未连上时，`POST /api/v1/platform/bots` 会等 Runner 默认配置约 30 秒才返回；连上后通常很快。
- **WebUI 用 `localStorage` 的 `token` 作 Bearer**（`web/src/app/infra/http/BaseHttpClient.ts`），所以同源脚本能直接读走登录令牌——这正是本漏洞危害所在。
- 媒体内容存在数据库/存储里（`media_cache/<xxh3_128>.<ext>`），容器内 `/app/data/storage/` 可能是空的，不代表没落盘。
- 镜像内未安装 node/npm/ffmpeg/nsjail/docker-cli（瘦身时去掉了）；音视频转码与沙箱执行类功能不可用，与漏洞复现无关。
- 容器以 root 运行（未做降权）；仅用于本地复现。

## 7. 安全声明

- 本镜像复现的是**未认证写入 + 未认证读取公开媒体的存储型 XSS**（CVE-2026-105159）。`web_page_bot` 嵌入挂件默认关闭人机校验（`turnstile_secret_key=""`）、`/api/v1/files/media/<filename>` 端点无认证、首次 `/api/v1/user/init` 在未初始化时可被任何人抢先建管理员。**严禁暴露到公网或不可信网络**，仅限本机/隔离实验网使用。
- 建议按 §3 用 `-p 127.0.0.1:0:5300` 只绑定回环；不要用 `-P` 或 `--network host`（`-P` 会发布到宿主所有接口）。
- 复现实验结束后请 `docker rm -f langbot-core langbot_plugin_runtime` 并 `docker network rm langbot-net`。

## 8. 本环境不展示什么（边界）

- 只在受影响版本 `v4.12.1`（最后受影响 release）上验证；未在 4.11.x 逐一验证。
- 写入路径用默认 `web_page_bot` 嵌入挂件 WebSocket（未认证）触达 `MediaCache.externalize_chain_dump()`；未启用 Lark/WeCom/WeComBot/OneBot 等聊天适配器（上游 issue 列出的另一类入站来源，走同一条落盘代码路径）。
- 没有在真实浏览器里执行页面脚本，也没有把 `localStorage.token` 实际外带：证据到「同源响应 `text/html`、无 `X-Content-Type-Options`、响应体为含 `<script>` 的攻击者字节」这一层，另附 WebUI 从 `localStorage` 取 token 的源码位置。
- 未做扩展候选复现：NVD/CVE.org 检索（`docs/CVE-2026-105159-nvd-candidates.md`）命中 8 条，7 条候选全部是 `version-mismatch`（影响更早版本），`selected=0`，未复现任何候选。
- 未评估修复版本（v4.12.2 起）的行为对比。

## 9. 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-105159 | PASS | 158 | evidence/CVE-2026-105159.pcap | poc/cve-2026-105159.py | REPORT-CVE-2026-105159.md | LangBot v4.12.1 未认证 embed WebSocket 提交 data:text/html 图片 → 存为 /api/v1/files/media/06cf300573132ff04137ec9b0a4a2930.html → 未认证 GET 返回 text/html 且无 nosniff，响应体为含 <script> 的 HTML(166 字节) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
