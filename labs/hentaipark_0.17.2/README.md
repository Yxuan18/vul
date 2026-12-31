# HentaiPark 0.17.2 —— 复现镜像 + CVE-2026-162003 复现交付

本目录是交付根目录：一个 HentaiPark **0.17.2** Web 服务复现镜像（`role=repro`，容器内 Node.js
Web API 服务，端口 8787/tcp），以及 CVE-2026-162003（Web API `onRequest` 钩子用未解码 URL 判断
`/api/v1/` 前缀，未认证请求把路径首字符百分号编码成 `/%61pi/v1/...` 即可跳过会话/CSRF/Origin/Host
校验，读取与修改设置、导出含 cookies/API key 分区的备份）的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、slimming）
- 漏洞报告：`REPORT-CVE-2026-162003.md`
- PoC：`poc/cve-2026-162003.py`；证据：`evidence/CVE-2026-162003.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162003 | PASS | 116 | evidence/CVE-2026-162003.pcap | poc/cve-2026-162003.py | REPORT-CVE-2026-162003.md | 编码路径 /%61pi/v1/settings 无会话 HTTP 200（对照 /api/v1/settings HTTP 401），未认证 PATCH 改设置 theme=light/badgeUnread=false 成功 version 2->3，未认证导出 parkbak（119970B，webBackup.manifest.format=hentai-park-web-backup）与 HPENC001 加密备份（含 accounts/cookies/tavernConnectionSecrets，43965B）；pcap 116 帧覆盖 10 个请求与响应且含 nonce |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 交付镜像 tag：`hentai-park:0.17.2`；digest：
  `sha256:682dd8bf836db538c697ec055ea4557e271dd4d7419279b45cd365810c7d6515`
- 交付 tar：放在交付目录之外的外部 tar 目录（本轮为 `/home/wsl/chat/docker_tar/hentai-park-0.17.2-w021.tar`），
  `tar_bytes=729287168`，`tar_sha256=2145b98b463bff303358d61b06f820b035f6536f2e7968faab8a7b2811ca9615`
  （以 `MANIFEST.json` 的 `tar_sha256` / `tar_bytes` 为准；交付目录内不含 tar）
- 构建来源：上游发布镜像 `docker.1ms.run/drdon1234/hentai-park:0.17.2` 的 amd64 OCI 层（对应上游
  v0.17.2 源码，受影响版本）；本机按 OCI 层并行下载（镜像 1ms 单连接过慢）后拼装 `docker load`，
  再经“删除 `/opt/browsers`（Chromium 浏览器，约 705 MB 内容）+ 删除 doc/man/locale + export/import
  扁平化”重建为最终镜像，并在最终镜像内置演示用 `AUTH_TOKEN` 与 `WEB_DATA_KEY_DIR`
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：`profile=repro-rebuild`，
  `before_bytes=1621174036`（上游 0.17.2 镜像）→ `after_bytes=712976600`，
  `methods=["strip-playwright-browsers","remove-docs-man-locale","flatten-export-import"]`，
  `verified_digest` 与镜像 digest 一致

## 导入镜像

```bash
docker load -i <外部 tar 目录>/hentai-park-0.17.2-w021.tar
docker images --format '{{.Repository}}:{{.Tag}}' | grep ':0\.17\.2$'   # 应看到 hentai-park:0.17.2
sha256sum <外部 tar 目录>/hentai-park-0.17.2-w021.tar   # 与 MANIFEST.json 的 tar_sha256 / tar_bytes 对照
docker image inspect hentai-park:0.17.2 --format '{{.Id}}'   # 与 MANIFEST.json 的 image.digest 对照
```

## 启动

```bash
docker run -d --name hentaipark-w021 -p 127.0.0.1::8787 hentai-park:0.17.2
docker port hentaipark-w021    # 8787/tcp -> 127.0.0.1:<随机宿主端口>；-P/随机端口每次重建都会变，需现查
PORT=$(docker port hentaipark-w021 8787/tcp | sed 's/.*://')
for i in $(seq 1 30); do curl -s --noproxy '*' "http://127.0.0.1:$PORT/health" | grep -q '"ok":true' && break; sleep 1; done
```

- 容器内端口：`8787/tcp`（Web API + 前端静态资源同一端口）
- 镜像内置默认环境变量：`WEB_SESSION_MODE=server`、`HOST=0.0.0.0`、`PORT=8787`、`DATA_DIR=/data`、
  `DOWNLOAD_DIR=/data/downloads`、`WEB_DATA_KEY_DIR=/var/lib/park-keys`
- **默认凭据**：`AUTH_TOKEN=park-repro-token-0123456789abcdef`（仅用于本地复现的演示值，满足 ≥16 字符）；
  可用环境变量覆盖：`docker run ... -e AUTH_TOKEN='<你的随机凭据>' hentai-park:0.17.2`。
  server 模式的登录接口在 `POST /api/v1/session/login`（`{"token":"<AUTH_TOKEN>"}`）；
  CVE 复现不需要登录。
- 数据默认在容器内 `/data`（匿名卷）；如需持久化可 `-v <宿主目录>:/data`（宿主目录须允许 uid 1000 读写）。
  实例密钥自动生成在 `/var/lib/park-keys/instance.key`（容器可写层）；如挂载该目录请在重建时保留。

## 一键验证

```bash
curl -s --noproxy '*' "http://127.0.0.1:$PORT/health"     # 期望 200，{"ok":true,...,"worker":"ready"}
curl -s -o /dev/null -w '%{http_code}\n' --noproxy '*' "http://127.0.0.1:$PORT/"   # 200，HTML 含 <title>HentaiPark</title>
python3 poc/cve-2026-162003.py --target "http://127.0.0.1:$PORT"    # 末行 REPRO_VERDICT: PASS ...
```

## 已知现象

- 首次启动约 2–5 秒就绪；`/health` 返回 `{"ok":true,...,"database":"ready","worker":"ready"}`。
- 镜像已删除 `/opt/browsers`（Chromium）与文档文件以瘦身：依赖浏览器的功能（浏览器网络执行器、
  源码站点登录浏览器、网页游戏/播放器截图等）**不可用**，`/var/lib/park-keys` 首次启动会生成新的
  实例密钥。以上不影响本 CVE（API 认证绕过）的复现。
- `PATCH /api/v1/settings` 等写接口需要 `Idempotency-Key` 请求头（或 body 里的 `requestKey`），
  这是正常客户端行为，不是鉴权；PoC 已带。
- 漏洞触发后实例的 `theme` 会被改成 `light`、`badgeUnread` 改成 `false`、设置版本自增，属预期现象。
- 通过 `docker start` 重启容器后内存会话会清空，需要重新用 AUTH_TOKEN 登录（漏洞复现不受影响）。

## 安全声明

- 默认 AUTH_TOKEN 是**公开的演示弱凭据**；该镜像仅用于隔离环境的漏洞复现与研究，
  **严禁暴露到公网或不可信网络**。只绑定 `127.0.0.1` 或可信内网，用防火墙限制来源。
- 容器以非 root 用户（uid 1000）运行；启动命令不要加 `--privileged`、`--network host` 等。

## 交付边界（这个环境不展示什么）

- 只验证受影响版本 **0.17.2**（公告区间 0.14.5 – <0.17.3 的代表版本）；未构建 0.17.3 修复版做动态对照
  （修复提交 `6803c62121d6633b7070494b85971666ce9861cc` 改用 `request.routeOptions.url`）。
- 本镜像为全新实例，不含任何真实站点 Cookie 或模型 API key；PoC 验证了未认证请求可导出
  `accounts`/`cookies`/`tavernConnectionSecrets` 受保护分区（返回 `HPENC001` 加密备份），但未在
  已有真实凭据的实例上解密查看明文。
- 未测试开启应用锁（App Lock PIN）的实例；只测默认无 PIN 的 server 模式。
- 浏览器相关功能因瘦身不可用（见“已知现象”）。

## 边界与取证

- 证据链（PCAP/nonce/sha256）与判定标准见 `REPORT-CVE-2026-162003.md`；结构门禁与动态验证分开复核。
- tar 与镜像名不含内部镜像命名空间前缀，导入后按 `hentai-park:0.17.2` 引用即可。
