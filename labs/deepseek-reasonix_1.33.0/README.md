# DeepSeek-Reasonix 1.33.0 —— 复现镜像 + CVE-2026-156855 (`reasonix serve` DNS 重绑定绕过 CSRF 守卫) 复现交付

本目录是交付根目录。包含一个基于 DeepSeek-Reasonix **1.33.0**（官方 linux-amd64 release 二进制）
的复现镜像（`role=repro`）与一条种子漏洞的复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156855`（CWE-346，CVSS 3.1 **8.8 HIGH**）：`reasonix serve` 在 v1.33.0 里既
  不校验 `Host` 也不校验 `Origin`，默认 `auth_mode = "none"`；DNS 重绑定页面成为同源后可以绕过
  `csrfGuard` 的 `application/json` 限制，驱动 `POST /bypass`、`POST /submit`、读取
  `GET /history`（执行命令、读取会话记录）。修复版本 1.34.0 新增 `internal/serve/hostguard.go`
  的 Host 白名单（非 loopback Host 返回 HTTP 421）。
- 扩展 `CVE-2026-156856`（NVD CVSS 3.1 4.3，`discovered_from=CVE-2026-156855`）：
  v1.33.0 的 `write_file`/`edit_file`/`multi_edit` 的 `Preview()` 不做 `confinePreview` 越界检查，
  模型给出的工作区外绝对路径会被读出来并写进 `ToolDispatch` 事件的 `diff` 字段，经 `GET /events`
  （SSE）与会话日志泄漏；1.34.0 在 `Preview()` 里加了 `confinePreview` 后不再泄漏。
- 镜像里同时跑 **1.33.0（漏洞目标，容器端口 18787）** 与 **1.34.0（修复对照，容器端口 18788）**；
  还有一个本地 mock OpenAI 兼容模型（`127.0.0.1:18180`），让 `POST /submit` 不依赖任何外部 LLM API。

交付契约与证据：

- `MANIFEST.json` —— 镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP sha256/帧数
- `REPORT-CVE-2026-156855.md` / `REPORT-CVE-2026-156856.md` —— 漏洞复现报告（含 pcap 逐请求/响应摘要、对照表、边界）
- `poc/cve-2026-156855.py` / `poc/cve-2026-156856.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT:`）
- `evidence/CVE-2026-156855.pcap` / `evidence/CVE-2026-156856.pcap` + `evidence/SHA256SUMS` + `evidence/MAP.tsv`
- `docs/CVE-2026-156855-nvd-candidates.md` —— NVD/CVE.org 关键词扩展检索候选文档
- `deepseek-reasonix_1.33.0.tar` —— 镜像交付物（校验以 MANIFEST 的 `tar_sha256`/`tar_bytes` 为准）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156855 | PASS | 180 | evidence/CVE-2026-156855.pcap | poc/cve-2026-156855.py | REPORT-CVE-2026-156855.md | v1.33.0: 恶意 Host/Origin POST /bypass 204 + /submit 202 排队 bash 写命令, 恶意 Host POST /bypass on 204 自动批准后执行 (uid=1000(reasonix), 输出 EXEC-EI-4r6no232nqro79n7p15pqs5o), 恶意 Host GET /history 200 读到含 nonce 的会话; 对照 text/plain POST 415, 1.34.0 同请求全部 421 |
| CVE-2026-156856 | PASS | 159 | evidence/CVE-2026-156856.pcap | poc/cve-2026-156856.py | REPORT-CVE-2026-156856.md | v1.33.0: 恶意 Host 订阅 /events，submit 诱发 write_file(/opt/outside-secret/outside-secret.txt) 预览，SSE ToolDispatch diff 泄漏 OUTSIDE-SECRET-DO-NOT-LEAK-7f3a9c（含旧文件内容）；1.34.0 同调用无 diff 无泄漏、恶意 Host GET /events 421 |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准，无 .tar.sha256 伴生文件）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'deepseek-reasonix:1.33.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST.json 的 image.digest

# 3) 导入回环校验后的镜像 digest
#    sha256:f4c1811ae71cfd8b391176a42b4a3ee4917188ab1ccaa2e4ecc7a7e62c3c0d17
```

说明：本地构建标签带本机私有命名空间前缀（见 `docker images` 输出与 tar 内 RepoTags），
MANIFEST 的 `image.tag` 只记录 `deepseek-reasonix:1.33.0` 这段仓库名:版本；导入后按上面的
`grep` 取实际镜像名即可。

## 启动与访问

```bash
docker run -d --name reasonix-repro \
  -p 127.0.0.1:18087:18787 -p 127.0.0.1:18088:18788 "$IMG"

docker port reasonix-repro     # 确认 18787/18788 的映射；显式 -p 时宿主端口固定为 18087/18088
```

- 容器端口 **18787** → 容器内 `127.0.0.1:8787` 的 **reasonix serve v1.33.0**（漏洞目标）
- 容器端口 **18788** → 容器内 `127.0.0.1:8788` 的 **reasonix serve v1.34.0**（修复对照）
- 容器内还有 `127.0.0.1:18180` 的 mock OpenAI 兼容模型（仅由两个 reasonix 进程内部访问）
- 两个端口都是原始 TCP 转发（转发器不改写 `Host` 头），因此可以用
  `Host: evil.example:18087` 这种任意 Host 访问来模拟 DNS 重绑定流量。
- 等待约 3-5 秒就绪；`docker logs reasonix-repro` 会打印 mock、两个 forwarder、两个 serve 的
  启动行。`auth_mode` 为 `none`（上游默认），没有登录口令/凭据。

如果不是固定端口映射（例如用 `-P`），端口由 docker 每次重新分配，用 `docker port` 现查；
PoC 的 `--control-port` 可显式指定修复版端口（默认取 `--target` 端口 +1）。

## 一键验证

```bash
# 目标版存活（应 200）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18087/status
# 修复版存活（应 200）
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18088/status

# 漏洞复现 PoC（末行应 REPRO_VERDICT: PASS ...）
python3 poc/cve-2026-156855.py --target http://127.0.0.1:18087

# 带抓包的一体化严格验证（需要 dumpcap；末行应 REPRO_VERIFY: PASS）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-156855.py \
  --target http://127.0.0.1:18087 --cve CVE-2026-156855 \
  --capture-filter "tcp port 18087 or tcp port 18088" --iface lo \
  --force --update-manifest
```

PoC 关键判定：`127.0.0.1:18087` 上恶意 `Host/Origin` 的 `POST /submit` 返回 202（挂起待审批的
写命令）→ 恶意 `POST /bypass {"on":true}` 返回 204 放行 → 恶意 `GET /history` 返回 200 且
包含 `uid=1000(reasonix)` 与 `EXEC-<nonce 的 ROT13>`；`127.0.0.1:18088`（1.34.0）同请求全部
421，`text/plain` 简单跨站 POST 被 415 拒绝（对照）。

## 镜像构成（与上游的差异）

- 基础镜像 `docker.1ms.run/library/python:3.12-slim`；`reasonix` 是官方 release 的
  **静态** linux-amd64 二进制（v1.33.0 / v1.34.0，构建期 `sha256sum -c` 断言）。
- 启动方式：`python3 /opt/repro/supervisor.py` 作为容器主进程，以非 root 用户 `reasonix`
  （uid 1000）运行：mock 模型（127.0.0.1:18180）+ `reasonix serve --no-open --addr
  127.0.0.1:8787`（v1.33.0，cwd `/home/reasonix/ws133`，`REASONIX_HOME=/home/reasonix/h133`）
  + `reasonix serve --no-open --addr 127.0.0.1:8788`（v1.34.0，cwd `/home/reasonix/ws134`，
  `REASONIX_HOME=/home/reasonix/h134`）+ 两个 TCP 转发器（0.0.0.0:18787→8787、
  0.0.0.0:18788→8788）。reasonix 必须绑 `127.0.0.1`：1.34.0 的 hostGuard 在通配绑定时会自动关闭。
- `config.toml`（两个 `REASONIX_HOME` 各一份，`/opt/repro/config.toml` 原始件）：
  - `default_model = "mock"` + `[[providers]] kind="openai" base_url="http://127.0.0.1:18180/v1"`
    —— 指向镜像内 mock 模型，**这是与上游默认配置的主要差异**（评测环境没有真实 LLM API 密钥）。
  - `[serve] auth_mode = "none"` —— 上游默认值，未改。
  - `[sandbox] bash = "off"` —— 普通容器内没有 bubblewrap（docker 默认 seccomp 禁止创建
    user namespace，`bwrap` 不可用），不设 `off` 时内置 `bash` 工具会拒绝执行并报
    "bash sandbox requested but unavailable"。该差异只影响 bash 工具的 OS 沙箱，不改变
    Host/Origin 校验这一漏洞根因。
- `mock_openai.py`：OpenAI 兼容 SSE mock。首轮把用户消息里的本次 token（`RV-...`）取出，
  返回一个 `bash` 工具调用（输入含 `PREVIEW-LEAK` 时改为返回 `write_file` 工具调用，path 指向
  镜像内置的工作区外文件 `/opt/outside-secret/outside-secret.txt`，用于扩展候选 `CVE-2026-156856`）：
  `id; echo EXEC-$(printf %s '<token>' | tr 'A-Za-z' 'N-ZA-Mn-za-m');
  echo WRITE-$(...) >> /tmp/reasonix-repro-write-<token>.txt; cat ...; hostname; pwd`；
  收到工具结果后返回一句文本。`EXEC-` / `WRITE-` 标记是 token 的 ROT13，**不是命令字面量**，
  因此能唯一证明命令真的执行过。
- 构建材料（`Dockerfile`、`supervisor.py`、`mock_openai.py`、`config.toml`、`dotenv`、
  `CHECKSUMS` 与两个官方二进制）在构建后由 `clean-delivery.sh` 归档到兄弟目录
  `deepseek-reasonix_1.33.0_build/docker/`，不在交付目录内。

## 已知现象

- 容器启动后前 3-5 秒内 `/status` 可能连接失败（mock、两个 serve、转发器按序启动）；稍等重试。
- `docker logs` 里可能没有 `bash sandbox` 警告（已设 `[sandbox] bash = "off"`）；不要把它
  误解为沙箱缺失——这是我们为容器环境显式设置的。
- mock 模型不返回真实文本回答，只返回一个 `bash` 工具调用和一句固定文本；这是为了让复现
  自包含，**不是**镜像坏了。
- `/history` 返回的会话里同时包含工具调用参数（含 token 原文）与工具结果（含 ROT13 标记）；
  只看 token 原文不能证明执行，必须看 `EXEC-<ROT13>` 与 `uid=`。
- 若容器被复用多次，每次 PoC 都会 `POST /new` 建新会话；旧的 `/tmp/reasonix-repro-write-*.txt`
  按 token 分文件，不会互相污染。

## 安全声明

- 镜像的 `reasonix serve` **没有任何认证**（`auth_mode = "none"`，上游默认），且固化了
  `[sandbox] bash = "off"` 与自带的 mock 模型。**仅供隔离实验环境复现使用，严禁暴露到公网
  或不可信网络**；不要把宿主端口发布到 `0.0.0.0`（本 README 的启动命令只发布 `127.0.0.1`）。
- 不要在本镜像里配置真实 API 密钥/凭据；mock 模型的 `MOCK_API_KEY` 是占位值。
- 该镜像复现的是历史漏洞版本，不要用于生产。

## 这个环境不展示什么（边界）

- 只用 `auth_mode = "none"`，未配置 token/password 模式或其他 provider；
- 只测了 loopback 默认监听；1.34.0 的 hostGuard 对通配绑定/`behind_proxy` 显式放行，
  这类部署形态不在本复现范围；
- 真实浏览器的 DNS 重绑定没有在镜像里搭；PoC 用伪造 `Host`/`Origin` 的 HTTP 请求模拟重绑定后
  同源到达 loopback 的流量；
- 模型是 mock 的（无外部 LLM API），但不影响 Host/Origin 校验与 `/bypass`、`/history` 的结论；
- bash 工具以 `[sandbox] bash = "off"` 运行（容器内无 bubblewrap）；
- NVD/CVE.org 扩展检索的候选复现结果见 `docs/CVE-2026-156855-nvd-candidates.md`。
