# Mockoon @mockoon/commons-server 9.11.0 —— 复现镜像 + CVE-2026-160121 复现交付

本目录是交付根目录：一个 Mockoon `@mockoon/commons-server` **9.11.0**（npm 包）的单容器漏洞复现镜像
（`role=repro`），以及种子 CVE-2026-160121 的 PoC、抓包证据与复现报告。扩展检索（NVD + CVE.org，
关键词 `mockoon`）未选出可复现候选（3 条同产品候选均因版本不匹配被跳过，见候选文档）。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、瘦身审计、CVE 条目、nonce、PCAP 绑定）
- 复现报告：`REPORT-CVE-2026-160121.md`
- PoC：`poc/cve-2026-160121.py`
- 证据：`evidence/CVE-2026-160121.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160121-nvd-candidates.md`

## 漏洞一句话

**CVE-2026-160121**（CWE-775，CVSS 7.5 HIGH，种子）：`@mockoon/commons-server` 5.1.0–9.11.x 的
`MockoonServer` 文件路由在流式响应分支（`serveFile()`）解析 `Range` 头之前就创建了一个
`ReadStream`，合法 Range 分支又创建两次（前两个 stream 被覆盖后既不 `destroy()` 也无 `error` 监听），
每个 `Range` 请求泄漏 2 个已打开文件描述符；重复请求耗尽进程 fd 上限后触发未处理的 EMFILE 错误，
Node 进程退出（拒绝服务）。修复于 9.12.0（commit `af281e1cd4477c248aafe65c5f715e016d5149a9`）。

## 镜像

- 交付镜像 tag：`mockoon:9.11.0-day049`
- digest：`sha256:7a22fa3033f31c55b50c919a921b5b875627104299748af81c12a48b937bf377`
- 大小：233,706,718 字节（瘦身前 baseline 287,257,264 → 最终 233,706,718；`profile=repro-rebuild`，
  methods：`multi-stage-build`、`debian-bookworm-slim-runtime-base`、`node-runtime-binary-only-copy`、
  `drop-npm-cli-and-npm-cache`、`prune-sourcemaps-and-docs`、`same-layer-cleanup`）
- 镜像 tar 不放在本交付目录内，由交付人放在外部目录 **`/home/wsl/chat/docker_tar/`**（文件为
  `mockoon_9.11.0_day049.tar`，242,805,248 字节；sha256 `4757f76d1bc247d0ade8f634272c7fb4d1ea16c7761902d80425d5c28d764737`，
  以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准；校验：`sha256sum <tar 文件>` 与
  `stat -c %s <tar 文件>` 对比 MANIFEST，不要依赖 `.tar.sha256` 伴生文件）

导入与自发现镜像：

```bash
# sha256sum <tar 文件> / stat -c %s <tar 文件> 先与 MANIFEST.json 核对
docker load -i <交付的 tar 文件>
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep 'mockoon:9.11.0-day049'
```

## 启动与就绪

```bash
# 宿主端口只绑 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name mockoon-day049 --ulimit nofile=1024:1024 \
    -p 127.0.0.1::3000 mockoon:9.11.0-day049
PORT=$(docker port mockoon-day049 3000/tcp | head -1 | sed 's/.*://')
```

- `-p 127.0.0.1::3000` 让 docker 随机分配宿主端口，必须用 `docker port` 现查；`-P` 亦可（每次重新分配端口，
  但会发布到宿主所有接口，**严禁在不可信网络使用**）。
- 就绪约 1–2 秒：

```bash
# 健康检查：200，body {"status":"ok"}
curl -s --noproxy '*' "http://127.0.0.1:$PORT/health"
# 文件路由：200，4096 字节样本（头部 MOCKOON-RANGE-REPRO-SAMPLE-FILE）
curl -s --noproxy '*' "http://127.0.0.1:$PORT/file" | head -c 32
# Range 基线：206，16 字节，Content-Range: bytes 0-15/4096
curl -s --noproxy '*' -i -H 'Range: bytes=0-15' "http://127.0.0.1:$PORT/file"
```

- **默认凭据**：无（`/health`、`/file` 均未认证）。容器启动时 `MockoonServer` 默认启用 admin API 并
  在日志打印随机自动生成 token（`docker logs mockoon-day049`）；该 token 每次启动随机生成，仅用于
  `/mockoon-admin/*`，本漏洞复现不使用，也不要在共享环境传播日志。

## 一键复现验证（会打崩容器）

```bash
# 手工运行 PoC：对照组（30 次普通 GET 全部 200、服务存活）→ 触发 Range 循环 → 进程 EMFILE 退出
REPRO_NONCE=RV-demo-160121 python3 poc/cve-2026-160121.py --target "127.0.0.1:$PORT"
docker ps -a --filter name=mockoon-day049   # 应看到 Exited (7)
docker logs mockoon-day049                  # 末尾可见 Error: EMFILE: too many open files

# 需再次测试时重建容器
docker rm -f mockoon-day049 && docker run -d --name mockoon-day049 --ulimit nofile=1024:1024 \
    -p 127.0.0.1::3000 mockoon:9.11.0-day049
PORT=$(docker port mockoon-day049 3000/tcp | head -1 | sed 's/.*://')

# 门禁验证（自动生成 nonce、抓包、归档、校验 PCAP 含 nonce、回写 MANIFEST）
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-160121.py \
    --target "127.0.0.1:$PORT" --cve CVE-2026-160121 --capture-port "$PORT" \
    --project . --update-manifest
```

## 已知现象（预期行为，不是镜像坏了）

- **容器会因 Range 请求循环退出**：这是漏洞复现的预期结果。进程耗尽 fd 上限后触发 EMFILE，容器
  状态为 `Exited (7)`，需要重新 `docker rm -f` 并启动新容器才能再测。
- **必须注意 fd 上限**：每次合法 Range 请求泄漏 2 个 fd；本镜像验证使用 `--ulimit nofile=1024:1024`
  （常见 Linux 默认软限制），约 500 次 Range 请求后崩溃。WSL2 的 dockerd 默认可能给容器继承
  `Max open files 1048576`，若不加 `--ulimit` 则需要约 50 万次请求（PoC 默认上限 1500 次，超出会如实
  判 FAIL）。
- 启动后 1–2 秒内 `/health` 才可用（首次探测可能连接拒绝）。
- `/health` 的 `Content-Type` 是 `text/html`、body 是 `{"status":"ok"}`（Mockoon 默认行为）。
- 容器内 `/app/server.js` 是最小 MockoonServer runner（直接调用 `@mockoon/commons-server@9.11.0`），
  不是完整 `mockoon-cli` 进程；核心文件服务代码路径与 CLI 9.11.0 相同。
- 日志逐请求记录 `Transaction recorded`（`logger.info`），慢在日志 IO 时属正常。

## 边界（这个环境不展示什么）

- 镜像只包含受影响版本 **9.11.0**，不包含修复版 9.12.0，无法在同一镜像内演示修复前后对比
  （修复差异见报告源码分析）。
- 仅动态验证合法可满足 Range（`bytes=0-15`）路径；未动态验证 416/400 分支（源码显示其解析前同一
  `createReadStream` 也会泄漏 1 个 fd）。
- 仅测试 HTTP 单文件路由；未测试 TLS/HTTPS、WebSocket、代理模式、大文件、Mockoon 桌面端。
- 崩溃阈值依赖 fd 上限（1024）；高上限下需要更多请求。
- 扩展检索：`NVD_SEARCH: OK found=4 selected=0 channel=api+cveorg keyword=mockoon`；3 条同产品候选
  均因版本不匹配被跳过，未做候选复现（详见 `docs/CVE-2026-160121-nvd-candidates.md`）。
- 已在最终镜像 digest 上动态验证：`repro-verify.sh` 对 CVE-2026-160121 返回 `REPRO_VERIFY: PASS`
  （PASS，5365 帧 PCAP 含本次 nonce，含对照组）；`verify-image.sh` 返回 `VERIFY_IMAGE: PASS`。

## 安全声明

- 本镜像无默认口令，但刻意复现可被未认证 HTTP 请求打崩的服务；仅在隔离实验环境使用。
- 运行示例只把端口发布到 `127.0.0.1`；`-P` 会发布到宿主所有接口——**严禁暴露公网或不可信网络**。
- 不要给容器 `--privileged`、`--cap-add`、`--device`，不要挂载 `docker.sock` 或宿主敏感路径。
- 复现会耗尽容器内 fd 并终止 Node 进程，请在可控网络中实验，结束后 `docker rm -f mockoon-day049`。

## 交付文件清单

- `MANIFEST.json` —— 交付契约（镜像 digest/tar 绑定/瘦身审计/CVE nonce 与 PCAP 绑定）
- `REPORT-CVE-2026-160121.md` —— 复现报告（源码定位、fd 测量、崩溃日志、对照、边界）
- `poc/cve-2026-160121.py` —— 独立 PoC（末行 `REPRO_VERDICT: ...`）
- `evidence/CVE-2026-160121.pcap` —— 抓包证据（5365 帧，含本次 nonce）
- `evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 证据校验与抓包溯源
- `docs/CVE-2026-160121-nvd-candidates.md` —— 扩展检索候选文档与跳过原因

## 复现状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160121 | PASS | 5365 | evidence/CVE-2026-160121.pcap | poc/cve-2026-160121.py | REPORT-CVE-2026-160121.md | Mockoon commons-server 9.11.0 GET /file Range bytes=0-15 leak: control 30x normal GET=200 + server alive; Range 206 x501 then transport failure; post-loop /health failed (process exited after EMFILE); nonce=RV-cd677311e9f52d4dbc9681f2 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
