# PwnDrop 1.0.1 漏洞复现交付

本目录是交付根目录：一个 **PwnDrop 1.0.1**（GitHub tag `1.0.1`，commit `28a2e61f`）的单容器漏洞复现镜像
（`role=repro`），以及 CVE-2026-160237 的 PoC、抓包证据与复现报告。

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定、瘦身审计）
- 复现报告：`REPORT-CVE-2026-160237.md`
- PoC：`poc/cve-2026-160237.py`；证据：`evidence/CVE-2026-160237.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展检索候选文档：`docs/CVE-2026-160237-nvd-candidates.md`

## 漏洞一句话

PwnDrop 1.0.1 的 `core/server.go` `ServeHTTP()` 用 `isWebDavRequest()` 判断 WebDAV 请求：只要请求头
`Translate: f`，或 User-Agent 含 `WebDAV`/`DavClnt`，就**不经过 admin secret-cookie / 会话校验**，
直接交给 WebDAV handler。`core/webdav.go` 的 `WebDavFS.OpenFile()` 把 webdav `handlePut()` 传入的
`O_RDWR|O_CREATE|O_TRUNC` 原样用于已托管文件路径，`O_TRUNC` 在 `WebDavFile.Write()` 拒绝写入之前
就把文件截断为 0 字节。未认证攻击者只要知道一个公开下载 URL，发一个 WebDAV PUT 即可把该文件清空，
后续匿名下载仍返回 HTTP 200、0 字节（CWE-862，CVSS 8.2 HIGH）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160237 | PASS | 174 | evidence/CVE-2026-160237.pcap | poc/cve-2026-160237.py | REPORT-CVE-2026-160237.md | CVE-2026-160237 PwnDrop 1.0.1 unauth WebDAV PUT truncation: anon PUT /LlqioGSD/pwndrop-poc-A-RV-a9650088db74cf9f62bf1b6e-67051c.txt with Translate: f -> HTTP 405 (no cookies), follow-up anon GET 200 with 0 bytes (was 65); anon PUT /RBpUSZft/pwndrop-poc-B-RV-a9650088db74cf9f62bf1b6e-121870.txt with WebDAV UA -> HTTP 201, follow-up GET 200 with 0 bytes (was 65); controls: PUT without markers -> HTTP 404 and file kept 65 bytes, unrelated file C intact (66 bytes), unknown-URL WebDAV PUT -> HTTP 404 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 镜像

- 交付镜像 tag：`pwndrop:1.0.1-day050`
- digest：`sha256:2f5e09332a5d0f50155a509229916f4b45e9b34962f4137a2c3c4ca1ebd5e7fe`
- 大小：40,997,696 字节
- role：`repro`
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：`profile=repro-rebuild`，
  before 607,154,085 字节 → after 40,997,696 字节；methods：
  `multi-stage-build`、`drop-go-toolchain-and-source-tree`、`static-binary-only-copy`、
  `drop-apk-cache`、`non-root-alpine-runtime`。
- 来源/构成：应用源码为 GitHub tag `1.0.1` 源码包原样（未改代码），以 Go 1.27.5
  `CGO_ENABLED=0` 静态编译；多阶段构建——baseline 阶段（`pwndrop:1.0.1-day050-before`，保留 Go 工具链
  与完整源码树）→ 最终镜像仅保留 Alpine 3.25 运行时 + 静态二进制 + 上游 `www/` admin 静态资源 +
  `pwndrop.ini`，以非 root 用户 `pwndrop`（uid 10001）运行。构建材料归档在兄弟目录
  `../pwndrop_1.0.1_build/`（不在交付目录内）。

## 外部 tar 与导入镜像

镜像 tar 不在交付目录内，放在交付人指定的**外部目录**（本机为交付目录的兄弟目录 `../docker_tar/`，
由 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 绑定，无伴生 `.tar.sha256` 文件）。

```bash
# 校验：在外部 tar 目录里按 MANIFEST 的 tar_sha256/tar_bytes 对照（旧 tar 可能也在同一目录，按大小/sha 选）
cd <外部 tar 目录>
sha256sum *.tar
docker load -i *.tar
# 自发现镜像名（不要依赖固定前缀）
docker images --format '{{.Repository}}:{{.Tag}}' | grep -E ':1\.0\.1-day050$'
```

## 启动

```bash
# 只绑定 127.0.0.1；不要加 --privileged/--cap-add/--device/--network host，也不要挂载 docker.sock
docker run -d --name pwndrop-day050 -p 127.0.0.1::8080 pwndrop:1.0.1-day050
PORT=$(docker port pwndrop-day050 8080/tcp | head -1 | sed 's/.*://')
# 约 2 秒就绪：GET /pwndrop 返回 302 并种下 admin-gate cookie
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' "http://127.0.0.1:$PORT/pwndrop"
```

- `-p 127.0.0.1::8080`（或 `-P`）每次重建容器都会**重新分配宿主端口**，务必用 `docker port` 现查。
- 容器内监听 `8080/tcp`（HTTP + WebDAV）与 `8443/tcp`（HTTPS，自签证书；本 PoC 用 HTTP）。
- 启动命令：`/opt/pwndrop/pwndrop -config /opt/pwndrop/pwndrop.ini -debug -no-autocert -no-dns`。
- 容器内数据：`/opt/pwndrop/data/` 存放 `pwndrop.db`、自签证书与 `files/` 下上传文件。每个**新容器**首次启动
  都会执行 `pwndrop.ini` 的 `[setup]` 段（创建管理员、生成随机 admin-gate cookie token、把 secret path
  设为 `/pwndrop`，随后删除 `[setup]` 段），因此重建容器不会残留旧状态。

### 默认凭据（lab 合成）

| 项 | 值 |
|---|---|
| 管理员账号 | `labadmin` |
| 管理员口令 | `PwndropLabPass2026` |
| admin secret path | `/pwndrop` |
| 监听端口 | 8080/tcp（HTTP/WebDAV），8443/tcp（HTTPS 自签） |
| 运行用户 | `pwndrop`（uid 10001，非 root） |

> **安全声明**：默认口令是实验用弱口令，且服务无任何访问控制地提供 HTTP 与 WebDAV。仅限本机/隔离实验
> 网络使用；**严禁暴露到公网或不可信网络**（不要使用 `--network host`，不要把端口发布到非 loopback 接口）。

## 一键验证

```bash
cd /home/wsl/chat/pwndrop_1.0.1
PORT=$(docker port pwndrop-day050 8080/tcp | head -1 | sed 's/.*://')
REPRO_NONCE=manual-$RANDOM python3 poc/cve-2026-160237.py --target "http://127.0.0.1:$PORT"
```

期望：全部 12 项 `[PASS]`，末行 `REPRO_VERDICT: PASS …`，退出码 0。PoC 先用 lab 管理员上传 3 个测试文件
（模拟拥有者分享公开链接），然后**不带 cookie**发送对照与攻击请求：

1. 对照：匿名 `PUT /<url>`（无 WebDAV 标记）→ 404，文件仍为原 65 字节；
2. 触发 A：匿名 `PUT` + `Translate: f` → 405，随后匿名 GET 返回 200、**0 字节**；
3. 触发 B：匿名 `PUT` + `User-Agent: …WebDAV…` → 201，随后匿名 GET 返回 200、**0 字节**；
4. 对照：未受攻击的第 3 个文件完好；对不存在 URL 的匿名 WebDAV PUT → 404。

带抓包的验证（与交付报告一致的流程，见 `REPORT-CVE-2026-160237.md` §4）：

```bash
KIT=/home/wsl/yixuan_skills/vul/kit
bash "$KIT/scripts/capture-pcap.sh" start pwndrop-verify --port "$PORT" --iface any --max-secs 60
# 用 STARTED 行的 nonce 运行 PoC；等 pcap 落盘稳定后 stop/archive，再用同一 nonce 跑 repro-verify
bash "$KIT/scripts/capture-pcap.sh" stop pwndrop-verify
bash "$KIT/scripts/capture-pcap.sh" archive pwndrop-verify evidence/CVE-2026-160237.pcap --force
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160237.py --target "http://127.0.0.1:$PORT" \
    --cve CVE-2026-160237 --nonce <nonce> --project . --update-manifest
```

## 证据摘要

- `evidence/CVE-2026-160237.pcap`：174 帧、30,296 字节、sha256
  `026300e9df29adab7c9badc8d902ab49a3c41bc94cb802b86161d5772cfe56c9`；16 个 HTTP 请求全部带
  `X-Repro-Nonce: RV-a9650088db74cf9f62bf1b6e`（与 `MANIFEST.json` 的 `nonce` 一致），含
  `Translate: f` 触发、`WebDAV` UA 触发、`TRUNCATE` 请求体、405/201/404 响应及两次「GET 变 0 字节」。
- `evidence/MAP.tsv` 记录抓包参数与时间；`evidence/SHA256SUMS` 可用 `sha256sum -c` 复核。

## 已知现象（不是故障）

- **触发 PUT 的状态码取决于 body**：带 `Translate: f` 且 body 非空时返回 `405 Method Not Allowed`
  （`WebDavFile.Write()` 拒绝写入），空 body 时返回 `201 Created`；两种情况文件都已在 `OpenFile` 的
  `O_TRUNC` 阶段被截断为 0 字节。判定看后续 GET 是否变为 0 字节，不要只看 PUT 状态码。
- 对未知路径的普通 GET 默认会被 302 重定向到 PwnDrop 内置的默认跳转 URL（`RedirectUrl` 默认值）；
  这不影响已托管文件的匿名 GET。
- 首次启动日志会出现 `certificate: TLS private key not found ... generated self-signed certificate`，
  属正常现象（关闭了 ACME，自动生成自签证书）。
- 在 WSL2 上，`dumpcap` 对 `any` 设备的停包刷写有延迟：PoC 全程不足 1 秒时，集成抓包可能只落盘部分帧；
  请按报告 §4 的手工抓包流程（先等 pcap 文件就绪、PoC 后做有界等待再 stop）采集完整流量。

## 本环境不展示什么（边界）

- 只验证了 PwnDrop **1.0.1**；未验证 1.0.2（master）或更早版本，也未测试任何修复版本（上游 issue 仍开放）。
- 未测试 facade/paused/subfile、redirect URL、WebDAV 其它方法（DELETE/PROPFIND 等）与 HTTPS 端口单独抓包。
- 启用了实验用固定 admin 凭据与 HTTP 明文；真实部署通常走 HTTPS 与随机/自定义 secret path。
- 扩展检索（关键词 `pwndrop`）只命中种子自身，`selected=0`，本交付没有扩展候选复现条目。
