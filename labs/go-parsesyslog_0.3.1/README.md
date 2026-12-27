# go-parsesyslog 0.3.1 —— CVE-2026-156663 复现交付

本目录是交付根目录，针对 `github.com/wneessen/go-parsesyslog` 0.3.0–0.3.1 的 RFC5425 帧长度校验
缺失导致 `makeslice` panic（CVE-2026-156663，CVSS 8.7 HIGH，CWE-1284）的库级复现。

## 漏洞摘要

- `rfc5424/rfc5424.go` 的 `ParseReader`（`ParseString` 经 `bufio.Reader` 调用同一函数）在解析
  RFC5425 八位组计数帧时，`parseMessageLength()` 解析声明的消息长度 `wantLength`，之后解析
  RFC5424 头部与结构化数据并持续累加 `r.len`，但读消息体前**没有校验 `r.len` 是否已超过
  `wantLength`**，直接执行 `make([]byte, wantLength-r.len)`。
- 当帧声明的长度小于已消耗的头部+结构化数据长度时，长度表达式为负，Go 运行时抛出
  `runtime error: makeslice: len out of range`；调用方未 `recover` 时进程被终止。
- 复现帧（报告给出）：`4 <34>1 2025-10-21T15:30:00Z h a p m - xyz`——声明 4 字节，实际消息体 40 字节
  （解析到消息体前 `r.len=37`，`4-37=-33`）。
- 修复版 0.3.2 在 `make` 前增加 `if wantLength-r.len <= 0 { return ErrPrematureEOF }`，并新增
  1 MiB 消息长度上限。

## 交付内容

- 复现镜像：`go-parsesyslog:0.3.1-day054`（role=repro，scratch 底座，静态 Go 二进制；内置
  go-parsesyslog 0.3.0、0.3.1、0.3.2 三个最小 HTTP 解析应用），digest 与 tar 校验和见 `MANIFEST.json`。
- PoC：`poc/cve-2026-156663.py`
- 报告：`REPORT-CVE-2026-156663.md`
- 证据：`evidence/CVE-2026-156663.pcap`（70 帧）、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 扩展候选文档：`docs/CVE-2026-156663-nvd-candidates.md`

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156663 | PASS | 70 | evidence/CVE-2026-156663.pcap | poc/cve-2026-156663.py | REPORT-CVE-2026-156663.md | go-parsesyslog 0.3.1: RFC5425 帧 '4 <34>...' 声明 4 字节却带 40 字节 -> ParseReader/ParseString panic 'runtime error: makeslice: len out of range' (0.3.0 相同; 未 recover 子进程 exit=2); 对照合法 40 字节帧正常解析, 修复版 0.3.2 不 panic 返回 'log message is shorter than the expected length' |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入与运行

外部 tar 位于 `docker_tar/` 目录（**不在本交付目录内**），按 `MANIFEST.json` 的
`tar_sha256` / `tar_bytes` 校验：

```bash
docker load -i /path/to/go-parsesyslog_0.3.1_day054.tar
# 镜像名可用 docker images 自发现；以下按 MANIFEST 的 image.tag 示例
docker run -d --name parsesyslog-day054 \
  -p 127.0.0.1:26160:8080 -p 127.0.0.1:26161:8081 -p 127.0.0.1:26162:8082 \
  go-parsesyslog:0.3.1-day054
```

容器内三个最小 HTTP 应用由 Go supervisor 启动：

| 宿主端口（仅 127.0.0.1） | 容器端口 | go-parsesyslog 版本 | 用途 |
|---|---|---|---|
| 26160 | 8080 | 0.3.0 | 受影响版本对照 |
| 26161 | 8081 | 0.3.1 | 主目标（PoC `--target`） |
| 26162 | 8082 | 0.3.2 | 修复版对照 |

端点：

- `GET /healthz` → `{"ok":true,"version":"0.3.1"}`（版本随实例为 0.3.0/0.3.1/0.3.2）
- `GET /parse?frame=<帧>&mode=reader|string&nonce=<n>` → 解析 goroutine 内 `recover()` 捕获 panic，
  返回 JSON：`panicked`、`panic`、`error`、`parsed`、`nonce`
- `GET /crash?frame=<帧>&mode=reader|string&nonce=<n>` → 以子进程不 `recover` 地解析，返回
  `exit_code`、`stderr_tail`、`stdout`

一键验证：

```bash
REPRO_NONCE=LOCALNONCE python3 poc/cve-2026-156663.py --target http://127.0.0.1:26161
# 末行应为：REPRO_VERDICT: PASS ...
```

预期：0.3.1（及 0.3.0）对恶意帧 `panicked=true` / `panic="runtime error: makeslice: len out of range"`，
`/crash` 子进程 `exit_code=2`；合法 40 字节帧正常解析；0.3.2 不 panic 并返回
`log message is shorter than the expected length`。

## 镜像瘦身审计摘要

- `slimming.profile`: `repro-rebuild`
- `before_bytes`: 26830584（busybox 底座 + 保留源码树与 vendor 的基线镜像）
- `after_bytes`: 22262400（scratch 底座 + 仅静态二进制）
- `methods`: multi-stage-build, scratch-base, strip-symbols, drop-source-tree-and-vendor
- `verified_digest`: 与 `MANIFEST.json` 的 `image.digest` 一致；瘦身后已重新运行 `verify-image.sh`
  与 `repro-verify.sh`。

## 扩展检索（单跳）

- 关键词 `go-parsesyslog`（来源 CPE），通道 `api+cveorg`，命中 1（仅种子自身）、候选 0、selected 0。
- `warnings`：使用 CVE.org 种子详情补全 CPE；网页搜索不可用/无结果，降级 NVD API keywordSearch
  （`source_errors.nvd-web`）。属于检索通道回退，不是候选筛选降级。
- 无候选进入复现，也没有未尝试/被跳过的候选 ID。详见 `docs/CVE-2026-156663-nvd-candidates.md`。

## 已知现象与边界

- 镜像中 `LogMsg.Type` 对 RFC5424 解析器显示为 `RFC3164`——这是上游库 `rfc5424.go` 中
  `MsgType` 常量本身的取值，不是复现脚本错误；不影响本次判定。
- 本环境是库级最小复现：用 HTTP 端点把请求中的帧交给 `ParseReader`/`ParseString`，不是真实
  syslog 守护进程，也不代表某个具体产品服务；`/parse` 主动 `recover` 以观测 panic 值，`/crash`
  子进程演示未 recover 时的进程终止（exit 2）。
- 未测试 0.3.0 之前的版本、其他畸形帧变体或真实业务代码中 recover 的具体行为；详见报告 §7。
- 镜像无 shell、无包管理器，仅含 4 个静态二进制；无默认凭据。
- **安全声明**：实验容器应只绑定 `127.0.0.1`，严禁暴露到公网或不可信网络。
