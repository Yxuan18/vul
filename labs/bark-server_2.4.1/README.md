# bark-server 2.4.1 漏洞复现环境（CVE-2026-163641）

本目录是 bark-server **2.4.1**（受影响版本，修复在 v2.4.2）的漏洞复现交付：最小复现镜像、可独立
运行的 PoC、PCAP 证据与报告。交付契约见 `MANIFEST.json`。

## 交付内容

| 文件 | 说明 |
|---|---|
| `MANIFEST.json` | 交付契约（镜像 digest / 瘦身审计 / 外部 tar 校验和 / CVE 条目） |
| `REPORT-CVE-2026-163641.md` | 漏洞复现报告（结论、证据、对照、边界） |
| `poc/cve-2026-163641.py` | 单文件 PoC，可直接 `python3` 运行 |
| `evidence/CVE-2026-163641.pcap` | 本次验证运行的真实抓包（含 nonce 绑定） |
| `evidence/SHA256SUMS`、`evidence/MAP.tsv` | 证据校验和与抓包溯源 |
| `docs/CVE-2026-163641-nvd-candidates.md` | 扩展检索候选文档（本轮无合格候选） |

## 外部 tar 的获取与导入

镜像 tar 不在本交付目录内，由交付方放在外部目录（本机为 `docker_tar`）。校验和以 `MANIFEST.json`
的 `image.tar_sha256` / `image.tar_bytes` 为准：

- `image.digest` = `sha256:16598e7f329cd4e9c5761b5f55fda48d913a3ec5c13f9bb7056d4f392b4ef6bc`
- `image.tar_sha256` = `02c2ceec58d4d004459f2dfbc311d902e7a85f7a016796ff6fcb4f86d55ec69a`
- `image.tar_bytes` = `27481600`

```bash
# 导入（在 tar 所在目录执行；不要在含 forbidden 前缀的路径下保存校验文件）
docker load -i *.tar
# 自发现镜像名（tag 为 2.4.1）
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'bark-server:2.4.1$' | head -1)
echo "$IMG"
```

## 镜像瘦身审计摘要

- profile：`repro-rebuild`
- before_bytes：`260804427`（未瘦身基线：以完整 Go 工具链镜像为运行时底座）
- after_bytes：`27169396`（最终镜像：alpine 运行时底座 + 静态二进制 + CA 证书）
- methods：`multi-stage-build`、`slim-alpine-runtime-base`、`drop-go-toolchain`、`copy-ca-from-builder`
- verified_digest：与 `image.digest` 相同（瘦身后已重新运行 `repro-verify.sh` 验证）

## 启动与访问

```bash
run-app.sh "$IMG" bark-repro-241v        # 等价 docker run -itdP --name bark-repro-241v "$IMG"
docker port bark-repro-241v              # 查询宿主随机端口（-P 每次重新分配，端口会变）
```

- 容器内监听 `0.0.0.0:8080`，数据目录 `/data`（bbolt 数据库文件）。
- 默认无认证（未设置 `--user`/`--password`），`/register`、`/push` 均为开放端点。
- 可用环境变量覆盖：`BARK_SERVER_ADDRESS`、`BARK_SERVER_DATA_DIR`、`BARK_SERVER_BASIC_AUTH_USER`、
  `BARK_SERVER_BASIC_AUTH_PASSWORD` 等（见 bark-server 官方文档）。

## 一键验证

```bash
curl --noproxy '*' http://127.0.0.1:<宿主端口>/ping     # 期望 {"code":200,"message":"pong",...}
curl --noproxy '*' http://127.0.0.1:<宿主端口>/info     # 期望 {"version":"","build":"","arch":"linux/amd64",...}
curl --noproxy '*' http://127.0.0.1:<宿主端口>/         # 期望文本 ok
```

## 漏洞复现（CVE-2026-163641）

```bash
repro-verify.sh poc/cve-2026-163641.py --target 127.0.0.1:<宿主端口> \
    --cve CVE-2026-163641 --capture-port <宿主端口> --update-manifest
```

PoC 会：探测基线存活 → 开放注册 device_key → 单条 push 数字 `group`（对照：500 且进程存活）→
批量 push 数字 `group`（触发后台 goroutine 未捕获 panic）→ 确认端口持续拒绝连接（进程已终止）。
**注意：触发后容器会退出（`Exited (2)`），重跑前需要重新起一个容器。**

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163641 | PASS | 66 | evidence/CVE-2026-163641.pcap | poc/cve-2026-163641.py | REPORT-CVE-2026-163641.md | batch push device_keys+数字 group=123456 触发 goroutine panic 终止进程：单条 push 对照 HTTP 500(interface conversion) 且 /ping 仍 200；批量后端口连续 3 次拒连（端口状态 ['open', 'refused', 'refused', 'refused']） |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 已知现象

- `GET /info` 的 `version`/`build`/`commit` 为空字符串：镜像从源码直接编译，未注入 ldflags 版本变量，
  属正常现象，不影响漏洞复现。
- 批量 push 的 HTTP 响应可能返回 `200`（进程在响应发出后才因 panic 终止）也可能无响应，取决于时序；
  判定以“进程终止、端口拒连”为准。
- 未配置真实 APNs 推送证书/外网链路：正常推送会因网络/证书失败，但本漏洞的 panic 发生在发起
  APNs 请求之前，不受影响。
- 容器无 shell 辅助工具之外的服务，仅提供 bark-server 单进程。

## 安全声明

- 镜像默认 **无认证**（开放 `/register`、`/push`），且包含已知的远程拒绝服务漏洞（CVE-2026-163641）。
- **严禁暴露到公网或不可信网络**，仅在隔离的本地回环/实验环境使用。
- `-P` 会把端口发布到宿主机所有接口，使用时注意网络隔离。实验结束请 `docker rm -f <容器名>`。

## 边界（本环境不展示什么）

- 只验证了 bark-server 2.4.1，未覆盖 2.1.9–2.4.0 各版本与修复版本 2.4.2。
- 未验证真实 APNs 推送链路、TLS、反向代理、basic-auth 开启后的行为。
- 未验证 `form`/query（v1 兼容路由）下 `group` 类型的行为。
- 门禁只做结构检查；动态结论以 `repro-verify.sh` 为准。
