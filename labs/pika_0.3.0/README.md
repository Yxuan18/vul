# Pika 0.3.0 漏洞复现环境（CVE-2026-162586）

面向拿到镜像 tar 的使用者。本目录只交付漏洞复现材料：`MANIFEST.json`、本 README、
`REPORT-CVE-2026-162586.md`、`poc/`、`evidence/`、`docs/`（扩展检索候选文档）。

## 这是什么

- 软件：Pika（探针监控系统，上游 `github.com/pika-monitor/pika`）版本 **0.3.0**（tag `v0.3.0`，commit `816cfa7937120b899e7b1cd1d94741a791942394`）
- 镜像：`pika:0.3.0`（role=`repro`；`sha256:fc07cac555821f8c33671bb2eeab5e74913a339b539a1873a73859fc8aafe349`）
- 复现漏洞：CVE-2026-162586 —— `GetInstallScript()` token 命令注入（未认证 GET `/api/agent/install.sh`），管理员执行安装命令时以 root 执行注入命令。
- 结论与证据：见 `REPORT-CVE-2026-162586.md` 与 `MANIFEST.json`；本项目条目均为 PASS。

## 外部 tar（不在本交付目录内）

- 镜像 tar 存放在**交付目录之外的 docker_tar 目录**（由交付人提供）。导入命令用通配自发现，不要写死文件名：

```bash
docker load -i /path/to/docker_tar/*.tar
docker images            # 查看导入后的镜像名与标签
```

- 校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（本包为
  `32a112a004d3aadfb729912361759e6e2f415da092925ba23a669a03809e3c6f` / `37027328`）。
  不要依赖 `.tar.sha256` 伴生文件。

## 镜像瘦身审计（MANIFEST `image.slimming`）

- profile：`repro-rebuild`（最小复现镜像，允许重建瘦身）
- before_bytes：`1021342844`（单阶段 golang:1.27-alpine 直接编译并保留源码/工具链的 naive 镜像）
- after_bytes：`36071555`（多阶段构建 + alpine:3.20 运行时）
- methods：`multi-stage-build`、`alpine-slim-runtime-base`、`drop-go-toolchain-and-source`、
  `ldflags-strip-symbols`、`apk-no-cache-add-ca-certs-tzdata`
- verified_digest：`sha256:fc07cac555821f8c33671bb2eeab5e74913a339b539a1873a73859fc8aafe349`

## 启动

```bash
docker run -d -P --name pika-repro pika:0.3.0
docker port pika-repro 8080/tcp    # -P 每次重建都会重新分配宿主端口，必须现查
PORT=$(docker port pika-repro 8080/tcp | head -1 | sed 's/.*://')
```

- 容器内监听 `0.0.0.0:8080`；配置在 `/app/config.yaml`（源自上游 `config.sqlite.yaml`）：
  SQLite 数据库 `/app/data/pika.db`，日志 `/app/logs/pika.log`。
- 默认凭据：管理员 `admin` / `admin123`（上游 `config.sqlite.yaml` 自带的 bcrypt 哈希，文档默认口令）。
  JWT Secret 为复现用固定 UUID `11111111-2222-3333-4444-555555555555`。
- 启动命令：`/app/pika serve -c /app/config.yaml`（镜像 ENTRYPOINT）。

一键确认服务可用：

```bash
curl -sS "http://127.0.0.1:${PORT}/api/agent/version"   # -> {"version":"dev"}  HTTP 200
```

## 复现漏洞（摘要，完整步骤见报告）

```bash
# PoC 自行完成管理员配置（默认口令登录 + 保存 serverUrl）→ 对照 → 攻击 → 重放
REPRO_NONCE=manual-nonce python3 poc/cve-2026-162586.py --target "http://127.0.0.1:${PORT}"
```

- 一键抓包并回写 MANIFEST（推荐）：

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-162586.py \
  --target "http://127.0.0.1:${PORT}" --cve CVE-2026-162586 \
  --capture-port "${PORT}" --update-manifest
```

- PoC 只依赖 python3 标准库与本机 docker：它把取回的安装脚本放进一个一次性 root 容器执行
  （`ubuntu:22.04`，`--network none`、`--rm`、执行完 `docker rm -f`），以模拟管理员 `| sudo bash`。
  沙箱镜像候选：`docker.1ms.run/library/ubuntu:22.04`、`docker.m.daocloud.io/library/ubuntu:22.04`、`ubuntu:22.04`。

## 已知现象与边界

- 本镜像是 **API-only 最小复现镜像**：管理前端 `web/dist` 与官方默认主题（独立仓库）未构建，
  因此 `GET /`、`GET /api/config` 等需要主题/前端资源的页面返回 HTTP 500；漏洞接口
  `/api/agent/install.sh` 与服务端 API 不受影响。
- 因未注入版本号，`/api/agent/version` 返回 `{"version":"dev"}`；该模式跳过启动时的官方
  Web/主题完整性校验（上游 `validateOfficialWebBuild`），与漏洞路径无关。
- `serverUrl`（属性 `agent_install_config`）未配置时 `/api/agent/install.sh` 返回 400
  “请先配置服务端地址”；这是管理员在 UI 的正常配置步骤，PoC 会用默认管理员口令完成。
- 未构建 v0.3.1 修复版镜像做动态对照，报告中只有源码 diff 对照。
- 未在真机用 `sudo bash` 执行安装脚本；PoC 用隔离 root 容器模拟管理员执行。

## 安全声明

- 镜像带**弱默认口令**（`admin/admin123`）和固定 JWT Secret，仅用于本地漏洞复现实验。
- `docker run -P` 会把端口发布到宿主所有网络接口；**严禁把本容器暴露到公网或不可信网络**。
  建议只在隔离实验网段/本机使用（可用 `-p 127.0.0.1:PORT:8080` 显式只绑本机）。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162586 | PASS | 64 | evidence/CVE-2026-162586.pcap | poc/cve-2026-162586.py | REPORT-CVE-2026-162586.md | unauthenticated GET /api/agent/install.sh?token=<payload> returned HTTP 200 bash script injecting shell outside token quotes; running fetched script as root in isolated container printed uid=0(root) and PIKA-INJECTED-RV-3259c02f78f37ebf19a5048d; benign-token control produced no injection |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
