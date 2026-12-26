# RuView wifi-densepose-sensing-server 0.3.4 漏洞复现交付

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-159508 | PASS | 92 | evidence/CVE-2026-159508.pcap | poc/cve-2026-159508.py | REPORT-CVE-2026-159508.md | RUVIEW_API_TOKEN enforced: REST /api/v1/sensing/latest,/api/v1/pose/current,/api/v1/vital-signs -> 401 without token (200 with Bearer), yet unauthenticated WS /api/v1/stream/pose -> 101 + pose_data (persons=3, confidence=0.5399306959938701); WS /ws/sensing :19300 -> 101 + sensing_update (presence=True); WS /ws/sensing :19301 -> 101 + sensing_update (presence=True) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 交付内容

- 镜像：`ruview:0.3.4`（role=repro），digest
  `sha256:b49b3317757ac3cbe4e3cffabec826ee934b237dfd8dcead206e3a5dd1b39515`，体积 94,064,857 字节。
- 镜像 tar：放在**交付目录之外**的 `/home/wsl/chat/docker_tar/`（文件名 `ruview_0.3.4.tar`，97,704,960 字节）。
  校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（交付目录不含 `.tar.sha256`）：
  ```bash
  sha256sum /home/wsl/chat/docker_tar/ruview_0.3.4.tar   # 与 MANIFEST 的 tar_sha256 比对
  docker load -i /home/wsl/chat/docker_tar/ruview_0.3.4.tar
  docker images --format '{{.Repository}}:{{.Tag}} {{.ID}}' | grep 'ruview:0.3.4'
  ```
- 瘦身审计（`slimming.profile=repro-rebuild`）：before 2,651,655,815 字节 → after 94,064,857 字节；
  手段：多阶段构建（`rust:1.89-bookworm` 只做构建阶段，运行阶段 `debian:bookworm-slim`）、
  只编译 `wifi-densepose-sensing-server` 一个 crate（上游 `Dockerfile.rust` 还编译
  `cog-ha-matter`/`homecore-server`）、`strip` 二进制、`--no-install-recommends` 且 apt lists 同层清理、
  只拷贝 UI 静态资源与 entrypoint。`slim-audit.sh` 已在最终镜像验证之后写入。
- 漏洞条目（详见 `REPORT-CVE-2026-159508.md`）：
  - 种子 `CVE-2026-159508` —— `require_bearer` 缺失/豁免导致未认证读取存在/姿态/生命体征流（CWE-306）
- 扩展候选文档：`docs/CVE-2026-159508-nvd-candidates.md`（NVD + CVE.org 检索，`found=2 selected=0`，
  唯一候选 `CVE-2026-158946` 因版本不匹配被跳过，无可复现候选）

## 镜像里是什么

- 单个容器，运行上游 **RuView wifi-densepose-sensing-server v0.3.4**（源码 = 修复提交
  `99700c7851388b7e5f14c9684455626934557090` 的父提交 `544b74689501769ea3d3108ada208f69e7328950`，
  `v2/crates/wifi-densepose-sensing-server/Cargo.toml` version 0.3.4）。
- 进程：`/app/sensing-server --source simulated --tick-ms 100 --ui-path /app/ui --http-port 3000
  --ws-port 3001 --bind-addr 0.0.0.0`（容器暴露 HTTP 3000、WebSocket 3001、ESP32 UDP 5005）。
- **漏洞条件**：启动时必须设置 `RUVIEW_API_TOKEN`（开启 bearer 鉴权）——上游 entrypoint 在
  token 为空且绑定 0.0.0.0 时会拒绝启动（exit 64）。开启后 REST `/api/v1/*` 均被 401 拦住，
  但 `/api/v1/stream/pose`（exempt 列表）与 `/ws/sensing`（HTTP 3000 端口不匹配 `/api/v1/` 前缀、
  WS 3001 端口根本没挂中间件）仍可无凭据连接并读取实时数据。
- 数据源 `CSI_SOURCE=simulated`（无真实 ESP32 硬件；帧结构与真实部署一致，数值为模拟）。
- 未包含：`cog-ha-matter`、`homecore-server`（与本 CVE 无关的上游同镜像二进制）。

## 启动

```bash
docker run -itdP --name ruview-159508 \
  -e RUVIEW_API_TOKEN='<自己设置一个强 token>' \
  ruview:0.3.4
PORT=$(docker port ruview-159508 3000/tcp | head -1 | sed 's/.*://')
curl -s --noproxy '*' "http://127.0.0.1:$PORT/health"                 # 200
curl -s --noproxy '*' -o /dev/null -w '%{http_code}\n' \
  "http://127.0.0.1:$PORT/api/v1/sensing/latest"                       # 401（鉴权生效）
```

- **不设置 `RUVIEW_API_TOKEN` 容器不会启动**（上游 entrypoint 的 fail-closed 逻辑，exit 64）。
- **安全提示**：`-P` 会把端口发布到宿主所有网卡，禁止把该复现容器暴露在公网或不可信网络；
  建议用 `-p 127.0.0.1:<P>:3000` 显式绑定 Loopback。镜像内**没有**内置默认 token。
- `-P` 每次重建都会分配新端口，务必用 `docker port` 现查；访问本地端口加 `--noproxy '*'`。
- 复现验证命令见 `REPORT-CVE-2026-159508.md` §4（PoC 默认按 `http_port + 1` 推断 WS 端口，
  即 docker 映射 `<P>:3000` + `<P+1>:3001`，或 `--ws-port` 显式指定）。

