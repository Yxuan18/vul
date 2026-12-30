# PCLink 5.2.0 漏洞复现镜像（CVE-2026-160873）

本目录是 CVE-2026-160873（PCLink < 5.2.1 未认证自批配对 → 获取 API key → 宏命令步骤在宿主执行 shell）的可复现环境与证据交付。逐条漏洞结论见 `REPORT-CVE-2026-160873.md`。

## 交付内容

- 镜像 tar：放在交付目录之外的 tar 目录（`docker_tar/`）里，文件名以 `pclink` 开头、以 `.tar` 结尾；校验和以 `MANIFEST.json` 的 `image.tar_sha256` / `image.tar_bytes` 为准（不依赖 `.tar.sha256` 伴生文件）。
- 镜像：`pclink:5.2.0-w011`，digest 见 `MANIFEST.json` 的 `image.digest`（`sha256:8f8799…`）。
- 交付目录内文件：`MANIFEST.json`、`README.md`、`REPORT-CVE-2026-160873.md`、`poc/cve-2026-160873.py`、`evidence/CVE-2026-160873.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`、`docs/CVE-2026-160873-nvd-candidates.md`。

## 导入与校验

```bash
# 在 tar 所在的外部目录执行（自发现 tar，无需写死文件名）
TAR=$(ls pclink*.tar | head -1)
sha256sum "$TAR"                     # 与 MANIFEST.json image.tar_sha256 比对
stat -c %s "$TAR"                    # 与 MANIFEST.json image.tar_bytes 比对
docker load -i "$TAR"
docker images | grep 'pclink.*5.2.0' # 得到本地镜像名（本交付的 tag 为 5.2.0-w011）
```

## 启动

```bash
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'pclink.*5.2.0' | head -1)
docker run -itdP --name pclink-lab "$IMG"
docker port pclink-lab          # 38080/tcp -> 0.0.0.0:<随机宿主端口>（-P 每次重启都会变）
```

- 服务协议：**HTTPS**（首次启动自动生成自签证书），容器端口 `38080/tcp`。
- 打开 `https://127.0.0.1:<宿主端口>/ui/`（浏览器会提示自签证书风险）。
- 一键验证：`curl -sk --noproxy '*' https://127.0.0.1:<宿主端口>/ui/ | grep -o '<title>.*</title>'` → `<title>PCLink Authentication</title>`。

## 默认凭据

- 镜像**没有**预置 Web UI 密码。首次启动 `setup_completed=false`，此时移动 API 关闭（`/macro` 等返回 503）。按真实部署方式，以管理员身份首次初始化：
  `curl -sk --noproxy '*' -X POST https://127.0.0.1:<宿主端口>/auth/setup -H 'Content-Type: application/json' -d '{"password":"<你的密码>"}'`（长度 >= 8）
- 本交付复现时使用的实验口令是 `PclinkLab!2026`（仅用于本地实验，可自行另设）。

## 已知现象（不是坏了）

- 日志有 `Failed to initialize uinput device: "/dev/uinput" does not exist`：容器无 uinput/显示设备，输入注入类功能不可用，不影响 API 与配对/宏执行。
- 日志有 `No display detected ... Headless mode` / `No system tray support available`：正常，headless 运行。
- 日志有 `Downloading tunnel engine executable from https://github.com/cloudflare/cloudflared/...`：后台可选下载，失败也无影响（本实验不依赖它）。
- 服务使用自签证书，所有 HTTPS 客户端需跳过证书校验（`curl -k` / `ssl._create_unverified_context()`）。

## 镜像瘦身审计

- `slimming.profile`: `repro-rebuild`（由 `slim-audit.sh` 在验证后写入 `MANIFEST.json`）
- before 556,800,441 字节（单阶段 + 构建工具链保留的基线镜像）→ after 389,638,659 字节
- methods：多阶段构建（builder 编 wheel → python:3.12-slim 运行层）、`--no-install-recommends`、同层清 apt lists/doc/man、`pip --no-cache-dir`、`PYTHONDONTWRITEBYTECODE`、仅装运行所需 wheel、删除源码临时目录与缓存

## 安全声明

- 这是**漏洞复现实验环境**：镜像运行的是含已知未认证 RCE 链的 PCLink 5.2.0，且实验口令弱。
- `docker run -P` 会把端口发布到宿主**所有接口**；**严禁**暴露到公网或不可信网络，仅在隔离实验环境使用。

## 本环境不展示什么（边界）

- 只覆盖 LAN/直连端口 38080 上的流程；未覆盖 Cloudflare/WAN 中继路径（上游在 WAN 下拦截 `/pairing`）。
- 未使用真实手机 App / Web 浏览器；以 HTTP 客户端 API 级复现。
- 未测试 `command` 以外的宏动作类型；未测试管理员修改过 `default_device_permissions` 的配置。
- 容器以 root 运行；镜像只从上游 `v5.2.0` 源码原样构建（未改源码）。

## 复现状态（自动生成）

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-160873 | PASS | 318 | evidence/CVE-2026-160873.pcap | poc/cve-2026-160873.py | REPORT-CVE-2026-160873.md | PCLink 5.2.0: unauth GET /ui/pairing/list(HTTP 200) leaked pairing_id -> unauth POST /ui/pairing/approve(HTTP 200) approved attacker request -> /pairing/request returned api_key -> X-API-Key POST /macro/execute command step(HTTP 200) executed shell in container and called back /rce?nonce=RV-9dc74896222d0ca4fae76127... |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
