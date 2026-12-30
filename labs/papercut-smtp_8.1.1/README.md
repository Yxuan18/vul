# Papercut SMTP 8.1.1 漏洞复现镜像（CVE-2026-161359）

本目录是 **CVE-2026-161359**（Papercut SMTP 8.0.0–8.1.1 未认证 `/api/logs` 泄露 Forward/Relay 规则明文 SMTP 密码）的漏洞复现交付物，面向拿到镜像 tar 的使用者。

## 交付物

- `MANIFEST.json` —— 交付契约（镜像 digest、瘦身审计、tar 校验和、CVE 证据绑定）。
- 镜像 tar（**不放在本目录**）：交付时位于外部目录 `/home/wsl/chat/docker_tar/papercut-smtp_8.1.1_w023.tar`；校验和以 `MANIFEST.json` 的 `image.tar_sha256 = 0abbb5c6cafc958c04db77a04ecfa72adcac06e2c407fb643e32083d9fd622d3`、`image.tar_bytes = 144245248` 为准。
- `poc/cve-2026-161359.py` —— 可独立运行的 PoC（末行 `REPRO_VERDICT: PASS ...`）。
- `evidence/CVE-2026-161359.pcap` —— 本次验证的抓包（172 帧；sha256 见 `evidence/SHA256SUMS` 与 MANIFEST）。
- `REPORT-CVE-2026-161359.md` —— 复现报告（触发/对照/证据/边界）。
- `docs/CVE-2026-161359-nvd-candidates.md` —— NVD/CVE.org 关键词扩展检索结果。

## 镜像与瘦身审计

- 镜像标签：`papercut-smtp:8.1.1`（本地 digest `sha256:f6c763378351e6db2c5f640f7d5310b58aad788dc860424fa8898831346df558`，`role=repro`）。
- 构建来源：应用文件原样取自上游官方 8.1.1 镜像（OCI label `version=8.1.1`），只更换为 chiseled .NET 10 ASP.NET 底座并删除未使用的非 `linux-x64` 运行时资源与 `*.pdb`。
- 瘦身审计（`MANIFEST.image.slimming`）：
  - `profile = repro-rebuild`
  - `before_bytes = 283863989`（上游官方 8.1.1 镜像）
  - `after_bytes = 143853192`（本镜像）
  - `methods = ["multi-stage-copy-from-upstream", "slim-base(aspnet:10.0-noble-chiseled)", "drop-non-linux-x64-runtimes", "drop-pdb-debug-symbols"]`

## 导入与启动

```bash
# 1) 导入 tar（放在外部目录）
docker load -i /home/wsl/chat/docker_tar/papercut-smtp_8.1.1_w023.tar
# 2) 查看镜像名与标签（形如 <前缀>/papercut-smtp:8.1.1 或 papercut-smtp:8.1.1）
docker images

# 3) 启动（推荐固定回环端口；PoC 默认 SMTP 端口 = HTTP 宿主端口 + 1）
docker run -d --name papercut-811 \
  -p 127.0.0.1:18231:8080 -p 127.0.0.1:18232:2525 \
  papercut-smtp:8.1.1

# 4) 查看映射端口
docker port papercut-811
```

- 若用 `docker run -P`（或 `run-app.sh` 默认的 `-P`）启动：**每次启动端口都会随机重新分配**，必须用 `docker port <容器>` 现查；此时运行 PoC 要显式传 `--smtp-port <SMTP 宿主端口>`。
- `-P` 会把端口发布到宿主机**所有接口**；本镜像仅用于隔离实验网，严禁暴露到公网/不可信网络。

## 默认凭据与配置

- **无默认账号口令**：8.1.1 的 Web UI 与 HTTP API（`/api/logs`、`/api/rules` 等）默认无认证。
- 默认端口：Web/HTTP 8080，SMTP 2525（`Production` 环境，监听 `0.0.0.0`）。
- 默认目录：消息 `/app/Incoming`，规则 `/app/rules.json`，日志文件 `/app/Logs`；无数据库、无外部依赖。
- 无必须修改的配置即可复现。

## 一键验证

```bash
curl --noproxy '*' http://127.0.0.1:18231/health
# 期望: Papercut WebUI server started successfully.
curl --noproxy '*' http://127.0.0.1:18231/
# 期望: HTML，<title>Papercut SMTP</title>

# 漏洞复现（需要全新启动的容器；会写入一条含实验假密码的 Forward 规则并投递邮件）
python3 poc/cve-2026-161359.py --target http://127.0.0.1:18231 --smtp-port 18232
# 末行期望: REPRO_VERDICT: PASS ...
```

PoC 使用的上游 SMTP 密码是实验专用假凭据 `PC-LabSmtpPass-9c1e4d7a`（非真实密钥）。

## 已知现象

- 启动日志里的 `WRN Storing keys in a directory '/home/app/.aspnet/DataProtection-Keys' ...` 与 `WRN No XML encryptor configured` 属正常提示，不影响功能。
- 瘦身镜像使用 chiseled 底座：**容器内没有 shell**（不能 `docker exec ... sh`），且未安装 ICU（`DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true`）；`.NET` 运行时版本为 10.0.16（上游 8.1.1 镜像为 10.0.15）。对本文复现路径无影响。
- 规则文件、`/app/Incoming` 与内存日志缓冲都在容器可写层；重建容器后状态清空。

## 安全声明

- 本镜像模拟的 Papercut SMTP 8.1.1 **HTTP API 无认证**，且存在明文 SMTP 密码泄露；只允许部署在本地/隔离实验环境。
- 默认 `-P` 会把端口发布到宿主所有接口：**严禁暴露公网或不可信网络**；建议显式绑定 `127.0.0.1`。
- 仅用于已获授权的漏洞复现与验证，不要用于未授权系统。

## 边界（这个环境不展示什么）

- 只包含受影响的 8.1.1 版本镜像，不含已修复的 8.1.2；未做 8.1.2 动态对照。
- 实测路径为 Forward 规则上游 SMTP 连接被拒导致的发送失败；Relay 规则与上游认证失败路径共用 `BaseRelayRuleDispatch.HandleSendFailure`，未单独动态测试。
- 通过未认证 `/api/logs` 的内存日志缓冲验证；未测试日志落盘文件与重启后的残留。
- 扩展检索（`nvd-search.sh`，关键词 `papercut-smtp`）因 NVD 不可达回退 CVE.org：`found=2 selected=0`，唯一候选 `CVE-2026-160657` 影响 `<8.1.1`、与本镜像版本不匹配（已修复），未复现；详见报告 §7 与 `docs/CVE-2026-161359-nvd-candidates.md`。

## 状态表

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161359 | PASS | 172 | evidence/CVE-2026-161359.pcap | poc/cve-2026-161359.py | REPORT-CVE-2026-161359.md | unauthenticated GET /api/logs returned Error entry seq=24 after SMTP-triggered ForwardRule send failure, logging SmtpPassword in clear text; control before trigger had 0 matches |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
