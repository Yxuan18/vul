# gpt4free 9.2.8 —— 复现镜像 + CVE-2026-156570 复现交付

本目录是交付根目录。包含一个基于 PyPI `g4f==9.2.8`（上游 GitHub `xtekky/gpt4free` tag `v9.2.8`）
的通用复现镜像（`role=repro`）和一条漏洞的复现三件套（PoC / PCAP / 报告）：

- 种子 `CVE-2026-156570`：`POST /mcp` JSON-RPC 端点缺少认证 + 容器内部署 safe mode 自动关闭
  → 未认证 `tools/call shell_execute` 执行任意 shell 命令（CWE-306，CVSS 3.1 9.8 / 4.0 9.3，CRITICAL）

- 交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、CVE 条目、nonce、PCAP 绑定）
- 漏洞报告：`REPORT-CVE-2026-156570.md`
- PoC：`poc/cve-2026-156570.py`
- 证据：`evidence/CVE-2026-156570.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv`
- 文档：`docs/CVE-2026-156570-nvd-candidates.md`（NVD/CVE.org 扩展检索：命中 1 条即种子自身，无其他候选）

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156570 | PASS | 177 | evidence/CVE-2026-156570.pcap | poc/cve-2026-156570.py | REPORT-CVE-2026-156570.md | gpt4free 9.2.8 容器（无 G4F_API_KEY，sandboxed=true→safe_mode=false，shell_execute=true）：未认证 POST /mcp tools/call shell_execute 执行 'id; echo RCE-RV-aa13015a0cf66eb1929808d4; hostname; head -1 /etc/passwd' -> HTTP 200 exit_code=0 stdout uid=0(root), RCE-RV-aa13015a0cf66eb1929808d4, hostname=8e5412fa3c23, root:x:0:0:root；写入 /tmp/g4f-rce-RV-aa13015a0cf66eb1929808d4.txt 后二次 tools/call 读回 nonce；对照：G4F_API_KEY 实例未认证/错 key 401、正确 key 200 执行同命令；G4F_MCP_SAFE_MODE=1 实例 'Tool shell_execute is disabled ... safe mode' |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 1) 校验交付的 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum *.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 2) 导入
docker load -i gpt4free_9.2.8.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'g4f:9.2.8' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

说明：镜像名带本机私有前缀（见 `docker images` 输出），MANIFEST 的 `image.tag` 只记录
`g4f:9.2.8` 这段仓库名:版本，导入后按上面的 `grep 'g4f:9.2.8'` 取实际镜像名即可。

## 启动与访问

镜像默认 `CMD sh -c "python -m g4f api --port ${G4F_API_PORT:-8080} --debug"`（与上游
`docker/supervisor-api.conf` 一致，**不设 `G4F_API_KEY`**）。起三个实例（靶机 + 两个对照）：

```bash
# 靶机：默认配置（无 G4F_API_KEY，容器内 safe mode 自动关闭）→ 可被未认证 RCE
docker run -dP --name g4f-cve156570 "$IMG"
# 对照 1：设置 G4F_API_KEY（认证门开启）
docker run -dP --name g4f-cve156570-ctrl --env G4F_API_KEY=CtrlKey-9.2.8-lab "$IMG"
# 对照 2：显式 safe mode（shell_execute 工具禁用）
docker run -dP --name g4f-cve156570-safe --env G4F_MCP_SAFE_MODE=1 "$IMG"

# -P 每次端口随机，必须现查
PORT=$(docker port g4f-cve156570 8080/tcp | head -1 | sed 's/.*://')
CPORT=$(docker port g4f-cve156570-ctrl 8080/tcp | head -1 | sed 's/.*://')
SPORT=$(docker port g4f-cve156570-safe 8080/tcp | head -1 | sed 's/.*://')
echo "$PORT $CPORT $SPORT"

# 就绪自检：GET /mcp（未认证）应返回 JSON，含 "sandboxed":true,"safe_mode":false,"shell_execute":true
curl --noproxy '*' -sS "http://127.0.0.1:$PORT/mcp" | python3 -c "import json,sys;d=json.load(sys.stdin);print({k:d[k] for k in ('sandboxed','safe_mode','shell_execute')})"
```

访问宿主机映射端口必须加 `--noproxy '*'`（本机全局代理会劫持 127.0.0.1）。

一键动态验证（抓包 + nonce 绑定 + 回写 MANIFEST）：

```bash
CONTROL_TARGET="http://127.0.0.1:$CPORT" CONTROL_KEY=CtrlKey-9.2.8-lab \
SAFE_TARGET="http://127.0.0.1:$SPORT" \
bash /home/wsl/yixuan_skills/vul/kit/scripts/repro-verify.sh poc/cve-2026-156570.py \
    --target "http://127.0.0.1:$PORT" --cve CVE-2026-156570 \
    --capture-filter "tcp port $PORT or tcp port $CPORT or tcp port $SPORT" --iface lo \
    --update-manifest --project "$PWD"
```

手工 curl 对照（触发 / 认证对照 / safe mode 对照）与判定标准见
`REPORT-CVE-2026-156570.md` §4 与 §6。PoC 的 `CONTROL_TARGET` / `CONTROL_KEY` / `SAFE_TARGET`
三个环境变量（也可用同名 `--control-target/--control-key/--safe-target` 参数）用于接入两个对照实例；
不设时 PoC 仍会跑靶机的触发与工具级对照，但会跳过这两组对照并打印 `[SKIP]`。

## 环境配置（与上游官方 Docker 镜像的差异）

- 镜像：`python:3.11-slim` + `pip install "g4f[slim]==9.2.8"`（PyPI 官方包，版本 9.2.8，
  与 GitHub tag `v9.2.8` 对应）。启动命令与上游 `docker/supervisor-api.conf` 相同：
  `python -m g4f api --port 8080 --debug`，未设置 `G4F_API_KEY`。
- 上游官方 `docker/Dockerfile` 基于 `selenium/node-chrome`，API 以 `SEL_UID`（非 root）运行，
  并带 xvfb/vnc/novnc 与 g4f-go 嵌入式 Python 运行时；本镜像用 `python:3.11-slim` 直接跑
  PyPI 包，进程为 root。因此本镜像里 `id` 显示 `uid=0(root)`；在官方镜像里同一命令会以
  `SEL_UID` 身份执行（漏洞本身相同：未认证任意命令执行）。
- 可用环境变量：`G4F_API_PORT`（端口，默认 8080）、`G4F_API_KEY`（设置后 `/mcp` 等所有路由
  需要 `g4f-api-key` 头 / Bearer / Basic，**这是上游的修复/缓解方式**）、
  `G4F_MCP_SAFE_MODE=1|0`（强制 safe mode 开/关）、`G4F_MCP_SHELL=1|0`（强制 shell 工具开/关）、
  `G4F_SANDBOX=1|0`（强制容器探测结果）。
- 容器内 `/app` 为工作区（`shell_execute` 的 `cwd` 只能相对它），`/root/.g4f` 为默认配置/数据目录。
- 启动时 g4f 会尝试从 `gpt4free/pa-providers` 下载 PA provider 列表（日志
  `pa-providers: downloaded 35 file(s)`）；无外网时该步失败但不影响 /mcp 端点启动。

## 默认凭据

- 无任何默认账号或口令；镜像**默认没有设置 `G4F_API_KEY`**，因此 `/mcp` 及所有路由无需认证
  （这正是 CVE-2026-156570 的条件）。
- 对照实例的 key `CtrlKey-9.2.8-lab` 只是本实验的自定义值（`--env G4F_API_KEY=...` 可任意改）。

## 安全声明

- 本镜像默认配置（无 `G4F_API_KEY`）**存在可被未认证利用的 CVE-2026-156570**：任何能访问 8080
  端口的人都可以通过 `POST /mcp` 的 `shell_execute` 工具在容器内以运行用户身份执行任意命令。
- `docker run -P` 会把端口发布到宿主**所有接口**；**严禁**把该容器暴露到公网或不可信网络，
  只在受控/隔离实验环境（建议 `-p 127.0.0.1:<port>:8080` 仅绑回环）中使用。
- 容器内未挂载宿主目录/凭据、无 docker.sock，不需要 `--privileged` / `--cap-add` / `--device` /
  `--network host`。
- 缓解：设置 `G4F_API_KEY`（所有路由强制 `g4f-api-key` / Bearer / Basic 认证）或
  `G4F_MCP_SAFE_MODE=1`（禁用 `shell_execute`）。

## 已知现象 / 边界

- 这是通用复现镜像（`role=repro`），不是固件或整机仿真：Debian slim 容器 + PyPI 包，API 直接
  前台运行（uvicorn），无 systemd、无 xvfb/vnc/图形界面。
- `shell_execute` 工具只在「容器/sandbox 探测为真 → safe mode 自动关闭」时才注册；裸机默认
  safe mode 开启、不注册该工具（仅源码静态确认，未做裸机动态对照）。
- 上游 9.2.8 是目前最新版本（截至 2026-12-22），尚无修复版本；未做修复前后对比。
- 未测试 WebSocket `/mcp` 路径、HTTPS、以及除 `shell_execute` 外的其他 MCP 工具在无认证下的影响。
- 扩展检索（NVD + CVE.org，关键词 `gpt4free`）只有本 CVE 一条记录，无其他候选可复现；
  关键词 `g4f` 命中的另一条属于不同产品 `ramon-victor freegpt-webui`（`other-product`）。
- 更完整的边界与未测项见 `REPORT-CVE-2026-156570.md` §7。
