# Magic 23.5.18 —— CVE-2026-162879 种子 + 2 条扩展候选（CVE-2026-160663 / CVE-2026-160664）可复现环境

本目录是 **Magic Cloud 后端（polterguy/magic）v23.5.18** 的漏洞复现交付：可一键启动的真实 Magic 后端镜像
+ 3 个 PoC + 抓包证据 + 报告。交付内容：

| CVE | 类型 | 结论 | 报告 | PoC | PCAP |
|---|---|---|---|---|---|
| CVE-2026-162879（种子） | 未认证 `download-pdf` / `download-txt` 路径穿越读 `files/config/appsettings.json` → `magic:auth:secret` → 伪造 root JWT → Hyperlambda evaluator `[system.execute]` RCE | **PASS** | `REPORT-CVE-2026-162879.md` | `poc/cve-2026-162879.py` | `evidence/CVE-2026-162879.pcap`（149 帧） |
| CVE-2026-160663（候选） | 导入 OpenAPI 生成的 HTTP 客户端端点对 path 参数未转义 → `id=../admin/customers` 调未声明的上游操作 | **PASS** | `REPORT-CVE-2026-160663.md` | `poc/cve-2026-160663.py` | `evidence/CVE-2026-160663.pcap`（62 帧） |
| CVE-2026-160664（候选） | `magic.ai.chat` 缺授权：匿名以任意 `user_id` 调 `/magic/system/openai/chat` 把他人问卷答案注入模型会话 | **PASS** | `REPORT-CVE-2026-160664.md` | `poc/cve-2026-160664.py` | `evidence/CVE-2026-160664.pcap`（194 帧） |

交付契约：`MANIFEST.json`（镜像 digest、tar sha256/字节数、slimming、每条 CVE 的 verdict/evidence/nonce/pcap 校验）。
扩展检索：`docs/CVE-2026-162879-nvd-candidates.md`（通道 `api+cveorg`，5 条入选；3 条历史已 PASS 跳过，2 条复现 PASS，其余 over-limit/other-product 未尝试）。

## 1. 镜像

| 项 | 值 |
|---|---|
| 镜像 tag | `magic:23.5.18`（构建时也打了 `<image_prefix>/magic:23.5.18` 标签） |
| 镜像 digest | `sha256:a7726af3ae17d75096941a2a5851ee83cdbc64240f686ed5e6d59ba092228010` |
| 镜像大小 | 489207119 字节（瘦身前单阶段基线 2377012236 字节；多阶段后缩小约 79.4%） |
| 镜像 tar | `/home/wsl/chat/docker_tar/magic_23.5.18.tar`（交付目录之外；495140864 字节，sha256 `27d9008000f31ec77c3e88daafd244a6a1c8d0426e1936033fd93cf266a6c82a`，校验以 `MANIFEST.json` 的 `tar_sha256`/`tar_bytes` 为准） |
| role | `repro`（单镜像，3 个 CVE 均在同一个 digest 上验证） |
| 来源 | 上游 `polterguy/magic` tag `v23.5.18`（GitHub codeload tarball sha256 `edf010bba99b796c0b7c8bc3411d9a9a01dc29bcc8b9f43c3d17ed31fab5ec95`），`backend/` + `plugins/` 源码未修改；.NET 10 多阶段发布构建，运行时 `mcr.microsoft.com/dotnet/aspnet:10.0` |
| 瘦身 | `repro-rebuild`：多阶段构建、只带 aspnet:10.0 运行时、`COPY --chown` 免多余层、apt `--no-install-recommends` 并在同一层清理、去掉 SDK 构建工具链与源码 |
| 入口 | 非 root 用户 `app`，`ENTRYPOINT ["python3","/usr/local/bin/provision.py"]`，最后 `exec dotnet backend.dll` 作为 PID 1 |
| 端口 | 容器内 `4444`（`ASPNETCORE_URLS=http://+:4444`） |

## 2. 导入与启动

```bash
# tar 交付在 /home/wsl/chat/docker_tar/ 下（外部目录）；或 `docker load -i <拿到的 *.tar>`
docker load -i /home/wsl/chat/docker_tar/magic_23.5.18.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep ':23.5.18$' | head -1)   # magic:23.5.18
docker run -d --name magic-23518-repro -p 127.0.0.1:14518:4444 "$IMG"
# 约 8~15 秒后 provision 完成；健康检查：
curl -sS --noproxy '*' http://127.0.0.1:14518/magic/system/healthz     # {"status":"ok"}
```

- 种子 `CVE-2026-162879` 与候选 `CVE-2026-160663` 的 PoC：`160663` 的 PoC 在**宿主**起 mock 上游 HTTP 服务
  （默认 `0.0.0.0:19999`），需要容器能访问宿主，请按上表之外再给容器加
  `--add-host host.docker.internal:host-gateway`（容器内包已能解析 `host.docker.internal`）。
- 候选 `CVE-2026-160664` 的 PoC 需要用宿主 `docker` 命令（`docker cp` + `docker exec`）在容器内起 mock OpenAI
  HTTPS 服务（`127.0.0.1:443`），并会把容器 `/etc/hosts` 的 `api.openai.com` 指向 `127.0.0.1`、把
  `magic:trusted-certs` 设为 `*`（管理员配置，PoC 自己完成）；容器不必额外加 `--add-host`。
- 端口映射只绑 `127.0.0.1`。**不要把容器端口暴露到公网/不可信网络**（见 §7 安全声明）。
- 停止与清理：`docker rm -f magic-23518-repro`

## 3. 环境里有什么（provision.py 做了什么，均为管理员配置，不改 Magic 源码）

容器首次启动（此时 `magic:auth:secret` 为出厂短值 `q`，长度 < 50）时，`/usr/local/bin/provision.py` 通过 Magic 自己的 HTTP 接口置备：

1. `GET /magic/system/auth/authenticate?username=root&password=root`（出厂引导票据）→
   `POST /magic/system/config/setup`：写入 100–200 字符随机 `magic:auth:secret` 到 `files/config/appsettings.json`，创建 `root` 用户（口令 `RootDemoPass-2026!`），并建 `magic.db`；
2. 置备可幂等重入（重启后 secret 已 >= 50 字符则跳过）；完成后 `exec dotnet backend.dll`。

- 本交付的 3 个 PoC 需要的其余前置（公开聊天类型、`magic:openai:key`、`ml_requests` 问卷行、`victimuser`、mock 上游/模型服务、容器 `/etc/hosts` 等）都由**各 PoC 自己**通过管理员 HTTP 接口或 docker 命令设置，并在对应报告里逐条写明。

## 4. 账号 / 凭据（演示用，仅限本地隔离环境）

| 用户 | 口令 | 角色 | 说明 |
|---|---|---|---|
| `root` | `RootDemoPass-2026!` | root | 管理员；provision.py 创建。候选 160663 / 160664 的 PoC 用其做管理员前置配置；种子 162879 的 PoC 不使用任何口令 |

（种子 `CVE-2026-162879` 的攻击链全部匿名：路径穿越读配置 → 用泄露的 JWT secret 自行伪造 root JWT。）

## 5. 验证方式（可重跑）

3 个 CVE 都在同一镜像 digest 上用 `repro-verify.sh` 验证过（`REPRO_VERIFY: PASS`，见各报告）。
本机自动化抓包曾出现 0 帧（dumpcap 启动时序），因此抓包按手册用 `capture-pcap.sh` 手工 `start → 跑 PoC → stop → archive`，
再用 `repro-verify.sh --nonce <nonce> --pcap evidence/CVE-*.pcap --update-manifest` 复核。重跑：

```bash
# 0) 启动容器（候选 160663 建议带 --add-host host.docker.internal:host-gateway；160664 需宿主 docker CLI）
docker run -d --name magic-23518-repro -p 127.0.0.1:14518:4444 \
  --add-host host.docker.internal:host-gateway magic:23.5.18

# 1) 种子 CVE-2026-162879（纯 HTTP，匿名）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-162879.py \
     --target http://127.0.0.1:14518 --cve CVE-2026-162879 \
     --capture-port 14518 --timeout 120 --update-manifest --project .

# 2) 候选 CVE-2026-160663（PoC 在宿主 0.0.0.0:19999 起 mock 上游）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160663.py \
     --target http://127.0.0.1:14518 --cve CVE-2026-160663 \
     --capture-port 14518 --timeout 120 --update-manifest --project .

# 3) 候选 CVE-2026-160664（PoC 在容器内起 mock OpenAI；需宿主 docker CLI + openssl）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160664.py \
     --target http://127.0.0.1:14518 --cve CVE-2026-160664 \
     --capture-port 14518 --timeout 180 --update-manifest --project .
```

期望：`REPRO_VERIFY: PASS`，PoC 末行 `REPRO_VERDICT: PASS ...`，PCAP 含 `X-Repro-Nonce` 对应的本次 nonce。
每条 CVE 的完整攻击链、对照实验、pcap 帧表见各自 `REPORT-CVE-*.md`。

## 6. 已知现象与边界

- 3 条 CVE 同属上游 v24.5.19 安全修复（种子 `CVE-2026-162879` 修复于 `a2e07fae642229cc8582c0cd41f66ff4d03fb455`；候选 160663/160664 修复于 `85710650c7559d4ed9277deb07c8d2e3f339462a`）。均**未在修复版本做「同一 PoC 失败」回归**。
- `CVE-2026-160663`：按公告是「authenticated users」可注入 `../`；本环境 OpenAPI 导入生成出的端点模板本身没有 `auth.ticket.verify`（匿名可调）；公告里的「with the configured API key」部分 v23.5.18 未支持（导入器不处理 `securitySchemes`），未验证；只跑了 `get` 模板。
- `CVE-2026-160664`：公告的「聊天机器人复述」环节用 mock OpenAI 代替真实模型；证据是发往模型提供方（`https://api.openai.com/v1/responses`）的**请求体已含受害者问卷答案**。非流式（`stream=false`）调用在 v23.5.18 实测 500（`strings.trim` 空引用），PoC 使用 `stream=true`。匿名调用需通过 Magic 内置 SHA-256 工作量证明 CAPTCHA（公钥由公开 JS `/magic/system/misc/magic-captcha.js` 提供，任何匿名访客可算），不构成门槛。
- `CVE-2026-162879`：路径穿越只能读到 `files/` 根之内的文件（逃出 `files/` 根被 `RootResolver.AbsolutePath` 拒绝，实测 500）；同修复提交的另外三个 `.get.hl`（include-chatbot/include-javascript/include-style-search）未单独跑 PoC。
- 本机 `nvd-search.sh` 不支持 `--exclude-ids-file`（argparse 报错），已手工核对 `known_cves.txt` / `known_projects.json` / MANIFEST / 队列，确认 3 条历史 PASS（CVE-2026-161567/160665/160666）跳过后再复现其余 2 条；kit 脚本未修改。NVD 检索需 `unset HTTP_PROXY HTTPS_PROXY ...`（否则 TLS EOF）。
- 知识边界：本镜像只含 .NET 后端（无 Chromium、无前端），SQLite 存储；PoC 在宿主机/容器内起的 mock 上游与 mock OpenAI 只为本地复现。

## 7. 安全声明

- 本镜像是**漏洞复现环境**：包含可被未认证用户利用的已知漏洞与弱演示口令。
  只允许在隔离的本地实验网络中使用，**严禁暴露公网或任何不可信网络**。
- 镜像不申请特权、不用 `--network host`；容器内数据（`/magic/files`）只在容器文件系统内。
- 构建阶段只使用 .NET 官方基础镜像（`mcr.microsoft.com/dotnet/sdk:10.0` / `aspnet:10.0`）与 NuGet 公共源。

## 8. 目录结构

```
README.md                              本文件
MANIFEST.json                          交付契约（image digest、tar sha256/bytes、slimming、3 个 CVE 条目、nonce、pcap 校验）
REPORT-CVE-2026-162879.md              种子复现报告（PASS）
REPORT-CVE-2026-160663.md              候选复现报告（PASS）
REPORT-CVE-2026-160664.md              候选复现报告（PASS）
poc/cve-2026-162879.py                 种子 PoC
poc/cve-2026-160663.py                 候选 PoC（内置 mock 上游 HTTP 服务器）
poc/cve-2026-160664.py                 候选 PoC（经 docker CLI 在容器内起 mock OpenAI）
evidence/CVE-2026-162879.pcap          抓包证据（149 帧）
evidence/CVE-2026-160663.pcap          抓包证据（62 帧）
evidence/CVE-2026-160664.pcap          抓包证据（194 帧）
evidence/SHA256SUMS                    证据校验和
evidence/MAP.tsv                       抓包溯源（iface/filter/时间/nonce）
docs/CVE-2026-162879-nvd-candidates.md 扩展检索候选文档（含跳过/未尝试说明）
docker/Dockerfile                      镜像构建文件（交付清理时移出到 ../magic_23.5.18_build/）
docker/Dockerfile.before               单阶段瘦身前基线（before_bytes 来源）
docker/provision.py                    容器入口置备脚本
work/                                  扩展检索原始 JSON 与构建日志（交付清理时移出到 ../magic_23.5.18_build/）
```

镜像 tar 在交付目录之外：`/home/wsl/chat/docker_tar/magic_23.5.18.tar`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162879 | PASS | 149 | evidence/CVE-2026-162879.pcap | poc/cve-2026-162879.py | REPORT-CVE-2026-162879.md | anonymous GET /magic/system/openai/download-txt?file=../../../../config/appsettings.json (and download-pdf) returned files/config/appsettings.json with the 197-char magic:auth:secret; a forged HS256 root JWT (unique_name/role root) then got HTTP 200 on /magic/system/magic/users (roles [root]) and /magic/system/config/load (secret matches), and POST /magic/system/evaluator/evaluate ran [system.execute] returning id output and the marker; anonymous and wrong-key tokens got HTTP 401 |
| CVE-2026-160663 | PASS | 62 | evidence/CVE-2026-160663.pcap | poc/cve-2026-160663.py | REPORT-CVE-2026-160663.md | OpenAPI-imported endpoint /magic/modules/openapidemo/api_orders_id (spec declares only GET /api/orders/{id}) with id=../admin/customers made Magic call the undocumented upstream GET /api/admin/customers (mock upstream recorded /api/admin/customers; HTTP 200 returned {"scope":"admin","customers":[{"name":"Alice Secret",...}]}); control id=42 called /api/orders/42 and the admin op was not exported as its own endpoint (404) |
| CVE-2026-160664 | PASS | 194 | evidence/CVE-2026-160664.pcap | poc/cve-2026-160664.py | REPORT-CVE-2026-160664.md | anonymous POST /magic/system/openai/chat (public chat type, built-in PoW CAPTCHA token from /magic/system/misc/magic-captcha.js) with user_id=victimuser made the magic.ai.chat slot load the victim's stored questionnaire rows (ml_requests questionnaire=1 context=1) into the session sent to the model provider: the mock https://api.openai.com/v1/responses inside the container received victim@example.invalid and +1-555-0164 in the request body (HTTP 200); a fresh visitor user_id request sent no victim data, and without the admin's public type anonymous chat was HTTP 401 |

总计 3 条：PASS=3 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
