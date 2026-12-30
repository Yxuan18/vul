# Magic 24.5.9 —— CVE-2026-161567 种子 + 3 条同批候选（CVE-2026-160666 / 160667 / 160665）可复现环境

本目录是 **Magic Cloud 后端（polterguy/magic）v24.5.9** 的漏洞复现交付：可一键启动的真实 Magic 后端镜像
+ 4 个 PoC + 抓包证据 + 报告。交付内容：

| CVE | 类型 | 结论 | 报告 | PoC | PCAP |
|---|---|---|---|---|---|
| CVE-2026-161567（种子） | 授权不当：Hyperlambda 沙箱未固定 pin `io.file.execute` → 全信任执行 → JWT secret 泄露 → 伪造 root JWT | **PASS** | `REPORT-CVE-2026-161567.md` | `poc/cve-2026-161567.py` | `evidence/CVE-2026-161567.pcap`（204 帧） |
| CVE-2026-160666（候选） | refresh-ticket 不查数据库续签 JWT（撤角色/删用户后仍 retain root） | **PASS** | `REPORT-CVE-2026-160666.md` | `poc/cve-2026-160666.py` | `evidence/CVE-2026-160666.pcap`（312 帧） |
| CVE-2026-160667（候选） | mail 插件 `[server]` 覆盖字段留空时回退到配置 SMTP 凭据 → 发给攻击者 SMTP | **PASS** | `REPORT-CVE-2026-160667.md` | `poc/cve-2026-160667.py` | `evidence/CVE-2026-160667.pcap`（188 帧） |
| CVE-2026-160665（候选） | `Node.Clone()` 无环/深度保护：自引用节点 → 栈溢出，后端崩溃（DoS，exit 139） | **PASS** | `REPORT-CVE-2026-160665.md` | `poc/cve-2026-160665.py` | `evidence/CVE-2026-160665.pcap`（128 帧） |

交付契约：`MANIFEST.json`（镜像 digest、tar sha256/字节数、slimming、每条 CVE 的 verdict/evidence/nonce/pcap 校验）。
扩展检索：`docs/CVE-2026-161567-nvd-candidates.md`（5 条入选，3 条复现 PASS，2 条未尝试及原因见该文档正文）。

## 1. 镜像

| 项 | 值 |
|---|---|
| 镜像 tag | `magic:24.5.9`（构建时也打了 `<image_prefix>/magic:24.5.9` 标签） |
| 镜像 digest | `sha256:0c57b329fd63600451e7f79f086002b6cbca1ac6c237d04fc5f68c563a039632` |
| 镜像大小 | 609774472 字节（瘦身前单阶段基线 2726883810 字节；多阶段后缩小约 77.6%） |
| 镜像 tar | `/home/wsl/chat/docker_tar/magic_24.5.9.tar`（交付目录之外；615713792 字节，sha256 `6f3394c19e03cdc74bc65b6aead5d0ba52197e8ddeb811d1fc1472a96535cac0`） |
| role | `repro`（单镜像，4 个 CVE 均在同一个 digest 上验证） |
| 来源 | 上游 `polterguy/magic` tag `v24.5.9`，`backend/` + `plugins/` 源码未修改；.NET 10 多阶段发布构建，运行时 `mcr.microsoft.com/dotnet/aspnet:10.0` |
| 瘦身 | `repro-rebuild`：多阶段构建、只带 aspnet:10.0 运行时、`COPY --chown` 免多余层、apt `--no-install-recommends` 并在同一层清理、去掉 SDK 构建工具链与源码 |
| 入口 | 非 root 用户 `app`，`ENTRYPOINT ["python3","/usr/local/bin/provision.py"]`，最后 `exec dotnet backend.dll` 作为 PID 1 |
| 端口 | 容器内 `4444`（`ASPNETCORE_URLS=http://+:4444`） |

## 2. 导入与启动

```bash
docker load -i /home/wsl/chat/docker_tar/magic_24.5.9.tar
docker run -d --name magic-2459-repro -p 127.0.0.1:14459:4444 \
  --add-host host.docker.internal:host-gateway magic:24.5.9
# 约 8~15 秒后 provision 完成；健康检查：
curl -sS --noproxy '*' http://127.0.0.1:14459/magic/system/healthz     # {"status":"ok"}
```

- `--add-host host.docker.internal:host-gateway` 只有 CVE-2026-160667 的 PoC 需要：攻击者的假 SMTP
  监听端跑在宿主 `0.0.0.0:2526`，容器通过 `host.docker.internal` 访问它。其余 3 个 PoC 不需要该参数。
- 端口映射只绑 `127.0.0.1`。**不要把容器端口暴露到公网/不可信网络**（见 §7 安全声明）。
- 停止与清理：`docker rm -f magic-2459-repro`

## 3. 环境里有什么（provision.py 做了什么，均为管理员配置，不改 Magic 源码）

容器首次启动（此时 JWT secret 为空）时，`/usr/local/bin/provision.py` 通过 Magic 自己的 HTTP 接口置备：

1. 写 `files/config/appsettings.json` 的 `magic.smtp` 演示凭据（CVE-2026-160667 的前置）：
   `host=mail.demo.local, port=587, secure=false, username=demo-smtp-user, password=DemoSmtpPass-2026!, from="Demo Bot" <demo@demo.local>`；
2. `GET /magic/system/auth/authenticate?username=root&password=root`（初始 bootstrap 票据）→
   `POST /magic/system/config/setup`（写入随机 100+ 字符 JWT secret、创建 root 用户）；
3. 用 Magic 自带 Sandbox API 生成器 `POST /magic/system/crudifier/sandbox-api` 生成 3 个公开沙箱端点
   （`role:"*"`、无 `authorization`，策略 slots **未固定 pin**）：
   - `/magic/modules/demo/sandbox` ← `["io.file.execute"]`（种子 CVE-2026-161567 用）
   - `/magic/modules/demo/sandbox-lambda` ← `["reference","set-value","yield"]`（CVE-2026-160665 用）
   - `/magic/modules/demo/sandbox-mail` ← `["mail.smtp.send"]`（CVE-2026-160667 用）
4. 置备可幂等重入（重启后 `describe` 已存在则跳过）；完成后 `exec dotnet backend.dll`。

CVE-2026-160666（refresh-ticket）不需要额外配置，PoC 用演示 root 账号做管理员前置（建 bob、授 root、撤角色、删用户）。

## 4. 账号 / 凭据（演示用，仅限本地隔离环境）

| 用户 | 口令 | 角色 | 说明 |
|---|---|---|---|
| `root` | `RootDemoPass-2026!` | root | 管理员；provision.py 创建，CVE-2026-160666 的 PoC 用其做前置 setup；种子 CVE 伪造 root JWT 后不使用口令 |
| （SMTP 配置） | `demo-smtp-user` / `DemoSmtpPass-2026!` | — | `magic.smtp` 配置的演示凭据；CVE-2026-160667 泄露目标 |
| `bob`（PoC 运行期创建） | `BobDemoPass-2026!` | root→撤销 | CVE-2026-160666 的 PoC 自己创建/撤销/删除 |

## 5. 验证方式（可重跑）

四个 CVE 都在同一镜像 digest 上用 `repro-verify.sh` 验证过（`REPRO_VERIFY: PASS`）。重跑：

```bash
# 0) 启动容器（见 §2；14459 是本交付用过的端口）
# 1) 种子 CVE-2026-161567
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-161567.py \
     --target http://127.0.0.1:14459 --cve CVE-2026-161567 \
     --capture-port 14459 --timeout 120 --update-manifest --project .

# 2) CVE-2026-160666（refresh-ticket）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160666.py \
     --target http://127.0.0.1:14459 --cve CVE-2026-160666 \
     --capture-port 14459 --timeout 120 --update-manifest --project .

# 3) CVE-2026-160667（mail 凭据泄露；需容器带 --add-host，抓包同时含 HTTP+SMTP）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160667.py \
     --target http://127.0.0.1:14459 --cve CVE-2026-160667 \
     --capture-filter "tcp port 14459 or tcp port 2526" \
     --timeout 180 --update-manifest --project .
#    PoC 在宿主 0.0.0.0:2526 起假 SMTP；跑前确保 2526 空闲

# 4) CVE-2026-160665（Node.Clone 栈溢出；会杀掉后端，容器 exit 139，需 fresh 容器）
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-160665.py \
     --target http://127.0.0.1:14459 --cve CVE-2026-160665 \
     --capture-filter "tcp port 14459" \
     --timeout 120 --update-manifest --project .
```

期望：`REPRO_VERIFY: PASS`，PoC 末行 `REPRO_VERDICT: PASS ...`，PCAP 含 `X-Repro-Nonce` 对应的本次 nonce。
每条 CVE 的完整攻击链、对照实验、pcap 帧表见各自 `REPORT-CVE-*.md`。

## 6. 已知现象与边界

- 4 条 CVE 同属上游 PR #520 / commit `85710650c7559d4ed9277deb07c8d2e3f339462a`（v24.5.19）；种子 CVE-2026-161567
  修复于 commit `7ffb6fa807df30a73da8b3ebc42b9d8a06feb83a`（v24.5.10）。均未在修复版本做「同一 PoC 失败」回归。
- 3 个公开沙箱端点与演示 SMTP 配置属于管理员置备（Sandbox API 生成器的正常能力），不是默认安装自带；它们只影响
  “可复现环境”。种子 CVE 只用 `/magic/modules/demo/sandbox` 的未固定 pin `io.file.execute`。
- CVE-2026-160667 的 PoC 内置假 SMTP 服务器监听宿主 `0.0.0.0:2526`，只用于本地复现；仅验证 SMTP（未验证 POP3 变体）。
- CVE-2026-160665 是拒绝服务：触发后后端进程终止（容器 `Exited (139)`），需要 `docker start`/重建容器恢复。
- 扩展检索：NVD 通道经代理 TLS 失败 → 降级到 CVE.org（channel=cveorg，关键词 `magic`，400 命中，5 条入选）。
  160663（OpenAPI 路径穿越）与 160664（magic.ai.chat）未尝试（缺上游服务/OpenAI key），原因见候选文档正文。
- 本机 `nvd-search.sh` 不支持 `--exclude-ids-file`（argparse 报错），已手工核对 `known_cves.txt` / `known_projects.json` /
  全部 MANIFEST / 队列 / 日报，确认 5 条候选此前均未 PASS 后再复现；kit 脚本未修改。
- 知识边界：本镜像只含 .NET 后端（无 Chromium、无前端），SQLite 存储。

## 7. 安全声明

- 本镜像是**漏洞复现环境**：包含可被未认证/低权限用户利用的已知漏洞与弱演示口令。
  只允许在隔离的本地实验网络中使用，**严禁暴露公网或任何不可信网络**。
- 镜像不申请特权、不用 `--network host`；容器内数据（`/magic/files`）只在容器文件系统内。
- 构建阶段只使用 .NET 官方基础镜像（`mcr.microsoft.com/dotnet/sdk:10.0` / `aspnet:10.0`）与 NuGet 公共源。

## 8. 目录结构

```
README.md                              本文件
MANIFEST.json                          交付契约（image digest、tar sha256/bytes、slimming、4 个 CVE 条目、nonce、pcap 校验）
REPORT-CVE-2026-161567.md              种子复现报告（PASS）
REPORT-CVE-2026-160666.md              候选复现报告（PASS）
REPORT-CVE-2026-160667.md              候选复现报告（PASS）
REPORT-CVE-2026-160665.md              候选复现报告（PASS）
poc/cve-2026-161567.py                 种子 PoC
poc/cve-2026-160666.py                 候选 PoC
poc/cve-2026-160667.py                 候选 PoC（内置假 SMTP 服务器）
poc/cve-2026-160665.py                 候选 PoC（对照 + 自引用程序）
evidence/CVE-2026-161567.pcap          抓包证据（204 帧）
evidence/CVE-2026-160666.pcap          抓包证据（312 帧）
evidence/CVE-2026-160667.pcap          抓包证据（188 帧，含 SMTP AUTH PLAIN）
evidence/CVE-2026-160665.pcap          抓包证据（128 帧）
evidence/SHA256SUMS                    证据校验和
evidence/MAP.tsv                       抓包溯源（iface/filter/时间/nonce）
docs/CVE-2026-161567-nvd-candidates.md 扩展检索候选文档（含未尝试候选说明）
work/nvd-search-CVE-2026-161567.json   扩展检索原始结果
docker/Dockerfile                      镜像构建文件（交付清理时移出到 ../magic_24.5.9_build/）
docker/Dockerfile.before               单阶段瘦身前基线（before_bytes 来源）
docker/provision.py                    容器入口置备脚本
```

镜像 tar 在交付目录之外：`/home/wsl/chat/docker_tar/magic_24.5.9.tar`。

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-161567 | PASS | 204 | evidence/CVE-2026-161567.pcap | poc/cve-2026-161567.py | REPORT-CVE-2026-161567.md | anonymous POST /magic/modules/demo/sandbox (public policy, un-pinned io.file.execute) executed /misc/workflows/actions/misc/config.hl with full trust; a second io.file.execute on the yielded value leaked the 121-char magic:auth:secret in the sandbox reason; a forged HS256 root JWT then got HTTP 200 on /magic/system/magic/users (roles [root]) and /magic/system/config/load; anonymous and wrong-key tokens got HTTP 401 |
| CVE-2026-160666 | PASS | 312 | evidence/CVE-2026-160666.pcap | poc/cve-2026-160666.py | REPORT-CVE-2026-160666.md | bob (role root) JWT refreshed via GET /magic/system/auth/refresh-ticket after the root role was revoked: HTTP 200 new JWT still carrying role root, exp extended; refreshed token got HTTP 200 on root-only /magic/system/magic/users while a fresh login after revocation had no roles and got HTTP 403; after the user was deleted (login HTTP 401) refresh-ticket still returned HTTP 200 with role root and the token still reached the root-only endpoint |
| CVE-2026-160667 | PASS | 188 | evidence/CVE-2026-160667.pcap | poc/cve-2026-160667.py | REPORT-CVE-2026-160667.md | anonymous POST /magic/modules/demo/sandbox-mail with [mail.smtp.send] and a [server] override (attacker host, empty username/password nodes) made the backend authenticate to the attacker SMTP listener with the configured credentials: AUTH PLAIN captured demo-smtp-user/DemoSmtpPass-2026!; control override with explicit credentials sent those instead |
| CVE-2026-160665 | PASS | 128 | evidence/CVE-2026-160665.pcap | poc/cve-2026-160665.py | REPORT-CVE-2026-160665.md | anonymous POST /magic/modules/demo/sandbox-lambda with .foo / set-value:x:@.foo / reference:x:@.foo / yield:x:@.foo cloned a self-referential node in Node.Clone(); the connection dropped and /magic/system/healthz became unreachable (uncatchable stack overflow terminates the backend, container exits 139); the acyclic control program executed and the backend stayed up |

总计 4 条：PASS=4 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
