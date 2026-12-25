# Magic 24.5.11 —— CVE-2026-158714 可复现环境（Docker 镜像 + 复现证据）

本目录是 CVE-2026-158714（Magic < 24.5.15，CWE-863 授权不当）的完整复现交付：
可一键启动的真实 Magic Cloud 后端镜像（v24.5.11）+ PoC + 抓包证据 + 报告。

- 复现报告：`REPORT-CVE-2026-158714.md`（结论 **PASS**）
- PoC：`poc/cve-2026-158714.py`
- 证据：`evidence/CVE-2026-158714.pcap`（108 帧，sha256 见 `MANIFEST.json` / `evidence/SHA256SUMS`）
- 扩展检索候选文档：`docs/CVE-2026-158714-nvd-candidates.md`（0 条入选）
- 交付契约：`MANIFEST.json`（镜像 digest、tar sha256/字节数、nonce、pcap 校验）

## 1. 镜像

| 项 | 值 |
|---|---|
| 镜像 tag | `magic:24.5.11`（构建时同时打标 `<image_prefix>/magic:24.5.11`，`image_prefix` 见插件配置） |
| 镜像 digest | `sha256:2c9f92a1a363b6ecb74488f8c54ed82961e6df0fc85ac888921d02f18ac790f7` |
| 镜像 tar | `magic_24.5.11.tar`（557 MiB / 583064576 字节，sha256 `42e322993c3413d1bd780e4b69a9839d951430e28d604908769fbe7971a0d5d9`） |
| role | `repro`（单镜像） |
| 来源 | 上游 `polterguy/magic` tag `v24.5.11`，`backend/` + `plugins/` 源码未修改，`.NET 10` 发布构建 |
| 运行时 | `mcr.microsoft.com/dotnet/aspnet:10.0`，入口脚本 `/usr/local/bin/provision.sh` |

## 2. 导入与启动

```bash
docker load -i magic_24.5.11.tar
docker run -d --name magic-repro -p 127.0.0.1:14444:4444 magic:24.5.11
# 就绪：约 10 秒后 provision.log 出现 "provisioning complete"；健康检查：
curl -sS --noproxy '*' http://127.0.0.1:14444/magic/system/healthz     # {"status":"ok"}
```

> 端口 4444 是容器内端口；`-p 127.0.0.1:14444:4444` 只绑定回环地址。**不要**把容器端口暴露到公网：
> 演示账号口令弱且后端自带任意 Hyperlambda 执行能力（这正是本复现要展示的服务端权限面）。

停止与清理：

```bash
docker rm -f magic-repro
```

如需从源码重建镜像（无需网络拉源码，构建上下文已包含在上游源码快照中）：

```bash
# 交付目录里 docker/ 会在交付清理时被移出到 ../<项目名>_build/docker/，快照与 Dockerfile 都在那里
docker build -t <image_prefix>/magic:24.5.11 <项目>_build/docker/
```

## 3. 环境里有什么（置备脚本做了什么）

容器首次启动时，`provision.sh` 以管理员身份通过 Magic **自己的 HTTP 接口**置备（不修改 Magic 源码）：

1. 首次启动（JWT secret 为空）→ `GET /magic/system/auth/authenticate?username=root&password=root` →
   `POST /magic/system/config/setup`（写入 100+ 字符 JWT secret、创建 root 用户）；
2. 重启 → `POST /magic/system/magic/roles`（role `user`）、`users`（`alice`）、`users_roles`（alice → user）、
   `tasks/create` + `tasks/due/add`（任务 `housekeeping`，`repeats:5.seconds`）、
   `POST /magic/system/crudifier/sandbox-api`（用 Magic 自带 Sandbox API 生成器生成沙箱端点
   `/magic/modules/demo/sandbox`，策略见镜像内 `/usr/local/share/magic-demo/sandbox-policy.json`）；
3. 再次重启 → `UseMagicSchedulerAsync()` 读 `task_due` 并给 `housekeeping` 装 5 秒定时器。

沙箱策略（管理员配置，也是漏洞成立的条件）：

```json
{"timeout":20000,"maxHyperlambda":4000,"returnCode":true,
 "rules":[{"role":"user","limit":100,"window":60,
           "slots":["data.connect","data.read","data.update"]}, ...]}
```

`data.connect` 没有固定 pin（v24.5.14 才要求 pin），且 v24.5.11 的白名单不拒绝指向 `magic` 库。

## 4. 账号 / 凭据（演示用，仅限本地隔离环境）

| 用户 | 口令 | 角色 | 说明 |
|---|---|---|---|
| `root` | `RootDemoPass-2026!` | root | 管理员，仅置备脚本使用 |
| `alice` | `AliceDemoPass-2026!` | user | 低权限已认证用户，PoC 使用（沙箱白名单：data.connect/data.read/data.update） |

## 5. 验证方式（可重跑）

```bash
bash "$KIT/scripts/repro-verify.sh" poc/cve-2026-158714.py \
     --target http://127.0.0.1:14444 --cve CVE-2026-158714 \
     --capture-port 14444 --timeout 120 --update-manifest --project .
```

期望：`REPRO_VERIFY: PASS`，PoC 末行 `REPRO_VERDICT: PASS ...`，PCAP 含本次 nonce。

也可以直接手工看现象：

```bash
T=$(curl -sS --noproxy '*' "http://127.0.0.1:14444/magic/system/auth/authenticate?username=alice&password=AliceDemoPass-2026%21" | sed -n 's/.*"ticket":"\([^"]*\)".*/\1/p')
# 对照：沙箱用户不能写文件（白名单拦截）
curl -sS --noproxy '*' -X POST -H 'Content-Type: application/json' -H "Authorization: Bearer $T" \
  --data '{"hyperlambda":"io.file.save:/modules/proof/x.get.hl\n   .:hello"}' \
  http://127.0.0.1:14444/magic/modules/demo/sandbox
# → {"state":"rejected","reason":"Slot [io.file.save] doesn't exist in current scope, ..."}
```

完整攻击链见报告 §4/§6。

## 6. 已知现象与边界

- 知识边界详见 `REPORT-CVE-2026-158714.md` §7：仅 SQLite；未构建 v24.5.15 做修复回归；未单独验证
  `data.connect:m*` 前缀 pin 变体；沙箱端点 `authorization` 参数在 v24.5.11 运行期降级为“任意已认证用户”
  （所以匿名是 401 而非 403）。
- 种子 `CVE-2026-158714` 在 NVD/CVE.org 无可用同产品 CPE，扩展检索按关键词 `magic` 返回 800 命中、
  **0 条入选**（候选文档 `docs/CVE-2026-158714-nvd-candidates.md`）。
- 首次启动需要重启两次后端进程（置备脚本自动完成），整机约 10 秒就绪。
- 镜像里没有 Chromium / Python 槽依赖，镜像不含 web 前端。

## 7. 安全声明

- 本镜像是**漏洞复现环境**：包含可被低权限用户利用的已知漏洞（CVE-2026-158714）与弱演示口令。
  只允许在隔离的本地实验网络中使用，严禁暴露公网或任何不可信网络。
- 镜像不申请特权、不用 `--network host`、不访问宿主敏感目录；容器内数据（`/magic/files`）只在容器文件系统内。
- 构建阶段只使用 .NET 官方基础镜像（`mcr.microsoft.com/dotnet/sdk:10.0` / `aspnet:10.0`）与 NuGet 公共源。

## 8. 目录结构

```
README.md                         本文件
MANIFEST.json                     交付契约（镜像 digest、tar sha256/bytes、CVE 条目、nonce、pcap 校验）
REPORT-CVE-2026-158714.md         复现报告（PASS）
poc/cve-2026-158714.py            PoC（末行 REPRO_VERDICT）
evidence/CVE-2026-158714.pcap     抓包证据（108 帧）
evidence/SHA256SUMS               证据校验和
evidence/MAP.tsv                  抓包溯源（iface/filter/时间/nonce）
docs/CVE-2026-158714-nvd-candidates.md   扩展检索候选文档
magic_24.5.11.tar                 镜像 tar（docker load 可直接载入）
```

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-158714 | PASS | 108 | evidence/CVE-2026-158714.pcap | poc/cve-2026-158714.py | REPORT-CVE-2026-158714.md | alice (role user) sandbox whitelist [data.connect,data.read,data.update] reached the magic database (data.connect:magic) and rewrote tasks.housekeeping; Scheduler.ExecuteTaskAsync evaluated the tampered Hyperlambda with skipWhitelist and created /magic/modules/proof/pwned-RV-bfb9f7340e1a64ec4d930954 returning PWNED-RV-bfb9f7340e1a64ec4d930954; unauthenticated call rejected (HTTP 401) and sandboxed io.file.save rejected (state=rejected) |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->
