# logfire 6.0.0 —— 漏洞复现交付（CVE-2026-156488 + 同产品 CVE-2026-156489）

本目录是交付根目录。包含一个基于官方 `logfire` 6.0.0 / 6.0.1（PyPI 元包，实际 SDK 为 `logfire-sdk`）
+ `mcp` 1.30.0 的复现镜像（`role=repro`，单容器内含 **受害 6.0.0** 与 **修复对照 6.0.1** 两个
SignupLab 服务实例）和两条漏洞的复现三件套（PoC / PCAP / 报告）：

- `CVE-2026-156488`（种子，CVSS 9.2 CRITICAL，CWE-134）：`LogfireLoggingHandler` 把用户可控 mapping
  的 keys 合并进 log record 内部 attributes（`fill_attributes()` → `attributes.update(args)`），
  可覆盖 `logfire.msg_template`；配合 mapping 里 `"logfire.msg": null`，`Logfire.log()` 会对攻击者模板
  做 `str.format` 语义求值（属性/下标查找、format spec）→ 数据泄露（读 `os.environ` / 记录属性）、
  内存 DoS；修复：`logfire >= 6.0.1`（commit `342a5122117345abd03ebc42711620ca4fa0f2e6`，
  后续 `137643a`(6.0.1) / `0cac3ba`(6.1.0) 进一步加固）。
- `CVE-2026-156489`（同产品，CVSS 9.2 CRITICAL，CWE-134）：`logfire.instrument_mcp()` 在 mcp v1 下把
  MCP 工具名拼进 span message template（`'MCP request: tools/call ' + tool_name`），`Logfire.span()` 以
  `str.format` 语义用 span 属性（含 `request` 对象）求值 → 不可信 MCP server 可用工具名做模板注入
  （读 `os.environ` → `logfire.msg` 泄露、内存 DoS）；mcp v2 不受影响。修复：`logfire >= 6.0.1`
  （commit `473677179b1e47308fcd87210ef2177e1caa8ac5`，同一加固提交同上）。

受影响/修复版本（OSV/GHSA `GHSA-jr2p-9px8-3rhq` / `GHSA-rgqf-mf77-7rcf`）：
`CVE-2026-156488: logfire >= 0.27.0, < 6.0.1`；`CVE-2026-156489: logfire >= 3.12.0, < 6.0.1`（mcp v1）。
本环境实测：`logfire 6.0.0` 受影响，`logfire 6.0.1` 修复；`mcp 1.30.0`。

交付契约：`MANIFEST.json`（镜像 digest、tar_sha256/tar_bytes、两条 CVE 条目、nonce、PCAP 绑定、
`verified_on`）。每条漏洞：`poc/cve-<id>.py`、`evidence/CVE-<id>.pcap`、`REPORT-CVE-<id>.md`。

## 状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-156488 | PASS | 72 | evidence/CVE-2026-156488.pcap | poc/cve-2026-156488.py | REPORT-CVE-2026-156488.md | logfire 6.0.0 SignupLab /api/log + /api/webhook: mapping args keys are merged over the handler's internal attributes, so body {"logfire.msg": null, "logfire.msg_template": "..."} replaced logfire.msg_template (and the log span name) with the attacker template (logfire.msg_template='INJECTED[{username}] fn={code.function} {code.lineno} RV-2654508dea999b66f038385c'); "signup from %(username)s" stayed intact for normal input. Template evaluation with str.format attribute lookup confirmed: '{username:{signup_ctx.__class__.__init__.__globals__[os].environ[APP_BOOTSTRAP_SEED]}}' made Logfire emit FormattingFailedWarning containing the process env secret lfseed_2026_7c4a91e0d2b583f6 ("Invalid format specifier 'lfseed_2026_7c4a91e0d2b583f6'"; secret absent from request), and format spec width 48000000 allocated ~46400 KB peak RSS in 0.72s per log line. Fixed 6.0.1 control ignored attacker keys (template 'signup from %(username)s', msg 'None'), leaked neither warning nor secret and showed no allocation (640 KB); nonce bound in requests |
| CVE-2026-156489 | PASS | 60 | evidence/CVE-2026-156489.pcap | poc/cve-2026-156489.py | REPORT-CVE-2026-156489.md | logfire 6.0.0 + mcp 1.30.0 SignupLab /api/mcp/call: MCP server advertised tool name is appended to the span message template ('MCP request: tools/call <tool_name>') and formatted with str.format lookups against span attributes; tool name '{request.__class__.__init__.__globals__[sys].modules[os].environ[APP_BOOTSTRAP_SEED]}' produced logfire.msg='MCP request: tools/call lfseed_2026_7c4a91e0d2b583f6' (os.environ[APP_BOOTSTRAP_SEED] via request.__class__.__init__.__globals__[sys].modules[os]; secret absent from request), item lookup '{request.params.arguments[x]}' gave logfire.msg='MCP request: tools/call 7', and tool name '{request.params.name:>96000000}' allocated ~93596 KB peak RSS in 1.87s; normal tool 'my_tool' -> 'MCP request: tools/call my_tool'. Fixed 6.0.1 control uses template 'MCP request: tools/call {request.params.name}' and treats the tool name as literal data (no secret, -184 KB allocation); nonce bound in requests |

总计 2 条：PASS=2 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 导入镜像

```bash
# 校验交付 tar（校验和以 MANIFEST.json 的 tar_sha256 / tar_bytes 为准）
sha256sum logfire_6.0.0.tar
python3 -c "import json;m=json.load(open('MANIFEST.json'));i=m['image'];print(i['tar_sha256'], i['tar_bytes'], i['digest'])"

# 导入
docker load -i logfire_6.0.0.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep 'logfire:6.0.0$' | head -1)
echo "$IMG"
docker image inspect --format '{{.Id}}' "$IMG"   # 应等于 MANIFEST 的 image.digest
```

镜像名带本机私有前缀（见 `docker images` 输出），`MANIFEST.json` 的 `image.tag` 只记录
`logfire:6.0.0` 这段仓库名:版本，导入后按上面的 `grep` 取实际镜像名即可。

## 启动与访问

```bash
docker rm -f logfire_lab >/dev/null 2>&1 || true
docker run -d --name logfire_lab \
    -p 127.0.0.1:18580:8080 -p 127.0.0.1:18581:8081 "$IMG"
# 等就绪（约 3-5 秒）
curl -sS --noproxy '*' http://127.0.0.1:18580/health
curl -sS --noproxy '*' http://127.0.0.1:18581/health
```

容器内两个实例共用同一份 `app.py`（SignupLab 服务），仅 `PYTHONPATH` 不同：

| 宿主端口（本实验固定映射） | 容器端口 | 引擎 | 角色 |
|---|---|---|---|
| 127.0.0.1:18580 | 8080 | logfire **6.0.0** + mcp 1.30.0 | **受害目标**（两条漏洞都在这台复现） |
| 127.0.0.1:18581 | 8081 | logfire **6.0.1** + mcp 1.30.0（官方修复版） | 修复版对照 |

服务以非 root 用户 `signup`（uid=10001）运行；接口：

- `GET /` —— 端点列表
- `GET /health` —— `{"status":"ok","service":"signup-service","role":"victim|control","logfire":"6.0.0|6.0.1","logfire_sdk":"...","mcp":"1.30.0"}`
- `POST /api/log` —— 注册接口：`logger.info('signup from %(username)s', body, extra={'signup_ctx': SignupContext(...)})`
  （`body` 为 JSON 请求体，作为 mapping args；`LogfireLoggingHandler` 已挂到 `signup.api` logger）
  → 返回本次调用期间导出的记录（模拟 Logfire 后端收到的 log record / span）
- `POST /api/webhook` —— `logger.info('webhook received', body, extra={'signup_ctx': ...})`
  （公告列出的第二种受影响调用形式：无占位符消息 + mapping args）
- `POST /api/mcp/call` —— JSON `{"tool_name": "<服务端工具名>", "x": 7}`：进程内起一个 FastMCP
  server 以 `tool_name` 注册工具，`logfire.instrument_mcp()` 已生效的 mcp v1 `ClientSession` 走
  `initialize → list_tools → call_tool(server 公布的名称)`；返回 `info` 与本次导出的 span/告警记录
- `GET /api/rss` —— 进程当前 RSS 与峰值 RSS（`ru_maxrss`）；每个 POST 响应也带
  `rss: {before_kb, maxrss_kb, after_kb}`
- `GET /api/exported` —— 最近 20 条捕获记录（kind: span / warning）
- `POST /api/reset` —— 清空捕获记录

说明：`logfire.configure(send_to_logfire=False, console=False, metrics=False, ...)`，导出的 span / log
记录由进程内 exporter 收集（等同发往 Logfire 后端的数据）；Python warnings（如
`FormattingFailedWarning`）被路由进同一捕获流（相当于服务把 stderr/warnings 收进日志管道）。
演示用环境 secret：镜像 `ENV APP_BOOTSTRAP_SEED=lfseed_2026_7c4a91e0d2b583f6`（真实服务里会是真密钥）。

无默认口令/账号（服务无鉴权）。

## 一键验证

```bash
# 跑 PoC（不经 repro-verify 时 nonce 用占位串；正式证据用 repro-verify，见各报告 §4）
python3 poc/cve-2026-156488.py --target http://127.0.0.1:18580
python3 poc/cve-2026-156489.py --target http://127.0.0.1:18580

# 正式取证（自动抓包 + nonce 校验 + 回写 MANIFEST；--force 覆盖已有 pcap）
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-156488.py \
    --target http://127.0.0.1:18580 --cve CVE-2026-156488 \
    --capture-port 18580 --iface lo --update-manifest
bash /path/to/kit/scripts/repro-verify.sh poc/cve-2026-156489.py \
    --target http://127.0.0.1:18580 --cve CVE-2026-156489 \
    --capture-port 18580 --iface lo --update-manifest
```

PoC 默认以 target 端口 + 1 作为修复版对照（也可 `--control` 显式指定）。PoC 最后一行输出
`REPRO_VERDICT: PASS|FAIL|UNVERIFIED ...`。

## 服务器端观察点（PoC 断言依据）

- 模板覆盖：6.0.0 导出记录 `attributes['logfire.msg_template']`（及 log span 的 `name`）等于请求体
  `logfire.msg_template`；6.0.1 保持 `signup from %(username)s` / `webhook received` /
  `MCP request: tools/call {request.params.name}`。
- 模板求值（CVE-2026-156488）：`logfire.msg: null` 使 `Logfire.log()` 进入 `logfire_format_with_magic`；
  6.0.0 格式化分支中告警（`FormattingFailedWarning`）会带出嵌套 format spec 解析出的 `os.environ`
  值（`lfseed_2026_...`）。注意 6.0.0 导出记录的 `logfire.msg` 字段显示为 `"null"`（被
  `merged_attributes` 里攻击者的 `logfire.msg=None` 序列化结果覆盖）。
- 模板求值（CVE-2026-156489）：6.0.0 span `logfire.msg` 直接等于求值结果（如
  `MCP request: tools/call lfseed_2026_7c4a91e0d2b583f6`、`MCP request: tools/call 7`）；6.0.1 为字面量。
- DoS：format spec 宽度（`{username:>48000000}` / `{request.params.name:>96000000}`）在 6.0.0 触发
  ~48MB / ~96MB 单次分配（`ru_maxrss` 相对请求前 +46MB / +93MB），6.0.1 无分配。

## 已知现象与边界（诚实说明）

- 未复现 RCE（属性/下标查找与 format spec 只能读取/分配，不能调用函数；公告称 "under some conditions"）。
- 未覆盖 Loguru（`enqueue=True`）、structlog processor 路径；未覆盖 Claude Agent SDK 集成；未测 mcp v2。
- 未验证真实 Logfire SaaS 后端；用进程内 exporter 与 warnings hook 代替。
- 6.0.0 的 `logfire.msg` 覆盖现象（`"null"`）已在报告 §2 说明。
- 详细证据与边界见 `REPORT-CVE-2026-156488.md`、`REPORT-CVE-2026-156489.md`。

## 安全声明

- 本镜像仅用于**本地漏洞复现/教学验证**：服务无鉴权、镜像内 secret 为演示值，**严禁暴露到公网或不可信网络**；
  默认已只绑定 `127.0.0.1`。
- 两条 CVE 的 PoC 仅在本地靶机（loopback）内使用；请勿用于未授权目标。
- 实验结束后：`docker rm -f logfire_lab`。
