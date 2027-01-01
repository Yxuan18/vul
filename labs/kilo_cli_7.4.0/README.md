# Kilo CLI 7.4.0 漏洞复现镜像（CVE-2026-163694）

单容器复现环境：**Kilo CLI（`@kilocode/cli`）7.4.0**，只含官方 npm 平台包 `@kilocode/cli-linux-x64@7.4.0`
的 `kilo` 可执行文件，默认启动其自带的本地守护进程（`kilo daemon start` → `kilo serve`，回环端口 4097–4116）。

- 种子 **CVE-2026-163694**（CWE-798，CVSS 8.8 HIGH）：Kilo CLI `< 7.4.1` 的守护进程把 HTTP Basic 凭据硬编码为
  `kilo:kilo`（`packages/opencode/src/kilocode/daemon/daemon.ts` 中 `const password = "kilo"`）。任何能访问本机
  回环端口 4097–4116 的请求方（例如通过 DNS rebinding 的恶意网页，或本机任意进程）都能用公开口令认证守护进程
  的 agent API：用 `POST /permission/allow-everything` 把会话工具权限设为 `*:*:allow`，再用
  `POST /session/:id/shell` 以本地用户（uid 1000 `kilo`）执行任意 shell 命令并取回输出。
- 上游修复在 7.4.1（commit `51e45d7fb7e86d5a52272e350e424c1f6df72a11` / PR #11887）：守护进程口令改为随机 UUID、
  拒绝复用旧固定口令 `kilo` 的 daemon 状态，并为 `POST /permission/allow-everything` 增加认证要求。本镜像只含 7.4.0。

## 交付物与导入

- 镜像 tar 在**交付目录之外**的外部 tar 目录（本次位于 base 目录下的 `docker_tar/`）；校验和以 `MANIFEST.json`
  的 `image.tar_sha256` / `image.tar_bytes`（226,545,152 字节）为准，交付目录内不含任何 `*.tar`。
- 导入与自发现镜像名：

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^kilocli:7\.4\.0$' | head -1)
docker image inspect "$IMG" --format '{{.Id}}'   # 应为 MANIFEST.json 的 image.digest
```

- 镜像 digest：`sha256:072a956273014583cfa52fcd003f47ead6ad0fa9b989f2b304cd23e01824ebd4`（tag `kilocli:7.4.0`）。
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：profile `repro-rebuild`，before 438,598,702 字节 →
  after 223,423,342 字节；方法：底座用 `debian:bookworm-slim`，只保留运行时 `bin/kilo`（及小型 `bwrap` /
  `kilo-sandbox-mutation-worker.js`），剔除 npm 包里的 web console 前端资源（15 MB）与 tree-sitter WASM 语法文件
  （50 MB），`COPY --chmod=755` 避免 chmod 额外复制层，并用 `ln -s` 提供 `kilo` 命令。剔除后守护进程、
  agent API、`/session/:id/shell` 与 PoC 全部正常。

## 启动

```bash
docker rm -f w020-kilocli-daemon 2>/dev/null
docker run -d --name w020-kilocli-daemon -p 127.0.0.1:4097:4097 kilocli:7.4.0
docker port w020-kilocli-daemon 4097     # 4097/tcp -> 127.0.0.1:4097
```

- 容器默认 CMD 是 `kilo daemon start --foreground --hostname 0.0.0.0 --port 4097`：
  守护进程父进程会再拉起子进程 `kilo serve --hostname 0.0.0.0 --port 4097`，并把
  `KILO_SERVER_USERNAME=kilo`、`KILO_SERVER_PASSWORD=kilo`（硬编码默认口令）传给它。
- **容器内监听 `0.0.0.0:4097` 只是为了让发布端口能进来**；上游默认绑定 `127.0.0.1`。请用
  `-p 127.0.0.1:4097:4097` 只发布到宿主回环，模拟受害者本机的回环端口 4097（守护进程端口范围 4097–4116）。
- 不要用 `-P`（大写）：Docker 会把端口发布到宿主**所有接口**；本环境带硬编码弱口令，严禁暴露到公网/不可信网络。
- 启动约 2 秒；就绪判断：无凭据 `curl -sS --noproxy '*' -o /dev/null -w '%{http_code}\n' http://127.0.0.1:4097/global/health`
  返回 `401`，带 `-u kilo:kilo` 返回 `200 {"healthy":true,"version":"7.4.0"}`。
- 容器以非 root 用户 `kilo`（uid 1000）运行；HOME=`/home/kilo`，工作目录 `/home/kilo/work`。守护进程状态在
  `/home/kilo/.local/state/kilo/daemon.json`，日志在 `/home/kilo/.local/share/kilo/log/daemon.log`。

## 默认凭据（公开硬编码值）

| 项 | 值 | 说明 |
|---|---|---|
| HTTP Basic 用户名 | `kilo` | `KILO_SERVER_USERNAME` 默认值 |
| HTTP Basic 口令 | `kilo` | 7.4.0 `Daemon.password` 常量，本 CVE 的根因 |
| 等价查询参数 | `?auth_token=a2lsbzpraWxv` | `base64("kilo:kilo")`，无需 Authorization 头 |

这些是 7.4.0 源码里公开的硬编码默认值（非任何真实系统凭据）。

## 一键验证

```bash
curl -sS --noproxy '*' -o /dev/null -w 'no-auth=%{http_code}\n' http://127.0.0.1:4097/global/health   # 401
curl -sS --noproxy '*' -u kilo:kilo http://127.0.0.1:4097/global/health                              # {"healthy":true,"version":"7.4.0"}
python3 poc/cve-2026-163694.py --target http://127.0.0.1:4097                                         # 末行 REPRO_VERDICT: PASS ...
```

- PoC 会先做未认证/错误口令对照（401），再用 `kilo:kilo` 认证、创建会话、调用
  `POST /permission/allow-everything`（会话 `permission` 变为 `[{"permission":"*","pattern":"*","action":"allow"}]`）、
  再用 `POST /session/:id/shell` 以 uid 1000 `kilo` 执行命令并回显 nonce 标记。请求同时带
  `Host: evil.example:4097`、`Origin: http://evil.example:4097` 模拟 DNS rebinding 后的同源请求。
- 本机验证使用工具链的 `repro-verify.sh`（自动抓包、校验 PCAP 含本次 nonce 并回写 MANIFEST）：
  `repro-verify.sh poc/cve-2026-163694.py --target http://127.0.0.1:4097 --cve CVE-2026-163694 --project . --capture-port 4097 --update-manifest`

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-163694 | PASS | 522 | evidence/CVE-2026-163694.pcap | poc/cve-2026-163694.py | REPORT-CVE-2026-163694.md | Kilo CLI 7.4.0 daemon on 127.0.0.1:4097 accepts public Basic kilo:kilo: unauth=401/wrong=401; allow-everything set session permission to *:*:allow; /session/ses_d2fde56a4ffeczI1th8XmwXLIc/shell ran as uid=1000(kilo) and echoed MARKER-RV-870a9c06fb70974f03955efb |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 扩展检索

- `docs/CVE-2026-163694-nvd-candidates.md`：种子无 NVD 网页结果（NVD 网页未解析出 CVE 链接），实际通道
  `api+cveorg`（NVD API keywordSearch + CVE.org），关键词 `kilocode`（来自种子 CVE.org CPE），`found=5`、
  候选 4 条、`selected=0`：CVE-2026-79403（`av-not-network`，AV:L）、CVE-2026-8766 / CVE-2026-8765 /
  CVE-2025-11445（`other-product`）全部跳过，**无扩展候选被复现**。
- 注：本机 `nvd-search.sh` 不支持 `--exclude-ids-file`，已人工核对 `known_cves.txt`：种子与上述 4 条候选
  均不在全局 PASS 列表，也都不在队列。

## 这个环境不展示什么（边界）

- **未使用真实浏览器做 DNS rebinding**：PoC 直接访问宿主回环端口，用 `Host: evil.example:4097` +
  `Origin: http://evil.example:4097` 模拟重绑定后的同源请求（服务端 `isAllowedRequestOrigin` 只比较 Origin
  主机与 Host，二者相同即放行，无 Host 白名单）；未搭建攻击者 DNS/浏览器环境。
- **未通过 LLM 对话触发工具权限询问**：镜像未配置模型 provider；"批准全部工具权限"通过同一 API 的
  `POST /permission/allow-everything` 直接设置会话规则并用会话 `permission` 字段变更证明。
- 容器内守护进程绑定 `0.0.0.0`（宿主侧只发布到 `127.0.0.1:4097`）；实践中合漏洞要求的是本机回环可达。
- 只验证守护进程端口 4097（端口范围 4097–4116 中其余端口同一进程逻辑，未逐一搭建）。
- 未运行 7.4.1 做对照；修复行为依据上游提交 `51e45d7` 的源码差异。
- 镜像剔除的 console 前端与 tree-sitter 语法文件不参与本漏洞路径；如需完整体验 TUI/网页 console 请用官方 npm 包。

## 目录结构与证据

- `MANIFEST.json` —— 交付契约（镜像 digest/tar/slimming、CVE 条目、nonce、pcap 校验和）
- `REPORT-CVE-2026-163694.md` —— 复现报告（PCAP 摘要、关键响应、对照表、边界）
- `poc/cve-2026-163694.py` —— 单文件 PoC（末行 `REPRO_VERDICT: PASS ...`，仅标准库）
- `evidence/CVE-2026-163694.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 真实抓包与索引
- `docs/CVE-2026-163694-nvd-candidates.md` —— 扩展候选检索记录

## 安全声明

- 镜像内 `kilo:kilo` 是 7.4.0 公有的硬编码默认凭据，不是任何真实系统的秘密；镜像不含真实账号/数据。
- 严禁把发布端口暴露到公网或不可信网络（硬编码弱口令 + 可执行任意 shell 命令）；只绑定 `127.0.0.1`。
- 实验后清理：`docker rm -f w020-kilocli-daemon`。
