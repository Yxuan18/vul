# Gately 0.8.2 漏洞复现镜像（CVE-2026-162900）

单容器复现环境：**Gately 0.8.2** 管理界面（上游 `wangwanjie/gately` tag `v0.8.2` 源码自编译的静态二进制）+ mock GitHub OAuth 端点
（自签证书，容器内 `/etc/hosts` 把 `github.com`、`api.github.com` 指向 `127.0.0.1`）。

- 种子 **CVE-2026-162900**（CWE-290，CVSS 8.1 HIGH）：管理界面第三方登录的允许列表按 **GitHub 登录名**匹配，
  而允许列表项本意是管理员的 **GitHub 数字 ID**（`github:900000123`）。GitHub 允许纯数字用户名，攻击者注册一个
  用户名恰为 `900000123` 的 GitHub 账号（其自身数字 ID 是 `900000789`），走一次普通 GitHub 登录回调即命中允许列表，
  获得完整**管理员会话**（`role=admin`，可读取管理员专属接口 `/api/system/settings/secrets`）。
- 上游修复在 0.8.3：纯数字用户名只按自己的数字 ID 识别。本镜像只含受影响的 0.8.2。

## 交付物与导入

- 镜像 tar 在**交付目录之外**的外部 tar 目录（本次位于 base 目录下的 `docker_tar/`）；校验和以 `MANIFEST.json`
  的 `image.tar_sha256` / `image.tar_bytes`（59,033,088 字节）为准，交付目录内不含任何 `*.tar`。
- 导入与自发现镜像名：

```bash
docker load -i *.tar
IMG=$(docker images --format '{{.Repository}}:{{.Tag}}' | grep '^gately:0\.8\.2$' | head -1)
docker image inspect "$IMG" --format '{{.Id}}'   # 应为 MANIFEST.json 的 image.digest
```

- 镜像 digest：`sha256:f46b09748a65c01b95af19090c67c01c3bc3149f44c03593094375cf9c91dd67`（tag `gately:0.8.2`；
  同一镜像另有内部前缀 tag，交付文档不写出该前缀）。
- 瘦身审计（`MANIFEST.json` 的 `image.slimming`）：profile `repro-rebuild`，before 354,308,271 字节 →
  after 58,707,098 字节；方法：运行时底座从 Go 工具链镜像 `golang:1.27-alpine`（355 MB）换成 `alpine:3.23`
  （8.4 MB），只保留静态二进制（`CGO_ENABLED=0` 编译的 `gately` 与 `mock-github` Go 静态服务），
  `COPY --chmod` 避免额外 chmod 层，不带源码树/Go 工具链。

## 启动

```bash
# 选一个宿主 127.0.0.1 上的空闲端口（随机口即可；下方 PORT 与容器内 GATELY_REPRO_PORT 必须一致）
PORT=28710
docker rm -f gately-repro 2>/dev/null
docker run -d --name gately-repro \
  --add-host github.com:127.0.0.1 --add-host api.github.com:127.0.0.1 \
  -p 127.0.0.1:$PORT:16680 -e GATELY_REPRO_PORT=$PORT \
  gately:0.8.2
docker port gately-repro 16680          # 查看宿主端口（应与 PORT 一致）
```

- `--add-host` 是必需的：把 `github.com` / `api.github.com` 解析到容器回环，让 Gately 的 OAuth 请求打到容器内
  mock GitHub（`127.0.0.1:443`，自签证书经 `SSL_CERT_FILE=/etc/gately-repro/ca.crt` 信任）。
- 若改用 `-P`（大写）发布端口，Docker 会绑定到宿主**所有接口**：严禁在不可信网络/公网环境这样做，
  请始终用 `-p 127.0.0.1:PORT:16680` 只绑定回环。
- 容器内监听：
  - `0.0.0.0:16680` —— Gately 管理界面（仅此端口发布到宿主回环）
  - `127.0.0.1:443` —— mock GitHub OAuth 端点（不发布）
- 启动约 1 秒；就绪判断：`curl -sS --noproxy '*' http://127.0.0.1:$PORT/api/health` 返回 `{"status":"ok"}`。
- 配置由 entrypoint 在启动时写入 `/apply/gately.json`，用 `gately -apply /apply` 应用到 `/data`：

```json
{
  "listen": "0.0.0.0:16680",
  "disableUpdateCheck": true,
  "thirdLogin": {
    "enable": true,
    "callbackBase": "http://127.0.0.1:$GATELY_REPRO_PORT",
    "providers": [
      {"key": "github", "name": "GitHub", "type": "github",
       "clientId": "gately-repro-client", "clientSecret": "gately-repro-secret"}
    ],
    "allowed": ["github:900000123"],
    "skipTotp": false
  }
}
```

## mock GitHub 的账号映射（实验室值）

| callback `code` | mock `/user` 返回的 `login` / `id` | 用途 |
|---|---|---|
| `attacker-900000123` | `login=900000123`, `id=900000789` | **触发**：用户名等于管理员数字 ID 的账号 |
| `owner-900000123` | `login=octo-owner`, `id=900000123` | 对照：允许列表条目本意的管理员账号 |
| `stranger-555000111` | `login=random-user`, `id=555000111` | 对照：不在允许列表的账号 |

- 允许列表只有一项 `github:900000123`（管理员的 GitHub 数字 ID，软件推荐的“稳定 ID 授权”写法）。
- `gately-repro-client` / `gately-repro-secret` 只是 mock 凭据，不是任何真实系统的凭据。
- 默认管理员密码为首次启动打印的 `gately.cn`（本漏洞不需要密码登录）。

## 一键验证

```bash
PORT=$(docker port gately-repro 16680 | awk -F: '{print $2}')
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/api/health"          # {"status":"ok"}
curl -sS --noproxy '*' "http://127.0.0.1:$PORT/api/login/providers" # 含 github provider
python3 poc/cve-2026-162900.py --target "http://127.0.0.1:$PORT"   # 末行 REPRO_VERDICT: PASS ...
```

- 本机验证使用工具链的 `repro-verify.sh`（自动抓包、校验 PCAP 含本次 nonce 并回写 MANIFEST）：
  `repro-verify.sh poc/cve-2026-162900.py --target http://127.0.0.1:$PORT --cve CVE-2026-162900 --project . --capture-port $PORT --update-manifest`
- PoC 内含 1.5 秒起始等待：避免自动抓包刚启动 dumpcap 的瞬间漏掉首个请求（PoC 自身请求只有毫秒级，否则自动抓包会漏包）。

## 漏洞状态

<!-- STATUS:BEGIN -->
| CVE | 结论 | 帧数 | PCAP | POC | 报告 | 证据 |
|---|---|---|---|---|---|---|
| CVE-2026-162900 | PASS | 120 | evidence/CVE-2026-162900.pcap | poc/cve-2026-162900.py | REPORT-CVE-2026-162900.md | Gately 0.8.2 allowlist=github:900000123(管理员数字ID)；mock GitHub 返回 login=900000123/id=900000789 的账号回调后获 gately_token，/api/session role=admin、/api/system/settings/secrets 返回 github secret、/api/audit actor=github:900000123 status=302；对照: octo-owner(id=900000123) 可登录、random-user 被拒 |

总计 1 条：PASS=1 FAIL=0 UNVERIFIED=0
<!-- STATUS:END -->

## 扩展检索

- `docs/CVE-2026-162900-nvd-candidates.md`：NVD API + CVE.org 关键词 `gately` 检索，命中 2 条、候选 1 条
  （CVE-2026-160889，“Gately before 0.7.7” STUN UDP forwarder 资源耗尽），因 `version-mismatch` 跳过
  （0.8.2 已高于受影响上限 0.7.7），`selected=0`，无候选复现。
- 注：本机 `nvd-search.sh` 不支持 `--exclude-ids-file`，已手工核对 `known_cves.txt`、`MANIFEST.json` 与队列：
  候选 CVE-2026-160889 不在全局 PASS 列表、不是队列种子；种子 CVE-2026-162900 不在 `known_cves.txt`。

## 这个环境不展示什么（边界）

- 未使用真实 GitHub OAuth 服务（本机 `github.com` 不可达，也不应拿真实账号做攻击演示）：mock 精确模拟
  `POST /login/oauth/access_token` 与 `GET /user` 两步响应；“GitHub 允许纯数字用户名”这一前提来自上游
  0.8.3 修复注释与 GitHub 规则，未在真实 GitHub 上注册验证。
- 只验证受影响的 0.8.2；未逐版本验证 0.3.0–0.8.1；未测开启两步验证（TOTP）的路径（镜像中 TOTP 关闭）；
  未测 Google/QQ/OIDC 类型；未测允许列表写登录名（非数字 ID）的配置。
- 镜像内 `web/dist` 是仓库自带占位（未构建前端），复现只走 `/api/login/oauth/start`、`/api/login/oauth/callback`
  与 API，不做浏览器 UI 自动化。
- 0.8.3 修复对照（同样 `login=900000123, id=900000789` 被拒）是在独立编译的 0.8.3 二进制上做的，
  不随本镜像交付。
- 未复现候选 CVE-2026-160889（版本不匹配，已跳过）。

## 目录结构与证据

- `MANIFEST.json` —— 交付契约（镜像 digest/tar/slimming、CVE 条目、nonce、pcap 校验和）
- `REPORT-CVE-2026-162900.md` —— 复现报告（含 PCAP 逐流摘要、关键响应原文、对照与边界）
- `poc/cve-2026-162900.py` —— 单文件 PoC（末行 `REPRO_VERDICT: PASS ...`）
- `evidence/CVE-2026-162900.pcap`、`evidence/SHA256SUMS`、`evidence/MAP.tsv` —— 真实抓包与索引
- `docs/CVE-2026-162900-nvd-candidates.md` —— 扩展候选检索记录

## 安全声明

- 镜像内只有 mock GitHub 服务（无真实业务数据、无真实凭据；`gately-repro-secret` 等为演示值）。
- 严禁把发布端口暴露到公网或不可信网络；只绑定 `127.0.0.1`，实验后 `docker rm -f gately-repro`。
- 请勿用本镜像承载真实目标或真实凭据。
